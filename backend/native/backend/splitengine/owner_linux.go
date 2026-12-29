package splitengine

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// OwnerLookup finds a flow's process: sock_diag gives its socket's inode, and /proc says which
// process holds that socket.
type OwnerLookup struct {
	mu  sync.Mutex
	fd  int
	seq uint32 // of the last sock_diag request
	// Processes that owned recent flows, checked first: one app opens many connections
	recent []int
	// index is every socket found, with the process and fd holding it, so a socket seen before
	// is confirmed with one readlink. seenPID is the last PID the kernel had handed out when
	// processes were last listed: those started since come after it, wrapping at pid_max. Not
	// the largest PID listed, which after a wrap is an old process's, above every new one.
	index   map[uint32]sockRef
	seenPID int
	// holders are the processes the last full scan found holding sockets, the likely owners of a
	// new one. fds is what was last read of each searched process's fds.
	holders                                  []int
	fds                                      map[int]*procFDs
	lookups, failures, scans, totalNs, maxNs atomic.Int64
}

const recentOwners = 16

// maxIndexed caps the sockets remembered between full scans, which start the index over
const maxIndexed = 65536

func NewOwnerLookup() (*OwnerLookup, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_INET_DIAG)
	if err != nil {
		return nil, fmt.Errorf("sock_diag socket: %w", err)
	}
	tv := unix.Timeval{Sec: 1}
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv)
	return &OwnerLookup{fd: fd}, nil
}

func (l *OwnerLookup) Close() error { return unix.Close(l.fd) }

func (l *OwnerLookup) Stats() LookupStats {
	return LookupStats{
		Lookups:   l.lookups.Load(),
		Failures:  l.failures.Load(),
		ProcScans: l.scans.Load(),
		Total:     time.Duration(l.totalNs.Load()),
		Max:       time.Duration(l.maxNs.Load()),
	}
}

func (l *OwnerLookup) Lookup(f Flow) (Owner, error) { return l.LookupOn(f, 0) }

// LookupOn is Lookup for a flow read from the TUN with interface index ifindex. A socket bound
// to that interface (SO_BINDTODEVICE, curl --interface) only matches a query that names it;
// unbound sockets match either way.
func (l *OwnerLookup) LookupOn(f Flow, ifindex uint32) (Owner, error) {
	start := time.Now()
	o, err := l.lookup(f, ifindex)
	d := time.Since(start).Nanoseconds()
	l.lookups.Add(1)
	l.totalNs.Add(d)
	for {
		m := l.maxNs.Load()
		if d <= m || l.maxNs.CompareAndSwap(m, d) {
			break
		}
	}
	if err != nil {
		l.failures.Add(1)
	}
	return o, err
}

func (l *OwnerLookup) lookup(f Flow, ifindex uint32) (Owner, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	ino, uid, err := l.socketInode(f, ifindex)
	if err != nil {
		return Owner{}, err
	}
	if ino == 0 {
		// Closed by its app and still being finished by the kernel: no process has it
		return Owner{}, errNotFound
	}
	pid, ok := l.pidOf(ino)
	if !ok {
		return Owner{}, errNotFound
	}
	return Owner{PID: pid, UID: uid, Exe: ExePath(pid)}, nil
}

// socketInode asks the kernel for the socket with the flow's addresses; an IPv4 flow can belong
// to a dual-stack IPv6 socket. UDP's lookup works like delivering a datagram, remote end first,
// so it's asked with the ends swapped, which finds a connected or an unconnected socket. Asked
// the other way, a socket bound to every address on the flow's destination port, like a local
// resolver's, would match.
func (l *OwnerLookup) socketInode(f Flow, ifindex uint32) (uint32, uint32, error) {
	type try struct {
		family   uint8
		src, dst [16]byte
		sp, dp   uint16
	}
	var tries []try
	s, d := f.Src.Addr(), f.Dst.Addr()
	if s.Is4() {
		var s4, d4 [16]byte
		copy(s4[:], s.AsSlice())
		copy(d4[:], d.AsSlice())
		if f.Proto == protoUDP {
			tries = append(tries, try{unix.AF_INET, d4, s4, f.Dst.Port(), f.Src.Port()})
		} else {
			tries = append(tries, try{unix.AF_INET, s4, d4, f.Src.Port(), f.Dst.Port()})
		}
		s, d = netipMapped(s), netipMapped(d)
	}
	if f.Proto == protoUDP {
		tries = append(tries, try{unix.AF_INET6, d.As16(), s.As16(), f.Dst.Port(), f.Src.Port()})
	} else {
		tries = append(tries, try{unix.AF_INET6, s.As16(), d.As16(), f.Src.Port(), f.Dst.Port()})
	}
	for _, t := range tries {
		ino, uid, err := l.diagGet(t.family, f.Proto, t.src, t.dst, t.sp, t.dp, ifindex)
		if err == nil {
			return ino, uid, nil
		}
		if !errors.Is(err, unix.ENOENT) {
			return 0, 0, err
		}
	}
	return 0, 0, errNotFound
}

// diagGet sends one SOCK_DIAG_BY_FAMILY request for an exact socket.
func (l *OwnerLookup) diagGet(family, proto uint8, src, dst [16]byte, sport, dport uint16, ifindex uint32) (uint32, uint32, error) {
	const reqLen = unix.SizeofNlMsghdr + 56
	req := make([]byte, reqLen)
	binary.NativeEndian.PutUint32(req[0:4], reqLen)
	binary.NativeEndian.PutUint16(req[4:6], unix.SOCK_DIAG_BY_FAMILY)
	binary.NativeEndian.PutUint16(req[6:8], unix.NLM_F_REQUEST)
	// A reply that came after its request timed out is still queued: each request has its own
	// sequence number, and replies to others are skipped
	l.seq++
	seq := l.seq
	binary.NativeEndian.PutUint32(req[8:12], seq)
	b := req[unix.SizeofNlMsghdr:]
	b[0], b[1] = family, proto
	binary.NativeEndian.PutUint32(b[4:8], 0xffffffff) // every state
	id := b[8:]
	binary.BigEndian.PutUint16(id[0:2], sport)
	binary.BigEndian.PutUint16(id[2:4], dport)
	copy(id[4:20], src[:])
	copy(id[20:36], dst[:])
	binary.NativeEndian.PutUint32(id[36:40], ifindex)
	binary.NativeEndian.PutUint32(id[40:44], 0xffffffff) // no cookie
	binary.NativeEndian.PutUint32(id[44:48], 0xffffffff)
	if err := unix.Sendto(l.fd, req, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return 0, 0, err
	}
	buf := make([]byte, 8192)
	var m syscall.NetlinkMessage
	for found := false; !found; {
		n, _, err := unix.Recvfrom(l.fd, buf, 0)
		if err != nil {
			return 0, 0, err
		}
		msgs, err := syscall.ParseNetlinkMessage(buf[:n])
		if err != nil {
			return 0, 0, fmt.Errorf("sock_diag reply: %v", err)
		}
		for _, msg := range msgs {
			if msg.Header.Seq == seq {
				m, found = msg, true
				break
			}
		}
	}
	if m.Header.Type == unix.NLMSG_ERROR {
		if len(m.Data) >= 4 {
			if errno := -int32(binary.NativeEndian.Uint32(m.Data[0:4])); errno != 0 {
				return 0, 0, unix.Errno(errno)
			}
		}
		return 0, 0, unix.ENOENT
	}
	// inet_diag_msg: uid at 64, inode at 68
	if len(m.Data) < 72 {
		return 0, 0, errors.New("short inet_diag_msg")
	}
	return binary.NativeEndian.Uint32(m.Data[68:72]), binary.NativeEndian.Uint32(m.Data[64:68]), nil
}

type sockRef struct {
	pid int
	fd  string
}

// procFDs is what was read of a process's fds. A new socket takes the lowest free fd, so it's
// most likely in a gap of the last listing or just past its end: probing those few fds finds it
// without listing them all, which costs ~250 ns an fd. plain are the fds that weren't sockets: a
// search skips them, so a process that doesn't hold the socket costs a listing and its sockets,
// not a readlink per open file. An fd reused for a socket since is skipped too, and then found by
// the full scan, which reads every fd.
type procFDs struct {
	gaps  []int // the lowest few fd numbers missing from the listing
	max   int
	plain map[string]struct{}
}

const (
	probeGaps = 4
	probePast = 4
)

func newProcFDs(names []string, plain map[string]struct{}) *procFDs {
	p := &procFDs{plain: plain, max: -1}
	next := 0
	// procfs lists fds in ascending order
	for _, n := range names {
		fd, err := strconv.Atoi(n)
		if err != nil {
			continue
		}
		for ; next < fd && len(p.gaps) < probeGaps; next++ {
			p.gaps = append(p.gaps, next)
		}
		next = fd + 1
		p.max = fd
	}
	return p
}

// pidOf finds the process holding socket ino, from the cheapest guess to a full scan: a socket
// found before, a probe of the likely fds of recent owners and then of the other processes that
// held sockets, a search of those processes' fds, processes started since the last scan, and
// finally every process. Only the last is exhaustive: the guesses may miss, and fall through.
func (l *OwnerLookup) pidOf(ino uint32) (int, bool) {
	want := "socket:[" + strconv.FormatUint(uint64(ino), 10) + "]"
	if r, ok := l.index[ino]; ok {
		if link, err := os.Readlink("/proc/" + strconv.Itoa(r.pid) + "/fd/" + r.fd); err == nil && link == want {
			l.remember(r.pid)
			return r.pid, true
		}
		delete(l.index, ino)
	}
	for _, pid := range l.recent {
		if l.probe(pid, ino, want) {
			return pid, true
		}
	}
	others := make([]int, 0, len(l.holders))
	for _, pid := range l.holders {
		if !slices.Contains(l.recent, pid) {
			others = append(others, pid)
		}
	}
	for _, pid := range others {
		if l.probe(pid, ino, want) {
			return pid, true
		}
	}
	// Before the listing, so a process started during it counts as new next time too
	last := lastPID()
	pids := procPIDs()
	// Drop holders that have exited: full scans, which would start the list over, are rare
	l.holders = slices.DeleteFunc(l.holders, func(pid int) bool {
		if _, alive := slices.BinarySearch(pids, pid); alive {
			return false
		}
		delete(l.fds, pid)
		return true
	})
	// A new process's first connection: only the processes started since the last listing, a
	// few, searched before every holder is (listing them costs more than the probes above)
	if l.seenPID > 0 && last > 0 {
		if pid, ok := l.searchNew(pids, last, ino, want); ok {
			return pid, true
		}
	}
	for _, ps := range [][]int{l.recent, others} {
		for _, pid := range ps {
			if l.search(pid, ino, want, false) {
				return pid, true
			}
		}
	}
	// A file closed and its fd taken by the socket, which was skipped as a file: the lowest free
	// fd goes to a new socket, so the recent owners' files are read again from the lowest up
	for _, pid := range l.recent {
		if l.search(pid, ino, want, true) {
			return pid, true
		}
	}
	l.scans.Add(1)
	l.scan(pids)
	l.seenPID = last
	if r, ok := l.index[ino]; ok {
		l.remember(r.pid)
		return r.pid, true
	}
	return 0, false
}

// searchNew searches the processes started since the last listing, newest first. They join the
// holders, probed from then on like the rest, so each is searched in full once.
func (l *OwnerLookup) searchNew(pids []int, last int, ino uint32, want string) (int, bool) {
	// The allocator skips PIDs in use, so old processes can sit in the range: those already
	// known were probed above, and are searched with the rest of the holders if need be
	fresh := slices.DeleteFunc(newPIDs(pids, l.seenPID, last), func(pid int) bool {
		return slices.Contains(l.holders, pid)
	})
	for i, pid := range fresh {
		if l.search(pid, ino, want, false) {
			l.addHolders(fresh[:i+1])
			// Older new ones are left for the next look, so the mark moves only past them all
			if i == len(fresh)-1 {
				l.seenPID = last
			}
			return pid, true
		}
	}
	l.addHolders(fresh)
	l.seenPID = last
	return 0, false
}

func (l *OwnerLookup) addHolders(pids []int) {
	for _, pid := range pids {
		if l.fds[pid] != nil && !slices.Contains(l.holders, pid) {
			l.holders = append(l.holders, pid)
		}
	}
}

// newPIDs picks from pids (ascending) those handed out after seen, up to last or just past it,
// newest first. PIDs wrap at pid_max, so after a wrap the new ones are the small ones up to last
// and the large ones above seen.
func newPIDs(pids []int, seen, last int) []int {
	var fresh []int
	if last >= seen {
		for i := len(pids) - 1; i >= 0 && pids[i] > seen; i-- {
			fresh = append(fresh, pids[i])
		}
		return fresh
	}
	for i := len(pids) - 1; i >= 0; i-- {
		if pids[i] <= last {
			fresh = append(fresh, pids[i])
		}
	}
	for i := len(pids) - 1; i >= 0 && pids[i] > seen; i-- {
		fresh = append(fresh, pids[i])
	}
	return fresh
}

// lastPID is the last PID the kernel handed out, the last field of /proc/loadavg; 0 if unknown.
func lastPID() int {
	b, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) < 5 {
		return 0
	}
	pid, err := strconv.Atoi(f[4])
	if err != nil {
		return 0
	}
	return pid
}

// probe reads the fds where a new socket of pid most likely is.
func (l *OwnerLookup) probe(pid int, ino uint32, want string) bool {
	p := l.fds[pid]
	if p == nil {
		return false
	}
	fdDir := "/proc/" + strconv.Itoa(pid) + "/fd/"
	try := func(fd int) bool {
		link, err := os.Readlink(fdDir + strconv.Itoa(fd))
		return err == nil && link == want
	}
	for i, fd := range p.gaps {
		if try(fd) {
			p.gaps = slices.Delete(p.gaps, i, i+1)
			l.found(pid, ino, strconv.Itoa(fd))
			return true
		}
	}
	for fd := p.max + 1; fd <= p.max+probePast; fd++ {
		if try(fd) {
			// The fds between were most likely taken just before it
			p.max = fd
			l.found(pid, ino, strconv.Itoa(fd))
			return true
		}
	}
	return false
}

func (l *OwnerLookup) found(pid int, ino uint32, fd string) {
	if l.index == nil || len(l.index) >= maxIndexed {
		l.index = make(map[uint32]sockRef, 4096)
	}
	l.index[ino] = sockRef{pid, fd}
	l.remember(pid)
}

// search reads pid's fds, newest first, skipping those known not to be sockets, and records every
// socket it passes. It stops at the one named want. recheck reads only the skipped ones, lowest
// first, to find a socket that took a file's fd.
func (l *OwnerLookup) search(pid int, ino uint32, want string, recheck bool) bool {
	fdDir := "/proc/" + strconv.Itoa(pid) + "/fd"
	names := readFDNames(fdDir)
	if names == nil {
		delete(l.fds, pid)
		return false
	}
	if l.index == nil || len(l.index) >= maxIndexed {
		l.index = make(map[uint32]sockRef, 4096)
	}
	if l.fds == nil {
		l.fds = make(map[int]*procFDs)
	}
	var old map[string]struct{}
	if p := l.fds[pid]; p != nil {
		old = p.plain
	}
	if recheck && len(old) == 0 {
		return false
	}
	// Only the fds still open stay skipped: one closed and opened again since is read again
	skip := make(map[string]struct{}, len(names))
	fd := ""
	for j := range names {
		i := len(names) - 1 - j
		if recheck {
			i = j
		}
		n := names[i]
		_, skipped := old[n]
		if skipped != recheck || fd != "" {
			if skipped {
				skip[n] = struct{}{}
			}
			continue
		}
		link, err := os.Readlink(fdDir + "/" + n)
		if err != nil {
			continue
		}
		s, ok := socketInode(link)
		if !ok {
			skip[n] = struct{}{}
			continue
		}
		l.index[s] = sockRef{pid, n}
		if s == ino {
			fd = n
		}
	}
	l.fds[pid] = newProcFDs(names, skip)
	if fd == "" {
		return false
	}
	l.found(pid, ino, fd)
	return true
}

// scan reads every fd of every process: the index of sockets, and which processes hold any.
func (l *OwnerLookup) scan(pids []int) {
	l.index = make(map[uint32]sockRef, 4096)
	l.fds = make(map[int]*procFDs, 256)
	l.holders = l.holders[:0]
	for _, pid := range pids {
		fdDir := "/proc/" + strconv.Itoa(pid) + "/fd"
		names := readFDNames(fdDir)
		plain := make(map[string]struct{}, len(names))
		holds := false
		for _, n := range names {
			link, err := os.Readlink(fdDir + "/" + n)
			if err != nil {
				continue
			}
			if ino, ok := socketInode(link); ok {
				l.index[ino] = sockRef{pid, n}
				holds = true
				continue
			}
			plain[n] = struct{}{}
		}
		if holds {
			l.holders = append(l.holders, pid)
			l.fds[pid] = newProcFDs(names, plain)
		}
	}
}

// readFDNames lists a process's fds in ascending order, nil if it's gone or not readable.
func readFDNames(fdDir string) []string {
	d, err := os.Open(fdDir)
	if err != nil {
		return nil
	}
	names, _ := d.Readdirnames(-1)
	d.Close()
	return names
}

func socketInode(link string) (uint32, bool) {
	s, ok := strings.CutPrefix(link, "socket:[")
	if !ok {
		return 0, false
	}
	ino, err := strconv.ParseUint(strings.TrimSuffix(s, "]"), 10, 32)
	return uint32(ino), err == nil
}

// procPIDs lists the processes, in ascending order.
func procPIDs() []int {
	dir, err := os.Open("/proc")
	if err != nil {
		return nil
	}
	names, _ := dir.Readdirnames(-1)
	dir.Close()
	pids := make([]int, 0, len(names))
	for _, n := range names {
		if pid, err := strconv.Atoi(n); err == nil {
			pids = append(pids, pid)
		}
	}
	slices.Sort(pids)
	return pids
}

func (l *OwnerLookup) remember(pid int) {
	for i, p := range l.recent {
		if p == pid {
			copy(l.recent[1:i+1], l.recent[:i])
			l.recent[0] = pid
			return
		}
	}
	if len(l.recent) < recentOwners {
		l.recent = append(l.recent, 0)
	}
	copy(l.recent[1:], l.recent)
	l.recent[0] = pid
}

// ExePath is the file a process was started from, as it was named then: an app updated while
// running still matches its listed path.
func ExePath(pid int) string {
	p, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	if err != nil {
		return ""
	}
	return strings.TrimSuffix(p, " (deleted)")
}

// ParentPID reads the parent from /proc/PID/stat, after the command name, which may hold spaces.
func ParentPID(pid int) int {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0
	}
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 {
		return 0
	}
	fields := strings.Fields(s[i+1:])
	if len(fields) < 2 {
		return 0
	}
	ppid, _ := strconv.Atoi(fields[1])
	return ppid
}
