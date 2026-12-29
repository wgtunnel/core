package splitengine

import (
	"encoding/binary"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// OwnerLookup finds a flow's process in the TCP and UDP tables, which give each socket's
// owning process.
type OwnerLookup struct {
	mu                                       sync.Mutex
	lookups, failures, scans, totalNs, maxNs atomic.Int64
}

var (
	iphlpapi            = windows.NewLazySystemDLL("iphlpapi.dll")
	getExtendedTCPTable = iphlpapi.NewProc("GetExtendedTcpTable")
	getExtendedUDPTable = iphlpapi.NewProc("GetExtendedUdpTable")
)

const (
	tcpTableOwnerPIDAll = 5
	udpTableOwnerPID    = 1

	// MIB_TCPROW_OWNER_PID, MIB_TCP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDP6ROW_OWNER_PID
	tcp4Row = 24
	tcp6Row = 56
	udp4Row = 12
	udp6Row = 28
)

func NewOwnerLookup() (*OwnerLookup, error) {
	if err := getExtendedTCPTable.Find(); err != nil {
		return nil, err
	}
	return &OwnerLookup{}, nil
}

func (l *OwnerLookup) Close() error { return nil }

func (l *OwnerLookup) Stats() LookupStats {
	return LookupStats{
		Lookups:   l.lookups.Load(),
		Failures:  l.failures.Load(),
		ProcScans: l.scans.Load(),
		Total:     time.Duration(l.totalNs.Load()),
		Max:       time.Duration(l.maxNs.Load()),
	}
}

func (l *OwnerLookup) Lookup(f Flow) (Owner, error) {
	start := time.Now()
	o, err := l.lookup(f)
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

func (l *OwnerLookup) lookup(f Flow) (Owner, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.scans.Add(1)
	v4 := f.Src.Addr().Is4()
	family := uint32(windows.AF_INET)
	if !v4 {
		family = windows.AF_INET6
	}
	proc, class := getExtendedTCPTable, uint32(tcpTableOwnerPIDAll)
	if f.Proto == protoUDP {
		proc, class = getExtendedUDPTable, udpTableOwnerPID
	}
	buf, err := extendedTable(proc, family, class)
	if err != nil {
		return Owner{}, err
	}
	pid, ok := findRow(buf, f)
	if !ok {
		// A dual-stack socket holds an IPv4 flow in the IPv6 table, as a mapped address
		if v4 {
			if buf, err = extendedTable(proc, windows.AF_INET6, class); err == nil {
				mapped := Flow{Proto: f.Proto,
					Src: netip.AddrPortFrom(netipMapped(f.Src.Addr()), f.Src.Port()),
					Dst: netip.AddrPortFrom(netipMapped(f.Dst.Addr()), f.Dst.Port())}
				pid, ok = findRow(buf, mapped)
			}
		}
		if !ok {
			return Owner{}, errNotFound
		}
	}
	return Owner{PID: pid, Exe: ExePath(pid)}, nil
}

func extendedTable(proc *windows.LazyProc, family, class uint32) ([]byte, error) {
	size := uint32(16 << 10)
	for range 8 {
		buf := make([]byte, size)
		r, _, _ := proc.Call(uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)), 0, uintptr(family), uintptr(class), 0)
		switch windows.Errno(r) {
		case 0:
			return buf[:size], nil
		case windows.ERROR_INSUFFICIENT_BUFFER:
			size += 4 << 10 // the table can grow between the calls
			continue
		default:
			return nil, windows.Errno(r)
		}
	}
	return nil, windows.ERROR_INSUFFICIENT_BUFFER
}

// port reads a table's port: a DWORD holding it in network order in its first two bytes.
func port(b []byte) uint16 { return binary.BigEndian.Uint16(b[0:2]) }

// findRow finds the flow's socket: for TCP the row with both ends, for UDP one bound to the
// app's port on its address or any.
func findRow(buf []byte, f Flow) (int, bool) {
	if len(buf) < 4 {
		return 0, false
	}
	n := int(binary.NativeEndian.Uint32(buf[0:4]))
	rows := buf[4:]
	v4 := f.Src.Addr().Is4()
	var size int
	switch {
	case f.Proto == protoTCP && v4:
		size = tcp4Row
	case f.Proto == protoTCP:
		size = tcp6Row
	case v4:
		size = udp4Row
	default:
		size = udp6Row
	}
	addr := func(b []byte) netip.Addr {
		if v4 {
			return netip.AddrFrom4([4]byte(b[0:4]))
		}
		return netip.AddrFrom16([16]byte(b[0:16]))
	}
	unbound := 0
	for i := range n {
		if (i+1)*size > len(rows) {
			break
		}
		r := rows[i*size : (i+1)*size]
		var laddr netip.Addr
		var lport uint16
		var pid int
		switch size {
		case tcp4Row:
			laddr, lport = addr(r[4:8]), port(r[8:12])
			if lport != f.Src.Port() || laddr != f.Src.Addr() {
				continue
			}
			if addr(r[12:16]) == f.Dst.Addr() && port(r[16:20]) == f.Dst.Port() {
				return int(binary.NativeEndian.Uint32(r[20:24])), true
			}
			continue
		case tcp6Row:
			laddr, lport = addr(r[0:16]), port(r[20:24])
			if lport != f.Src.Port() || laddr != f.Src.Addr() {
				continue
			}
			if addr(r[24:40]) == f.Dst.Addr() && port(r[44:48]) == f.Dst.Port() {
				return int(binary.NativeEndian.Uint32(r[52:56])), true
			}
			continue
		case udp4Row:
			laddr, lport, pid = addr(r[0:4]), port(r[4:8]), int(binary.NativeEndian.Uint32(r[8:12]))
		case udp6Row:
			laddr, lport, pid = addr(r[0:16]), port(r[20:24]), int(binary.NativeEndian.Uint32(r[24:28]))
		}
		if lport != f.Src.Port() {
			continue
		}
		if laddr == f.Src.Addr() {
			return pid, true
		}
		if laddr.IsUnspecified() && unbound == 0 {
			unbound = pid
		}
	}
	if unbound > 0 {
		return unbound, true
	}
	return 0, false
}

// ExePath is the file a process was started from.
func ExePath(pid int) string {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n := uint32(len(buf))
	if err := windows.QueryFullProcessImageName(h, 0, &buf[0], &n); err != nil {
		return ""
	}
	return windows.UTF16ToString(buf[:n])
}

// parents is a snapshot of every process's parent, which one walk up a process's ancestors
// shares. Windows never changes a live process's parent, so an entry holds for as long as its PID
// names the same process. A process that started after the snapshot isn't in it, or is a reused
// PID whose entry belongs to the process before it: either way a new snapshot is taken.
var parents struct {
	sync.Mutex
	at   int64 // when the snapshot was taken, in startTime's clock
	ppid map[uint32]uint32
}

// ParentPID is a process's parent.
func ParentPID(pid int) int {
	started, known := startTime(pid)
	parents.Lock()
	ppid, ok := parents.ppid[uint32(pid)]
	// A process that can't be opened can't be dated: its entry, if there is one, is kept
	if !ok || (known && started >= parents.at) {
		parents.at = time.Now().UnixNano()
		parents.ppid = snapshotParents()
		ppid = parents.ppid[uint32(pid)]
	}
	parents.Unlock()
	// Windows doesn't reparent orphans: a parent that exited leaves its PID in the child's entry,
	// and that PID may since belong to another process, which is no ancestor
	if ppid != 0 && !startedBefore(int(ppid), pid) {
		return 0
	}
	return int(ppid)
}

// startedBefore says whether process a started before process b. True when either can't be
// opened: such a process can't be matched by its program either.
func startedBefore(a, b int) bool {
	ta, okA := startTime(a)
	tb, okB := startTime(b)
	if !okA || !okB {
		return true
	}
	return ta < tb
}

func startTime(pid int) (int64, bool) {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return 0, false
	}
	defer windows.CloseHandle(h)
	var created, exited, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(h, &created, &exited, &kernel, &user); err != nil {
		return 0, false
	}
	return created.Nanoseconds(), true
}

func snapshotParents() map[uint32]uint32 {
	snap, err := windows.CreateToolhelp32Snapshot(windows.TH32CS_SNAPPROCESS, 0)
	if err != nil {
		return nil
	}
	defer windows.CloseHandle(snap)
	m := make(map[uint32]uint32, 512)
	var e windows.ProcessEntry32
	e.Size = uint32(unsafe.Sizeof(e))
	for err = windows.Process32First(snap, &e); err == nil; err = windows.Process32Next(snap, &e) {
		m[e.ProcessID] = e.ParentProcessID
	}
	return m
}
