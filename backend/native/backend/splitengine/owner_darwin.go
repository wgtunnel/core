package splitengine

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// OwnerLookup finds a flow's process in the kernel's socket list, which says for each socket
// the process that last used it.
type OwnerLookup struct {
	mu                                       sync.Mutex
	lookups, failures, scans, totalNs, maxNs atomic.Int64
}

func NewOwnerLookup() (*OwnerLookup, error) {
	if _, err := unix.SysctlRaw("net.inet.tcp.pcblist_n"); err != nil {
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

// The socket list's records, from xnu's netinet/in_pcb.h and sys/socketvar.h. The structures are
// packed to 4 bytes, and each record starts with its length and kind.
const (
	xsoSocket = 0x001
	xsoInpcb  = 0x010

	inpIPv4 = 0x1
	inpIPv6 = 0x2

	// xinpcb_n
	inpFport   = 16
	inpLport   = 18
	inpVflag   = 44
	inpFaddr   = 48 // 16 bytes; an IPv4 address in the last 4
	inpLaddr   = 64
	inpMinSize = 80

	// xsocket_n
	soLastPID  = 68
	soEPID     = 72
	soMinSize  = 76
	xinpgenLen = 24
)

func (l *OwnerLookup) lookup(f Flow) (Owner, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	name := "net.inet.tcp.pcblist_n"
	if f.Proto == protoUDP {
		name = "net.inet.udp.pcblist_n"
	}
	l.scans.Add(1)
	buf, err := unix.SysctlRaw(name)
	if err != nil {
		return Owner{}, err
	}
	pid, ok := findSocket(buf, f)
	if !ok {
		return Owner{}, errNotFound
	}
	return Owner{PID: pid, Exe: ExePath(pid)}, nil
}

// pcb is a socket list entry, as much of it as matching needs.
type pcb struct {
	lport, fport uint16
	laddr, faddr netip.Addr
	pid          int
}

// findSocket finds the flow's socket: for TCP the one with both ends, for UDP the connected one
// or else one bound to the app's port on its address or any.
func findSocket(buf []byte, f Flow) (int, bool) {
	if len(buf) < xinpgenLen {
		return 0, false
	}
	v4 := f.Src.Addr().Is4()
	var cur *pcb
	unconnected := 0
	match := func(p *pcb) (exact bool) {
		if p.lport != f.Src.Port() || !p.laddr.IsValid() {
			return false
		}
		if p.laddr.IsUnspecified() || p.laddr == f.Src.Addr() {
			if p.fport == f.Dst.Port() && p.faddr == f.Dst.Addr() {
				return true
			}
			if f.Proto == protoUDP && p.fport == 0 && unconnected == 0 {
				unconnected = p.pid
			}
		}
		return false
	}
	off := int(binary.NativeEndian.Uint32(buf[0:4]))
	for off+8 <= len(buf)-xinpgenLen {
		n := int(binary.NativeEndian.Uint32(buf[off:]))
		kind := binary.NativeEndian.Uint32(buf[off+4:])
		if n < 8 || off+n > len(buf) {
			break
		}
		rec := buf[off : off+n]
		switch kind {
		case xsoInpcb:
			cur = nil
			if n >= inpMinSize {
				cur = parseInpcb(rec, v4)
			}
		case xsoSocket:
			if cur != nil && n >= soMinSize {
				pid := int(binary.NativeEndian.Uint32(rec[soEPID:]))
				if pid <= 0 {
					pid = int(binary.NativeEndian.Uint32(rec[soLastPID:]))
				}
				cur.pid = pid
				if cur.pid > 0 && match(cur) {
					return cur.pid, true
				}
			}
			cur = nil
		}
		off += (n + 7) &^ 7
	}
	if unconnected > 0 {
		return unconnected, true
	}
	return 0, false
}

// parseInpcb reads an xinpcb_n for an IPv4 or IPv6 flow. A dual-stack socket keeps an IPv4 end
// in the last 4 bytes of the address and says so in its flags.
func parseInpcb(rec []byte, v4 bool) *pcb {
	vflag := rec[inpVflag]
	p := &pcb{
		fport: binary.BigEndian.Uint16(rec[inpFport:]),
		lport: binary.BigEndian.Uint16(rec[inpLport:]),
	}
	switch {
	case v4 && vflag&inpIPv4 != 0:
		p.faddr = netip.AddrFrom4([4]byte(rec[inpFaddr+12 : inpFaddr+16]))
		p.laddr = netip.AddrFrom4([4]byte(rec[inpLaddr+12 : inpLaddr+16]))
	case !v4 && vflag&inpIPv6 != 0:
		p.faddr = netip.AddrFrom16([16]byte(rec[inpFaddr : inpFaddr+16]))
		p.laddr = netip.AddrFrom16([16]byte(rec[inpLaddr : inpLaddr+16]))
	default:
		return nil
	}
	return p
}

// ExePath is the file a process was started from, as proc_pidpath gives it.
func ExePath(pid int) string {
	const (
		procInfoCallPIDInfo = 2
		procPIDPathInfo     = 11
		maxPathLen          = 4 * 1024
	)
	buf := make([]byte, maxPathLen)
	// The call returns 0 rather than the length: the path ends at its NUL
	_, _, errno := unix.Syscall6(unix.SYS_PROC_INFO, procInfoCallPIDInfo, uintptr(pid), procPIDPathInfo, 0,
		uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if errno != 0 {
		return ""
	}
	if i := bytes.IndexByte(buf, 0); i >= 0 {
		buf = buf[:i]
	}
	return string(buf)
}

// ParentPID is a process's parent.
func ParentPID(pid int) int {
	kp, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return 0
	}
	return int(kp.Eproc.Ppid)
}
