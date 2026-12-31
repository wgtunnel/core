//go:build windows

package ping

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	iphlpapi            = windows.NewLazySystemDLL("iphlpapi.dll")
	procIcmpCreateFile  = iphlpapi.NewProc("IcmpCreateFile")
	procIcmp6CreateFile = iphlpapi.NewProc("Icmp6CreateFile")
	procIcmpSendEcho2   = iphlpapi.NewProc("IcmpSendEcho2")
	procIcmp6SendEcho2  = iphlpapi.NewProc("Icmp6SendEcho2")
	procIcmpCloseHandle = iphlpapi.NewProc("IcmpCloseHandle")
)

// Offsets of Status in ICMP_ECHO_REPLY and in the packed ICMPV6_ECHO_REPLY
const (
	statusOffsetV4 = 4
	statusOffsetV6 = 26
	ipSuccess      = 0
)

// The ICMP helper API needs no raw socket or privileges, and its replies aren't dropped by
// Windows Firewall as replies to a raw socket can be
type pinger struct {
	handle windows.Handle
	addr   netip.Addr
	reply  []byte
}

func newPinger(addr netip.Addr) (*pinger, error) {
	create := procIcmpCreateFile
	if addr.Is6() {
		create = procIcmp6CreateFile
	}
	h, _, err := create.Call()
	if windows.Handle(h) == windows.InvalidHandle {
		return nil, fmt.Errorf("create ICMP handle: %w", err)
	}
	// Room for the reply struct, the echoed payload, an ICMP error and the IO status block
	return &pinger{handle: windows.Handle(h), addr: addr, reply: make([]byte, 256+payloadSize)}, nil
}

func (p *pinger) echo(_ uint16, timeout time.Duration) (time.Duration, error) {
	payload := make([]byte, payloadSize)
	start := time.Now()
	var n uintptr
	var err error
	var statusOffset int
	if p.addr.Is4() {
		a := p.addr.As4()
		n, _, err = procIcmpSendEcho2.Call(
			uintptr(p.handle), 0, 0, 0,
			// IPAddr holds the address in network order
			uintptr(binary.LittleEndian.Uint32(a[:])),
			uintptr(unsafe.Pointer(&payload[0])), uintptr(len(payload)), 0,
			uintptr(unsafe.Pointer(&p.reply[0])), uintptr(len(p.reply)),
			uintptr(timeout.Milliseconds()),
		)
		statusOffset = statusOffsetV4
	} else {
		source := windows.RawSockaddrInet6{Family: windows.AF_INET6}
		dest := windows.RawSockaddrInet6{Family: windows.AF_INET6, Addr: p.addr.As16()}
		n, _, err = procIcmp6SendEcho2.Call(
			uintptr(p.handle), 0, 0, 0,
			uintptr(unsafe.Pointer(&source)), uintptr(unsafe.Pointer(&dest)),
			uintptr(unsafe.Pointer(&payload[0])), uintptr(len(payload)), 0,
			uintptr(unsafe.Pointer(&p.reply[0])), uintptr(len(p.reply)),
			uintptr(timeout.Milliseconds()),
		)
		statusOffset = statusOffsetV6
	}
	rtt := time.Since(start)
	if n == 0 {
		return 0, err
	}
	if status := binary.LittleEndian.Uint32(p.reply[statusOffset:]); status != ipSuccess {
		return 0, fmt.Errorf("status %d", status)
	}
	return rtt, nil
}

func (p *pinger) close() {
	_, _, _ = procIcmpCloseHandle.Call(uintptr(p.handle))
}
