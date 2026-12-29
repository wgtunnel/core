package splitengine

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"
)

// The sock_diag groups that announce destroyed UDP sockets, from linux/sock_diag.h.
const (
	sknlgrpInetUDPDestroy  = 2
	sknlgrpInet6UDPDestroy = 4
)

// WatchUDPCloses reports each UDP socket the kernel destroys to closed, by its local address and
// port, and calls lost when notices may have been dropped. It needs CAP_NET_ADMIN. stop ends the
// watch once no callback is running.
func WatchUDPCloses(closed func(netip.AddrPort), lost func()) (stop func(), err error) {
	c, err := netlink.Dial(unix.NETLINK_SOCK_DIAG, nil)
	if err != nil {
		return nil, err
	}
	for _, g := range []uint32{sknlgrpInetUDPDestroy, sknlgrpInet6UDPDestroy} {
		if err := c.JoinGroup(g); err != nil {
			_ = c.Close()
			return nil, fmt.Errorf("join sock_diag group %d: %w", g, err)
		}
	}
	// Every UDP socket on the host is announced, and a burst of closes must not overrun
	_ = c.SetReadBuffer(1 << 20)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			msgs, err := c.Receive()
			if errors.Is(err, unix.ENOBUFS) {
				lost()
				continue
			}
			if err != nil {
				return
			}
			for _, m := range msgs {
				if m.Header.Type != unix.SOCK_DIAG_BY_FAMILY {
					continue
				}
				if src, ok := destroyedSource(m.Data); ok {
					closed(src)
				}
			}
		}
	}()
	return func() {
		_ = c.Close()
		<-done
	}, nil
}

// destroyedSource reads the local address and port of an inet_diag_msg.
func destroyedSource(b []byte) (netip.AddrPort, bool) {
	if len(b) < 72 {
		return netip.AddrPort{}, false
	}
	port := binary.BigEndian.Uint16(b[4:6])
	switch b[0] {
	case unix.AF_INET:
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte(b[8:12])), port), true
	case unix.AF_INET6:
		return netip.AddrPortFrom(netip.AddrFrom16([16]byte(b[8:24])).Unmap(), port), true
	}
	return netip.AddrPort{}, false
}
