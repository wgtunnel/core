//go:build darwin

package bypass

import (
	"context"
	"errors"
	"math/rand/v2"
	"net"

	"github.com/wgtunnel/backend/vpn/firewall/mark"
	"golang.org/x/sys/unix"
)

// portTries bounds the search for a free port, which only misses when most of the range is
// held (open sockets, TIME_WAIT).
const portTries = 64

var errNoPort = errors.New("bypass: no free local port in the range")

// BindPortRange6 binds an unbound IPv6 socket to a free local port in r, for pf to pass by port
// (see mark.DarwinBootstrapPorts6). IPv4 sockets, which pf tells apart by tos, and sockets
// already bound are left alone. It must run before connect, as a dialer's Control does.
//
// With reuse, a port left in TIME_WAIT by an earlier connection can be bound again, for TCP churn
// that would otherwise fill the range. XNU then refuses only a socket bound to the same exact
// address, so a port a live connection uses can be picked too: connecting from it to that
// connection's destination fails with EADDRINUSE, and the caller dials again (see
// RetryAddrInUse).
func BindPortRange6(fd uintptr, r mark.PortRange, reuse bool) error {
	sa, err := unix.Getsockname(int(fd))
	if err != nil {
		return err
	}
	cur, ok := sa.(*unix.SockaddrInet6)
	if !ok || cur.Port != 0 {
		return nil
	}
	if reuse {
		_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
	}
	n := int(r.Last-r.First) + 1
	try := func(port int) (bool, error) {
		err := unix.Bind(int(fd), &unix.SockaddrInet6{Port: port, ZoneId: cur.ZoneId})
		if err == nil {
			return true, nil
		}
		if !errors.Is(err, unix.EADDRINUSE) {
			return false, err
		}
		return false, nil
	}
	for range portTries {
		if ok, err := try(int(r.First) + rand.IntN(n)); ok || err != nil {
			return err
		}
	}
	// Random picks keep missing when the range is nearly full: every port once, from a random one
	start := rand.IntN(n)
	for i := range n {
		if ok, err := try(int(r.First) + (start+i)%n); ok || err != nil {
			return err
		}
	}
	return errNoPort
}

// addrInUseTries bounds RetryAddrInUse. Each retry picks a new random port, and a clash needs a
// live connection to the same destination from the port picked.
const addrInUseTries = 3

// RetryAddrInUse dials again when connect fails with EADDRINUSE, which BindPortRange6 with reuse
// can cause. Each dial binds a new port.
func RetryAddrInUse(dial func(ctx context.Context, network, address string) (net.Conn, error)) func(ctx context.Context, network, address string) (net.Conn, error) {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		for try := 1; ; try++ {
			c, err := dial(ctx, network, address)
			if err == nil || try >= addrInUseTries || !errors.Is(err, unix.EADDRINUSE) || ctx.Err() != nil {
				return c, err
			}
		}
	}
}
