package bypass

import (
	"context"
	"errors"
	"net"
	"os"
	"syscall"
	"testing"

	"github.com/wgtunnel/backend/vpn/firewall/mark"
	"golang.org/x/sys/unix"
)

// A nearly full range still yields its last free port, and a full one says so.
func TestBindPortRange6Sweeps(t *testing.T) {
	r := mark.PortRange{First: 49100, Last: 49103}
	sock := func() int {
		fd, err := unix.Socket(unix.AF_INET6, unix.SOCK_DGRAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { unix.Close(fd) })
		return fd
	}
	seen := map[int]bool{}
	for i := 0; i < 4; i++ {
		fd := sock()
		if err := BindPortRange6(uintptr(fd), r, false); err != nil {
			t.Fatalf("socket %d: %v", i, err)
		}
		sa, _ := unix.Getsockname(fd)
		seen[sa.(*unix.SockaddrInet6).Port] = true
	}
	if len(seen) != 4 {
		t.Fatalf("ports %v, want all 4 of the range", seen)
	}
	if err := BindPortRange6(uintptr(sock()), r, false); !errors.Is(err, errNoPort) {
		t.Fatalf("full range: %v, want errNoPort", err)
	}
}

// With reuse, XNU binds a port a live connection uses, and connecting from it to the same
// destination fails with EADDRINUSE. RetryAddrInUse dials again on a new port.
func TestReusedPortClashIsRetried(t *testing.T) {
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		t.Skip("no IPv6 loopback:", err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { c.Close() })
		}
	}()
	one := mark.PortRange{First: 49110, Last: 49110}
	dialer := func(r mark.PortRange) *net.Dialer {
		return &net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
			var serr error
			if err := c.Control(func(fd uintptr) { serr = BindPortRange6(fd, r, true) }); err != nil {
				return err
			}
			return serr
		}}
	}
	first, err := dialer(one).Dial("tcp6", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { first.Close() })
	// Only the port in use to pick: the clash itself
	if _, err := dialer(one).Dial("tcp6", ln.Addr().String()); !errors.Is(err, unix.EADDRINUSE) {
		t.Fatalf("second dial from the same port: %v, want EADDRINUSE", err)
	}
}

// RetryAddrInUse dials again only on EADDRINUSE, and a bounded number of times.
func TestRetryAddrInUse(t *testing.T) {
	inUse := &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", unix.EADDRINUSE)}
	var dials int
	fail := func(n int, err error) func(context.Context, string, string) (net.Conn, error) {
		dials = 0
		return func(context.Context, string, string) (net.Conn, error) {
			dials++
			if dials <= n {
				return nil, err
			}
			return &net.TCPConn{}, nil
		}
	}
	if _, err := RetryAddrInUse(fail(2, inUse))(context.Background(), "tcp6", "x"); err != nil || dials != 3 {
		t.Fatalf("two clashes: err %v after %d dials, want a connection on the third", err, dials)
	}
	if _, err := RetryAddrInUse(fail(5, inUse))(context.Background(), "tcp6", "x"); !errors.Is(err, unix.EADDRINUSE) || dials != addrInUseTries {
		t.Fatalf("clashes every time: err %v after %d dials, want EADDRINUSE after %d", err, dials, addrInUseTries)
	}
	refused := &net.OpError{Op: "dial", Err: os.NewSyscallError("connect", unix.ECONNREFUSED)}
	if _, err := RetryAddrInUse(fail(5, refused))(context.Background(), "tcp6", "x"); err == nil || dials != 1 {
		t.Fatalf("refused: err %v after %d dials, want one dial", err, dials)
	}
}
