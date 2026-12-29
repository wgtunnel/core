package splitengine

import (
	"net"
	"os"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// A socket bound to an interface (IP_BOUND_IF, as the TUN) is found like any other: the socket
// list matches by address and port. lo0 stands in for the TUN.
func TestLookupBoundSocket(t *testing.T) {
	lo, err := net.InterfaceByName("lo0")
	if err != nil {
		t.Fatal(err)
	}
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_BOUND_IF, lo.Index)
		}); err != nil {
			return err
		}
		return serr
	}}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			defer c.Close()
			_, _ = c.Read(make([]byte, 1))
		}
	}()
	c, err := d.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	u, err := d.Dial("udp4", srv.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	l, err := NewOwnerLookup()
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []Flow{
		{Proto: protoTCP, Src: c.LocalAddr().(*net.TCPAddr).AddrPort(), Dst: c.RemoteAddr().(*net.TCPAddr).AddrPort()},
		{Proto: protoUDP, Src: u.LocalAddr().(*net.UDPAddr).AddrPort(), Dst: u.RemoteAddr().(*net.UDPAddr).AddrPort()},
	} {
		if o, err := l.Lookup(f); err != nil || o.PID != os.Getpid() {
			t.Errorf("proto %d: owner %+v, %v; want this process", f.Proto, o, err)
		}
	}
}
