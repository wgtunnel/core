package splitengine

import (
	"net"
	"os"
	"os/exec"
	"slices"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestNewPIDsAcrossTheWrap(t *testing.T) {
	pids := []int{1, 5, 9, 100, 200, 4000, 4175686}
	cases := []struct {
		seen, last int
		want       []int
	}{
		// No wrap: those after the mark, newest first
		{100, 200, []int{4175686, 4000, 200}},
		{200, 300, []int{4175686, 4000}},
		// Wrapped: the small ones up to last are the newest, then those above the mark
		{4100000, 9, []int{9, 5, 1, 4175686}},
		{4175686, 5, []int{5, 1}},
	}
	for _, c := range cases {
		if got := newPIDs(pids, c.seen, c.last); !slices.Equal(got, c.want) {
			t.Errorf("seen %d last %d: got %v, want %v", c.seen, c.last, got, c.want)
		}
	}
}

func TestLastPID(t *testing.T) {
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		t.Skip(err)
	}
	if got := lastPID(); got <= 0 {
		t.Fatalf("lastPID() = %d", got)
	}
}

// A socket bound to the TUN (SO_BINDTODEVICE) is found when the query names the interface, as
// LookupOn does, and missed without it. lo stands in for the TUN. Needs CAP_NET_RAW to bind, as
// under unshare -Urn.
func TestLookupOnBoundSocket(t *testing.T) {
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
	d := net.Dialer{Control: func(_, _ string, c syscall.RawConn) error {
		var serr error
		if err := c.Control(func(fd uintptr) {
			serr = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, "lo")
		}); err != nil {
			return err
		}
		return serr
	}}
	c, err := d.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Skip("can't bind to a device here:", err)
	}
	defer c.Close()
	l, err := NewOwnerLookup()
	if err != nil {
		t.Skip("no sock_diag:", err)
	}
	lo, err := net.InterfaceByName("lo")
	if err != nil {
		t.Fatal(err)
	}
	f := Flow{
		Proto: protoTCP,
		Src:   c.LocalAddr().(*net.TCPAddr).AddrPort(),
		Dst:   c.RemoteAddr().(*net.TCPAddr).AddrPort(),
	}
	if o, err := l.LookupOn(f, uint32(lo.Index)); err != nil || o.PID != os.Getpid() {
		t.Fatalf("with the interface: owner %+v, %v; want this process", o, err)
	}
	if _, err := l.Lookup(f); err == nil {
		t.Fatal("found without the interface: the kernel matched a bound socket to no interface")
	}

	// UDP, which the kernel looks up as it delivers a datagram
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
	uf := Flow{
		Proto: protoUDP,
		Src:   u.LocalAddr().(*net.UDPAddr).AddrPort(),
		Dst:   u.RemoteAddr().(*net.UDPAddr).AddrPort(),
	}
	if o, err := l.LookupOn(uf, uint32(lo.Index)); err != nil || o.PID != os.Getpid() {
		t.Fatalf("UDP with the interface: owner %+v, %v; want this process", o, err)
	}
}
