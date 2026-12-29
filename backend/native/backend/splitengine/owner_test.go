//go:build linux || darwin || windows

package splitengine

import (
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func flowOf(t *testing.T, proto uint8, local, remote net.Addr) Flow {
	t.Helper()
	ap := func(a net.Addr) netip.AddrPort {
		switch a := a.(type) {
		case *net.TCPAddr:
			return a.AddrPort()
		case *net.UDPAddr:
			return a.AddrPort()
		}
		t.Fatalf("addr %T", a)
		return netip.AddrPort{}
	}
	l, r := ap(local), ap(remote)
	return Flow{Proto: proto, Src: netip.AddrPortFrom(l.Addr().Unmap(), l.Port()), Dst: netip.AddrPortFrom(r.Addr().Unmap(), r.Port())}
}

func checkOwner(t *testing.T, l *OwnerLookup, f Flow) {
	t.Helper()
	o, err := l.Lookup(f)
	if err != nil {
		t.Fatalf("%v: %v", f, err)
	}
	exe, _ := os.Executable()
	if o.PID != os.Getpid() || !samePath(o.Exe, exe) {
		t.Errorf("%v: owner %+v, want pid %d exe %s", f, o, os.Getpid(), exe)
	}
}

// samePath compares paths after links: macOS reports /private/var for /var.
func samePath(a, b string) bool {
	ra, err1 := filepath.EvalSymlinks(a)
	rb, err2 := filepath.EvalSymlinks(b)
	if err1 != nil || err2 != nil {
		return strings.EqualFold(a, b)
	}
	return strings.EqualFold(ra, rb)
}

func TestOwnerLookup(t *testing.T) {
	l, err := NewOwnerLookup()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	t.Run("tcp", func(t *testing.T) {
		ln, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		c, err := net.Dial("tcp4", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		checkOwner(t, l, flowOf(t, protoTCP, c.LocalAddr(), c.RemoteAddr()))
	})

	t.Run("tcp dual-stack socket, IPv4 flow", func(t *testing.T) {
		ln, err := net.Listen("tcp", "[::]:0")
		if err != nil {
			t.Skip("no IPv6:", err)
		}
		defer ln.Close()
		port := ln.Addr().(*net.TCPAddr).Port
		c, err := net.Dial("tcp4", net.JoinHostPort("127.0.0.1", itoa(port)))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		s, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		checkOwner(t, l, flowOf(t, protoTCP, s.LocalAddr(), s.RemoteAddr()))
	})

	t.Run("udp connected", func(t *testing.T) {
		c, err := net.Dial("udp4", "127.0.0.1:9")
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		checkOwner(t, l, flowOf(t, protoUDP, c.LocalAddr(), c.RemoteAddr()))
	})

	t.Run("udp unconnected", func(t *testing.T) {
		c, err := net.ListenUDP("udp4", &net.UDPAddr{})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		port := c.LocalAddr().(*net.UDPAddr).Port
		f := Flow{Proto: protoUDP, Src: netip.MustParseAddrPort("127.0.0.1:" + itoa(port)), Dst: netip.MustParseAddrPort("127.0.0.1:9")}
		checkOwner(t, l, f)
	})

	t.Run("unknown", func(t *testing.T) {
		f := Flow{Proto: protoTCP, Src: netip.MustParseAddrPort("127.0.0.1:1"), Dst: netip.MustParseAddrPort("127.0.0.1:2")}
		if o, err := l.Lookup(f); err == nil {
			t.Errorf("found %+v for a socket that doesn't exist", o)
		}
	})

	if s := l.Stats(); s.Lookups > 0 {
		t.Logf("%d lookups, %d failed, %d /proc scans, mean %v, max %v", s.Lookups, s.Failures, s.ProcScans, s.Total/time.Duration(s.Lookups), s.Max)
	}
}

func TestParentPID(t *testing.T) {
	if got := ParentPID(os.Getpid()); got != os.Getppid() {
		t.Errorf("parentPID = %d, want %d", got, os.Getppid())
	}
}
