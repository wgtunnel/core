package splitengine

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
)

// The owner lookup on a busy desktop: child processes hold a few hundred open files each, like
// browsers and Electron apps, and open sockets on request, so every lookup is for a new socket
// as it is in real use.

const childFDs = 300

// TestOwnerChild is the child process, run by startChild. It holds childFDs files open and
// answers "tcp ADDR" with a new connection's local address, and "udp ADDR" with the local
// address of its one UDP socket after sending to ADDR from it.
func TestOwnerChild(t *testing.T) {
	n, err := strconv.Atoi(os.Getenv("OWNER_CHILD_FDS"))
	if err != nil {
		t.Skip("child process only")
	}
	var keep []any
	for range n {
		f, err := os.Open(os.DevNull)
		if err != nil {
			fmt.Println("err", err)
			return
		}
		keep = append(keep, f)
	}
	files := keep[:n:n]
	var udp *net.UDPConn
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		kind, addr, _ := strings.Cut(in.Text(), " ")
		switch kind {
		case "close":
			// Frees the fd of file i, so the next socket takes its number
			i, _ := strconv.Atoi(addr)
			files[i].(*os.File).Close()
			fmt.Println("ok")
		case "listen":
			// A UDP socket bound to every address, like a local resolver
			l, err := net.ListenUDP("udp4", &net.UDPAddr{})
			if err != nil {
				fmt.Println("err", err)
				continue
			}
			keep = append(keep, l)
			fmt.Println(l.LocalAddr().(*net.UDPAddr).Port)
		case "file":
			// Fills the lowest free fd with a file
			f, _ := os.Open(os.DevNull)
			keep = append(keep, f)
			fmt.Println("ok")
		case "tcp":
			c, err := net.Dial("tcp4", addr)
			if err != nil {
				fmt.Println("err", err)
				continue
			}
			keep = append(keep, c)
			fmt.Println(c.LocalAddr())
		case "udp":
			if udp == nil {
				if udp, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}); err != nil {
					fmt.Println("err", err)
					continue
				}
			}
			to, _ := net.ResolveUDPAddr("udp4", addr)
			if _, err := udp.WriteTo([]byte{0}, to); err != nil {
				fmt.Println("err", err)
				continue
			}
			fmt.Println(udp.LocalAddr())
		}
	}
	_ = keep
}

type child struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Scanner
}

func startChild(tb testing.TB, fds int) *child {
	tb.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestOwnerChild$")
	cmd.Env = append(os.Environ(), "OWNER_CHILD_FDS="+strconv.Itoa(fds))
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { in.Close(); cmd.Wait() })
	return &child{cmd, in, bufio.NewScanner(out)}
}

func (c *child) pid() int { return c.cmd.Process.Pid }

func (c *child) do(tb testing.TB, cmd string) {
	tb.Helper()
	fmt.Fprintln(c.in, cmd)
	if !c.out.Scan() || c.out.Text() != "ok" {
		tb.Fatalf("child %s: %s", cmd, c.out.Text())
	}
}

// open has the child open a socket to dst and returns the flow as the TUN would see it.
func (c *child) open(tb testing.TB, proto uint8, dst string) Flow {
	tb.Helper()
	kind := "tcp"
	if proto == protoUDP {
		kind = "udp"
	}
	fmt.Fprintln(c.in, kind, dst)
	if !c.out.Scan() {
		tb.Fatal("child gone")
	}
	src, err := netip.ParseAddrPort(c.out.Text())
	if err != nil {
		tb.Fatalf("child: %s", c.out.Text())
	}
	return Flow{Proto: proto, Src: src, Dst: netip.MustParseAddrPort(dst)}
}

func tcpSink(tb testing.TB) string {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		tb.Fatal(err)
	}
	tb.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
		}
	}()
	return ln.Addr().String()
}

func mustOwner(tb testing.TB, l *OwnerLookup, f Flow, pid int) {
	o, err := l.Lookup(f)
	if err != nil || o.PID != pid {
		tb.Fatalf("%v: owner %d %v, want %d", f, o.PID, err, pid)
	}
}

// The lookup's guesses (fds where a new socket most likely is, and skipping fds that weren't
// sockets) can miss when fd numbers are reused. Whatever the order of events, the owner found must
// be the right process.
func TestOwnerLookupFDReuse(t *testing.T) {
	sink := tcpSink(t)
	a, b := startChild(t, 50), startChild(t, 50)
	l, err := NewOwnerLookup()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	check := func(c *child, proto uint8) {
		t.Helper()
		dst := sink
		if proto == protoUDP {
			dst = "127.0.0.1:19999"
		}
		mustOwner(t, l, c.open(t, proto, dst), c.pid())
	}
	check(a, protoTCP)
	check(b, protoTCP)
	steps := []struct {
		name string
		do   func()
	}{
		{"next fd", func() { check(a, protoTCP) }},
		{"other app", func() { check(b, protoTCP) }},
		{"into a gap", func() { a.do(t, "close 10"); check(a, protoTCP) }},
		{"into the lower of two gaps", func() { a.do(t, "close 20"); a.do(t, "close 15"); check(a, protoTCP) }},
		{"the higher gap", func() { check(a, protoTCP) }},
		{"a gap filled by a file first", func() { a.do(t, "close 30"); a.do(t, "file"); check(a, protoTCP) }},
		// fd 40 was read as a file: its number now holds a socket, which only the full scan finds
		{"an fd read as a file reused", func() {
			check(a, protoTCP)
			a.do(t, "close 40")
			check(a, protoTCP)
		}},
		{"far past the last fd", func() {
			for range probePast + 2 {
				a.do(t, "file")
			}
			check(a, protoTCP)
		}},
		{"udp after tcp", func() { check(a, protoUDP) }},
		{"same udp socket", func() { check(a, protoUDP) }},
		{"back and forth", func() {
			for range 5 {
				check(b, protoTCP)
				check(a, protoTCP)
			}
		}},
	}
	for _, s := range steps {
		before := l.Stats().ProcScans
		s.do()
		// Each was found without scanning every process
		if n := l.Stats().ProcScans - before; n != 0 {
			t.Errorf("%s: %d full scans", s.name, n)
		}
	}
}

// The kernel finds a UDP socket the way it delivers a datagram, with the remote end first. Asked
// the other way round, a socket bound to every address on the flow's destination port matches:
// a local resolver would own every app's DNS.
func TestOwnerLookupUDPNotTheListener(t *testing.T) {
	resolver := startChild(t, 0)
	fmt.Fprintln(resolver.in, "listen")
	if !resolver.out.Scan() {
		t.Fatal("child gone")
	}
	port := resolver.out.Text()
	c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	dst := netip.MustParseAddrPort("127.0.0.1:" + port)
	if _, err := c.WriteToUDPAddrPort([]byte{0}, dst); err != nil {
		t.Fatal(err)
	}
	l, err := NewOwnerLookup()
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	f := Flow{Proto: protoUDP, Src: c.LocalAddr().(*net.UDPAddr).AddrPort(), Dst: dst}
	mustOwner(t, l, f, os.Getpid())
}

func BenchmarkOwnerLookup(b *testing.B) {
	sink := tcpSink(b)
	newLookup := func(b *testing.B) *OwnerLookup {
		l, err := NewOwnerLookup()
		if err != nil {
			b.Fatal(err)
		}
		b.Cleanup(func() {
			l.Close()
		})
		return l
	}

	// A browser opening many connections: its process owned the last flow too
	b.Run("same app, new connections", func(b *testing.B) {
		c := startChild(b, childFDs)
		l := newLookup(b)
		mustOwner(b, l, c.open(b, protoTCP, sink), c.pid())
		b.ResetTimer()
		for range b.N {
			b.StopTimer()
			f := c.open(b, protoTCP, sink)
			b.StartTimer()
			mustOwner(b, l, f, c.pid())
		}
	})

	// Apps taking turns, more of them than the recent list holds: each lookup is from a process
	// that isn't recent. The worst case.
	b.Run("many apps taking turns", func(b *testing.B) {
		const apps = recentOwners + 8
		cs := make([]*child, apps)
		for i := range cs {
			cs[i] = startChild(b, childFDs)
		}
		l := newLookup(b)
		for _, c := range cs {
			mustOwner(b, l, c.open(b, protoTCP, sink), c.pid())
		}
		b.ResetTimer()
		for i := range b.N {
			c := cs[i%apps]
			b.StopTimer()
			f := c.open(b, protoTCP, sink)
			b.StartTimer()
			mustOwner(b, l, f, c.pid())
		}
	})

	// curl, git, ssh: a process started since the last look makes its first connection. Run
	// with a small -benchtime, as each round starts a process.
	b.Run("new process, first connection", func(b *testing.B) {
		l := newLookup(b)
		warm := startChild(b, childFDs)
		mustOwner(b, l, warm.open(b, protoTCP, sink), warm.pid())
		b.ResetTimer()
		for range b.N {
			b.StopTimer()
			c := startChild(b, childFDs)
			f := c.open(b, protoTCP, sink)
			b.StartTimer()
			mustOwner(b, l, f, c.pid())
			b.StopTimer()
			c.in.Close()
			c.cmd.Wait()
			b.StartTimer()
		}
		b.ReportMetric(float64(l.scans.Load())/float64(b.N), "scans/op")
	})

	// QUIC, games, torrents: one UDP socket, a new flow for each peer
	b.Run("one udp socket, new peers", func(b *testing.B) {
		c := startChild(b, childFDs)
		other := startChild(b, childFDs)
		l := newLookup(b)
		port := 20000
		mustOwner(b, l, c.open(b, protoUDP, "127.0.0.1:19999"), c.pid())
		b.ResetTimer()
		for i := range b.N {
			b.StopTimer()
			port++
			f := c.open(b, protoUDP, fmt.Sprintf("127.0.0.1:%d", port))
			// Another app in between, so the socket's owner isn't simply the last one found
			if i%2 == 0 {
				mustOwner(b, l, other.open(b, protoTCP, sink), other.pid())
			}
			b.StartTimer()
			mustOwner(b, l, f, c.pid())
		}
	})
}
