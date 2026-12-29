//go:build vmtest

package appsplit

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Shared by the VM end-to-end tests: a server that answers with the sender's address, and apps
// that ask it, as separate processes.

// prepareUDP sets up an app's UDP socket before it's used, on platforms that need it
var prepareUDP = func(net.Conn) {}

// The app binaries, elsewhere on Windows
var (
	e2eListed = "/tmp/e2e-listed"
	e2eOther  = "/tmp/e2e-other"
)

const (
	seenTunnel  = "SEEN 10.66.0.2"
	seenTunnel6 = "SEEN fd00:66::2"
	refused     = "ERR refused"
)

// TestE2EServer answers each line on TCP, and each datagram, with the sender's address.
func TestE2EServer(t *testing.T) {
	if os.Getenv("E2E_SERVE") == "" {
		t.Skip("server for the end-to-end tests")
	}
	ln, err := net.Listen("tcp", ":7000")
	if err != nil {
		t.Fatal(err)
	}
	udp := []string{"203.0.113.10:7001", "10.66.0.1:53"}
	if v := os.Getenv("E2E_UDP"); v != "" {
		udp = strings.Split(v, ",")
	}
	for _, addr := range udp {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			t.Fatal(err)
		}
		go serveWhoUDP(pc)
	}
	sink, err := net.Listen("tcp", ":7002")
	if err != nil {
		t.Fatal(err)
	}
	go serveSink(sink)
	serveWho(ln)
}

// The sink counts the bytes it receives from each address, which "count <address>" on the who
// port reports.
var (
	sinkMu    sync.Mutex
	sinkBytes = map[string]int64{}
)

func serveSink(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			ip := netip.MustParseAddrPort(c.RemoteAddr().String()).Addr().Unmap().String()
			buf := make([]byte, 64<<10)
			for {
				n, err := c.Read(buf)
				sinkMu.Lock()
				sinkBytes[ip] += int64(n)
				sinkMu.Unlock()
				if err != nil {
					return
				}
			}
		}()
	}
}

func serveWho(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer c.Close()
			ip := netip.MustParseAddrPort(c.RemoteAddr().String()).Addr().Unmap()
			sc := bufio.NewScanner(c)
			for sc.Scan() {
				reply := ip.String()
				if from, ok := strings.CutPrefix(sc.Text(), "count "); ok {
					sinkMu.Lock()
					reply = strconv.FormatInt(sinkBytes[from], 10)
					sinkMu.Unlock()
				}
				if _, err := c.Write([]byte(reply + "\n")); err != nil {
					return
				}
			}
		}()
	}
}

func serveWhoUDP(pc net.PacketConn) {
	buf := make([]byte, 2048)
	for {
		_, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		ip := netip.MustParseAddrPort(from.String()).Addr().Unmap()
		_, _ = pc.WriteTo([]byte(ip.String()+"\n"), from)
	}
}

// TestE2EApp is an app: E2E_ARGS is "tcp|udp|hold|spawn <address>". It prints RESULT lines.
func TestE2EApp(t *testing.T) {
	args := strings.Fields(os.Getenv("E2E_ARGS"))
	if len(args) != 2 {
		t.Skip("app for TestVMEndToEnd")
	}
	switch args[0] {
	case "tcp":
		c, err := net.DialTimeout("tcp", args[1], 3*time.Second)
		if err != nil {
			fmt.Println("RESULT", classify(err))
			return
		}
		defer c.Close()
		fmt.Println("RESULT", who(c))
	case "udp":
		c, err := net.Dial("udp", args[1])
		if err != nil {
			fmt.Println("RESULT", classify(err))
			return
		}
		defer c.Close()
		prepareUDP(c)
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write([]byte("who")); err != nil {
			fmt.Println("RESULT", classify(err))
			return
		}
		buf := make([]byte, 128)
		n, err := c.Read(buf)
		if err != nil {
			fmt.Println("RESULT", classify(err))
			return
		}
		fmt.Println("RESULT SEEN", strings.TrimSpace(string(buf[:n])))
	case "hold":
		// One connection asked twice, with a line on stdin in between
		c, err := net.DialTimeout("tcp", args[1], 3*time.Second)
		if err != nil {
			fmt.Println("RESULT", classify(err))
			return
		}
		defer c.Close()
		fmt.Println("RESULT", who(c))
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
		fmt.Println("RESULT", who(c))
	case "stream":
		streamApp(args[1])
	case "spawn":
		cmd := exec.Command(e2eOther, "-test.run", "^TestE2EApp$")
		cmd.Env = append(os.Environ(), "E2E_ARGS=tcp "+args[1])
		cmd.Stdout = os.Stdout
		_ = cmd.Run()
	}
}

func who(c net.Conn) string {
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte("who\n")); err != nil {
		return classify(err)
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return classify(err)
	}
	return "SEEN " + strings.TrimSpace(line)
}

func classify(err error) string {
	var ne net.Error
	msg := err.Error()
	switch {
	// Windows: WSAECONNREFUSED, WSAECONNRESET
	case strings.Contains(msg, "actively refused"):
		return "ERR refused"
	case strings.Contains(msg, "forcibly closed"):
		return "ERR reset"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "ERR refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "ERR reset"
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return "ERR unreachable"
	case errors.Is(err, io.EOF):
		return "ERR eof"
	case errors.As(err, &ne) && ne.Timeout():
		return "ERR timeout"
	}
	return "ERR other: " + err.Error()
}

// runApp runs an app binary once and returns its RESULT.
func runApp(t *testing.T, bin, args string) string {
	t.Helper()
	cmd := exec.Command(bin, "-test.run", "^TestE2EApp$")
	cmd.Env = append(os.Environ(), "E2E_ARGS="+args)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("%s %s: %v\n%s", bin, args, err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if r, ok := strings.CutPrefix(line, "RESULT "); ok {
			return r
		}
	}
	t.Fatalf("%s %s: no result\n%s", bin, args, out)
	return ""
}

type holdApp struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
	out   *bufio.Scanner
}

func startHold(t *testing.T, bin, dst string) (*holdApp, string) {
	t.Helper()
	cmd := exec.Command(bin, "-test.run", "^TestE2EApp$")
	cmd.Env = append(os.Environ(), "E2E_ARGS=hold "+dst)
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	h := &holdApp{cmd: cmd, stdin: stdin, out: bufio.NewScanner(stdout)}
	return h, h.next(t)
}

func (h *holdApp) next(t *testing.T) string {
	t.Helper()
	for h.out.Scan() {
		if r, ok := strings.CutPrefix(h.out.Text(), "RESULT "); ok {
			return r
		}
	}
	t.Fatal("hold app ended without a result")
	return ""
}

func (h *holdApp) again(t *testing.T) string {
	t.Helper()
	_, _ = h.stdin.Write([]byte("\n"))
	r := h.next(t)
	_ = h.cmd.Wait()
	return r
}

func ping(addr string) bool {
	return exec.Command("ping", "-c1", "-W2", addr).Run() == nil
}

type e2eCheck struct {
	bin, args, want string
}

// e2eExpect runs each check's app and compares its result.
func e2eExpect(t *testing.T, step string, checks ...e2eCheck) {
	t.Helper()
	for _, c := range checks {
		name := filepath.Base(c.bin)
		got := runApp(t, c.bin, c.args)
		if got != c.want {
			t.Errorf("%s: %s %s = %q, want %q", step, name, c.args, got, c.want)
		} else {
			t.Logf("%s: %s %s = %q", step, name, c.args, got)
		}
	}
}

// streamConns is how many connections the stream app writes on at once.
const streamConns = 32

// streamApp writes to the sink on streamConns connections until every one fails, printing
// RESULT STREAMING once all are open and RESULT ENDED with the first error.
func streamApp(addr string) {
	var wg sync.WaitGroup
	var first atomic.Value
	chunk := make([]byte, 16<<10)
	conns := make([]net.Conn, 0, streamConns)
	for range streamConns {
		c, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			fmt.Println("RESULT", classify(err))
			return
		}
		conns = append(conns, c)
	}
	fmt.Println("RESULT STREAMING")
	for _, c := range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
				if _, err := c.Write(chunk); err != nil {
					first.CompareAndSwap(nil, classify(err))
					return
				}
			}
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
		fmt.Println("RESULT ENDED", first.Load())
	case <-time.After(30 * time.Second):
		fmt.Println("RESULT STILL STREAMING")
	}
}

// streamLeakCheck streams from many bypassed connections while the kill switch turns on, then
// checks that no more bytes reach the sink from the bypass address once the call returns.
// dial reaches the real server for the counts, past the tunnel where a peer stands in for it.
func streamLeakCheck(t *testing.T, app, sinkAddr, whoAddr, bypassIP string, dial func(network, address string) (net.Conn, error), lockdown func(bool) error) {
	t.Helper()
	count := func() int64 {
		t.Helper()
		c, err := dial("tcp", whoAddr)
		if err != nil {
			t.Fatalf("count: %v", err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		if _, err := c.Write([]byte("count " + bypassIP + "\n")); err != nil {
			t.Fatalf("count: %v", err)
		}
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			t.Fatalf("count: %v", err)
		}
		n, err := strconv.ParseInt(strings.TrimSpace(line), 10, 64)
		if err != nil {
			t.Fatalf("count %q: %v", line, err)
		}
		return n
	}
	cmd := exec.Command(app, "-test.run", "^TestE2EApp$")
	cmd.Env = append(os.Environ(), "E2E_ARGS=stream "+sinkAddr)
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	results := make(chan string, 4)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			if r, ok := strings.CutPrefix(sc.Text(), "RESULT "); ok {
				results <- r
			}
		}
		close(results)
	}()
	if r := <-results; r != "STREAMING" {
		t.Fatalf("stream app: %q", r)
	}
	time.Sleep(time.Second)
	before := count()
	if before == 0 {
		t.Fatal("stream: nothing reached the sink from the bypass address")
	}
	if err := lockdown(true); err != nil {
		t.Fatal(err)
	}
	at := count()
	var ended string
	select {
	case ended = <-results:
	case <-time.After(10 * time.Second):
		ended = "not within 10s"
	}
	time.Sleep(2 * time.Second)
	after := count()
	if after != at {
		t.Errorf("stream: %d bytes from the bypass address reached the sink after the kill switch went on", after-at)
	} else {
		t.Logf("stream: %d connections, %d KiB through bypass before the kill switch, nothing after; app %q",
			streamConns, at>>10, ended)
	}
	if !strings.HasPrefix(ended, "ENDED") {
		t.Errorf("stream app after the kill switch: %q", ended)
	}
	if err := lockdown(false); err != nil {
		t.Fatal(err)
	}
}
