//go:build vmtest && linux

package appsplit

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/wgtunnel/backend/bind"
	"github.com/wgtunnel/backend/log"
	"github.com/wgtunnel/backend/splitengine"
	"github.com/wgtunnel/backend/vpn/firewall/osfirewall/firewallmgr"
	"github.com/wgtunnel/backend/vpn/router"
	"github.com/wgtunnel/backend/vpn/router/osrouter"
	"golang.org/x/crypto/curve25519"
)

// The split tunneling benchmark compares an excluded app's traffic with no tunnel and bypassing
// through the userspace engine. The wireguard mode tunnels the
// same traffic through amneziawg-go to a kernel WireGuard peer in the netns, as the cost bypassing
// is weighed against. Root on the test VM, with the
// "internet" netns from vm-inet.sh: go test -c -tags vmtest ./appsplit, then
// sudo ./appsplit.test -test.run 'TestSplitBench$' -test.v

const (
	benchTarget = "203.0.113.10:5201"
	benchClient = "/tmp/splitbench-client"
	benchSecs   = 5
)

type benchResult struct {
	ConnectP50, ConnectP95 time.Duration
	RTTP50, UDPRTTP50      time.Duration
	UDPLost                int
	Up1, Down1, Up4, Down4 float64 // Mbit/s
	Bytes                  int64
}

func TestSplitBenchServer(t *testing.T) {
	if os.Getenv("SPLITBENCH_SERVE") == "" {
		t.Skip("server for TestSplitBench")
	}
	ln, err := net.Listen("tcp", ":5201")
	if err != nil {
		t.Fatal(err)
	}
	// Bound to the target, so replies come from the address the client sent to
	pc, err := net.ListenPacket("udp", benchTarget)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		go serveBench(c)
	}
}

func serveBench(c net.Conn) {
	defer c.Close()
	mode := make([]byte, 1)
	if _, err := io.ReadFull(c, mode); err != nil {
		return
	}
	switch mode[0] {
	case 'e':
		b := make([]byte, 1)
		for {
			if _, err := io.ReadFull(c, b); err != nil {
				return
			}
			if _, err := c.Write(b); err != nil {
				return
			}
		}
	case 'u':
		_, _ = io.Copy(io.Discard, c)
	case 'd':
		b := make([]byte, 128<<10)
		for {
			if _, err := c.Write(b); err != nil {
				return
			}
		}
	}
}

func TestSplitBenchClient(t *testing.T) {
	if os.Getenv("SPLITBENCH_CLIENT") == "" {
		t.Skip("client for TestSplitBench")
	}
	var r benchResult
	dial := func(mode byte) net.Conn {
		c, err := net.DialTimeout("tcp", benchTarget, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.Write([]byte{mode}); err != nil {
			t.Fatal(err)
		}
		return c
	}

	var connects []time.Duration
	for range 200 {
		start := time.Now()
		c, err := net.DialTimeout("tcp", benchTarget, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		connects = append(connects, time.Since(start))
		_, _ = c.Write([]byte{'c'})
		c.Close()
	}
	r.ConnectP50, r.ConnectP95 = pct(connects, 50), pct(connects, 95)

	c := dial('e')
	var rtts []time.Duration
	b := make([]byte, 1)
	for range 2000 {
		start := time.Now()
		if _, err := c.Write(b); err != nil {
			t.Fatal(err)
		}
		if _, err := io.ReadFull(c, b); err != nil {
			t.Fatal(err)
		}
		rtts = append(rtts, time.Since(start))
	}
	c.Close()
	r.RTTP50 = pct(rtts, 50)

	u, err := net.Dial("udp", benchTarget)
	if err != nil {
		t.Fatal(err)
	}
	var urtts []time.Duration
	ub := make([]byte, 64)
	for range 500 {
		start := time.Now()
		_, _ = u.Write(ub)
		_ = u.SetReadDeadline(time.Now().Add(time.Second))
		if _, err := u.Read(ub); err != nil {
			if r.UDPLost++; r.UDPLost >= 5 && len(urtts) == 0 {
				break // UDP doesn't get through at all
			}
			continue
		}
		urtts = append(urtts, time.Since(start))
	}
	u.Close()
	if len(urtts) > 0 {
		r.UDPRTTP50 = pct(urtts, 50)
	}

	stream := func(streams int, up bool) float64 {
		var wg sync.WaitGroup
		var mu sync.Mutex
		var total int64
		deadline := time.Now().Add(benchSecs * time.Second)
		for range streams {
			wg.Add(1)
			go func() {
				defer wg.Done()
				mode := byte('d')
				if up {
					mode = 'u'
				}
				c := dial(mode)
				defer c.Close()
				_ = c.SetDeadline(deadline)
				buf := make([]byte, 128<<10)
				var n int64
				for {
					var k int
					var err error
					if up {
						k, err = c.Write(buf)
					} else {
						k, err = c.Read(buf)
					}
					n += int64(k)
					if err != nil {
						break
					}
				}
				mu.Lock()
				total += n
				mu.Unlock()
			}()
		}
		wg.Wait()
		r.Bytes += total
		return float64(total) * 8 / benchSecs / 1e6
	}
	r.Up1, r.Down1 = stream(1, true), stream(1, false)
	r.Up4, r.Down4 = stream(4, true), stream(4, false)

	out, _ := json.Marshal(r)
	fmt.Println("RESULT " + string(out))
}

func pct(d []time.Duration, p int) time.Duration {
	s := slices.Clone(d)
	slices.Sort(s)
	return s[(len(s)-1)*p/100]
}

// busyJiffies is the CPU time the whole machine has spent not idle.
func busyJiffies(t *testing.T) int64 {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		t.Fatal(err)
	}
	f := strings.Fields(strings.SplitN(string(b), "\n", 2)[0])[1:]
	var busy int64
	for i, v := range f {
		n, _ := strconv.ParseInt(v, 10, 64)
		if i != 3 && i != 4 { // idle, iowait
			busy += n
		}
	}
	return busy
}

func selfCPU() time.Duration {
	var ru syscall.Rusage
	_ = syscall.Getrusage(syscall.RUSAGE_SELF, &ru)
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

type benchRun struct {
	mode                        string
	r                           benchResult
	machineCPU, selfCPU, client time.Duration
	lookups                     splitengine.LookupStats
}

func TestSplitBench(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cp", self, benchClient).CombinedOutput(); err != nil {
		t.Fatalf("copy client: %v %s", err, out)
	}
	srv := exec.Command("ip", "netns", "exec", "inet", self, "-test.run", "^TestSplitBenchServer$")
	srv.Env = append(os.Environ(), "SPLITBENCH_SERVE=1")
	if err := srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = srv.Process.Kill(); _ = srv.Wait() }()
	for i := 0; ; i++ {
		if c, err := net.DialTimeout("tcp", benchTarget, time.Second); err == nil {
			c.Close()
			break
		}
		if i == 20 {
			t.Fatal("bench server unreachable: is vm-inet.sh up?")
		}
		time.Sleep(250 * time.Millisecond)
	}

	modes := strings.Fields(os.Getenv("SPLITBENCH_MODES"))
	if len(modes) == 0 {
		modes = []string{"direct", "wireguard", "engine"}
	}
	var runs []benchRun
	for _, m := range modes {
		runs = append(runs, benchMode(t, m))
	}
	t.Logf("%-7s %9s %9s %8s %8s %4s %8s %8s %8s %8s %8s %8s %8s %s",
		"mode", "conn p50", "conn p95", "rtt", "udp rtt", "lost", "up1", "down1", "up4", "down4", "cpu/GB", "proc/GB", "cli/GB", "lookups")
	for _, x := range runs {
		gb := float64(x.r.Bytes) / 1e9
		per := func(d time.Duration) string { return fmt.Sprintf("%.2fs", d.Seconds()/gb) }
		lk := ""
		if x.lookups.Lookups > 0 {
			lk = fmt.Sprintf("%d (%d failed, %d scans) mean %v max %v", x.lookups.Lookups, x.lookups.Failures, x.lookups.ProcScans,
				(x.lookups.Total / time.Duration(x.lookups.Lookups)).Round(time.Microsecond), x.lookups.Max.Round(time.Microsecond))
		}
		t.Logf("%-7s %9v %9v %8v %8v %4d %8.0f %8.0f %8.0f %8.0f %8s %8s %8s %s", x.mode,
			x.r.ConnectP50.Round(time.Microsecond), x.r.ConnectP95.Round(time.Microsecond), x.r.RTTP50.Round(time.Microsecond),
			x.r.UDPRTTP50.Round(time.Microsecond), x.r.UDPLost, x.r.Up1, x.r.Down1, x.r.Up4, x.r.Down4,
			per(x.machineCPU), per(x.selfCPU), per(x.client), lk)
	}
}

func benchMode(t *testing.T, mode string) benchRun {
	run := benchRun{mode: mode}
	var drain tun.Device
	var lookup *splitengine.OwnerLookup
	if mode != "direct" {
		const iface = "wgbench0"
		dev, err := tun.CreateTUN(iface, 1420)
		if err != nil {
			t.Fatal(err)
		}
		defer dev.Close()
		fw, err := firewallmgr.Get()
		if err != nil {
			t.Fatal(err)
		}
		rt, err := osrouter.New(iface, fw, dev)
		if err != nil {
			t.Fatal(err)
		}
		defer rt.Close()
		if err := rt.Set(&router.Config{
			TunnelAddrs: []netip.Prefix{netip.MustParsePrefix("10.66.0.2/32")},
			DNS:         []netip.Addr{netip.MustParseAddr("10.64.0.1")},
			Routes:      []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")},
			MTU:         1420,
		}); err != nil {
			t.Fatal(err)
		}
		drain = dev
		switch mode {
		case "wireguard":
			wg := benchWireGuard(t, dev)
			defer wg()
			drain = nil
		case "engine":
			lookup, err = splitengine.NewOwnerLookup()
			if err != nil {
				t.Fatal(err)
			}
			defer lookup.Close()
			eng := splitengine.New(dev, bypassDial())
			eng.SetPolicy(&policy{mode: ModeExclude, split: compileApps([]App{{KindExecutable, benchClient}}), block: compileApps(nil), lookup: lookup, self: os.Getpid()})
			drain = eng
		default:
			t.Fatalf("unknown mode %s", mode)
		}
		// WireGuard's place: read what the tunnel gets, and drop it
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		go func() {
			if drain == nil {
				return
			}
			n := drain.BatchSize()
			bufs := make([][]byte, n)
			for i := range bufs {
				bufs[i] = make([]byte, 65535+16)
			}
			sizes := make([]int, n)
			for ctx.Err() == nil {
				if _, err := drain.Read(bufs, sizes, 16); err != nil {
					return
				}
			}
		}()
	}

	cpu0, self0 := busyJiffies(t), selfCPU()
	cl := exec.Command(benchClient, "-test.run", "^TestSplitBenchClient$", "-test.v")
	cl.Env = append(os.Environ(), "SPLITBENCH_CLIENT=1")
	out, err := cl.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cl.Stderr = os.Stderr
	if err := cl.Start(); err != nil {
		t.Fatal(err)
	}
	var lines []string
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		line := sc.Text()
		lines = append(lines, line)
		if s, ok := strings.CutPrefix(line, "RESULT "); ok {
			if err := json.Unmarshal([]byte(s), &run.r); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := cl.Wait(); err != nil {
		t.Fatalf("%s client: %v\n%s", mode, err, strings.Join(lines, "\n"))
	}
	run.machineCPU = time.Duration(busyJiffies(t)-cpu0) * 10 * time.Millisecond
	run.selfCPU = selfCPU() - self0
	run.client = cl.ProcessState.UserTime() + cl.ProcessState.SystemTime()
	if lookup != nil {
		run.lookups = lookup.Stats()
	}
	return run
}

// benchWireGuard runs amneziawg-go on dev with a kernel WireGuard peer in the inet netns that
// owns 10.66.0.1 and fd00:66::1 and routes the tunnel addresses back. It returns the teardown.
func benchWireGuard(t *testing.T, dev tun.Device) func() {
	key := func() (priv, pub []byte) {
		priv = make([]byte, 32)
		if _, err := rand.Read(priv); err != nil {
			t.Fatal(err)
		}
		priv[0] &= 248
		priv[31] = priv[31]&127 | 64
		pub, err := curve25519.X25519(priv, curve25519.Basepoint)
		if err != nil {
			t.Fatal(err)
		}
		return priv, pub
	}
	cPriv, cPub := key()
	sPriv, sPub := key()
	ns := func(stdin string, args ...string) {
		cmd := exec.Command("ip", append([]string{"netns", "exec", "inet"}, args...)...)
		cmd.Stdin = strings.NewReader(stdin)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v: %v %s", args, err, out)
		}
	}
	ns("", "ip", "link", "add", "wgsrv", "type", "wireguard")
	ns(base64.StdEncoding.EncodeToString(sPriv), "wg", "set", "wgsrv", "listen-port", "51820", "private-key", "/dev/stdin",
		"peer", base64.StdEncoding.EncodeToString(cPub), "allowed-ips", "10.66.0.2/32,fd00:66::2/128")
	ns("", "ip", "addr", "add", "10.66.0.1/32", "dev", "wgsrv")
	ns("", "ip", "link", "set", "wgsrv", "up")
	ns("", "ip", "route", "add", "10.66.0.2/32", "dev", "wgsrv")
	ns("", "ip", "addr", "add", "fd00:66::1/128", "dev", "wgsrv")
	ns("", "ip", "route", "add", "fd00:66::2/128", "dev", "wgsrv")

	d := device.NewDevice(dev, bind.NewBind(false), log.WithTag("bench").DeviceLogger(), func(device.StatusCode) {})
	useRelease(dev, d)
	if err := d.IpcSet(fmt.Sprintf("private_key=%s\npublic_key=%s\nendpoint=10.99.0.2:51820\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\n",
		hex.EncodeToString(cPriv), hex.EncodeToString(sPub))); err != nil {
		t.Fatal(err)
	}
	if err := d.Up(); err != nil {
		t.Fatal(err)
	}
	return func() {
		d.Close()
		_ = exec.Command("ip", "netns", "exec", "inet", "ip", "link", "del", "wgsrv").Run()
	}
}
