package splitengine

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

// appTUN is a TUN whose other end is a gVisor stack standing in for the host's apps: what they
// send is read from the TUN, and what's written to the TUN reaches them.
type appTUN struct {
	stk    *stack.Stack
	ep     *channel.Endpoint
	events chan tun.Event
	ctx    context.Context
	cancel context.CancelFunc

	mu      sync.Mutex
	written [][]byte
}

var (
	appV4 = netip.MustParseAddr("10.66.0.2")
	appV6 = netip.MustParseAddr("fd00:66::2")
)

func newAppTUN(t *testing.T) *appTUN {
	t.Helper()
	stk := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4},
	})
	ep := channel.New(256, 1420, "")
	if err := stk.CreateNIC(1, ep); err != nil {
		t.Fatal(err)
	}
	for _, a := range []netip.Addr{appV4, appV6} {
		proto := ipv4.ProtocolNumber
		if a.Is6() {
			proto = ipv6.ProtocolNumber
		}
		if err := stk.AddProtocolAddress(1, tcpip.ProtocolAddress{
			Protocol:          proto,
			AddressWithPrefix: tcpip.AddrFromSlice(a.AsSlice()).WithPrefix(),
		}, stack.AddressProperties{}); err != nil {
			t.Fatal(err)
		}
	}
	stk.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: 1},
		{Destination: header.IPv6EmptySubnet, NIC: 1},
	})
	ctx, cancel := context.WithCancel(context.Background())
	a := &appTUN{stk: stk, ep: ep, events: make(chan tun.Event, 1), ctx: ctx, cancel: cancel}
	t.Cleanup(func() { cancel(); stk.Close() })
	return a
}

func (a *appTUN) File() *os.File           { return nil }
func (a *appTUN) MTU() (int, error)        { return 1420, nil }
func (a *appTUN) Name() (string, error)    { return "apptun", nil }
func (a *appTUN) Events() <-chan tun.Event { return a.events }
func (a *appTUN) BatchSize() int           { return 1 }
func (a *appTUN) Close() error             { a.cancel(); return nil }

func (a *appTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	pkt := a.ep.ReadContext(a.ctx)
	if pkt == nil {
		return 0, os.ErrClosed
	}
	v := pkt.ToView()
	pkt.DecRef()
	sizes[0] = copy(bufs[0][offset:], v.AsSlice())
	v.Release()
	return 1, nil
}

func (a *appTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		p := append([]byte(nil), b[offset:]...)
		a.mu.Lock()
		a.written = append(a.written, p)
		a.mu.Unlock()
		proto := header.IPv4ProtocolNumber
		if p[0]>>4 == 6 {
			proto = header.IPv6ProtocolNumber
		}
		pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
		a.ep.InjectInbound(proto, pkb)
		pkb.DecRef()
	}
	return len(bufs), nil
}

// sawICMPUnreachable reports whether a port unreachable went back to the apps.
func (a *appTUN) sawICMPUnreachable() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, p := range a.written {
		if p[0]>>4 == 4 && p[9] == 1 && len(p) > 21 && p[20] == 3 && p[21] == 3 {
			return true
		}
	}
	return false
}

type testPolicy struct {
	decide  func(Flow) Verdict
	unknown Verdict
}

func (p testPolicy) Decide(f Flow) Verdict { return p.decide(f) }
func (p testPolicy) Unknown() Verdict      { return p.unknown }

func all(v Verdict) testPolicy {
	return testPolicy{decide: func(Flow) Verdict { return v }, unknown: Tunnel}
}

// harness runs an engine over an appTUN and collects what it sends into the tunnel.
type harness struct {
	app      *appTUN
	eng      *Engine
	mu       sync.Mutex
	tunneled []Flow
	packets  [][]byte // what reached the tunnel, in order
}

// decideOnReadPath runs harnesses without a release, so flows are decided on the read path, the
// engine's fallback. TestReadPathDecisions sets it.
var decideOnReadPath bool

// start reads the engine as WireGuard does, and takes held packets as WireGuard's release does.
func (h *harness) start(t *testing.T) {
	t.Cleanup(func() { _ = h.eng.Close() })
	if !decideOnReadPath {
		h.eng.SetRelease(h.record)
	}
	go func() {
		bufs := [][]byte{make([]byte, 65535+16)}
		sizes := []int{0}
		for {
			n, err := h.eng.Read(bufs, sizes, 16)
			if err != nil {
				return
			}
			for i := range n {
				h.record(bufs[i][16 : 16+sizes[i]])
			}
		}
	}()
}

func (h *harness) record(pkt []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.packets = append(h.packets, append([]byte(nil), pkt...))
	if f, ok := parseFlow(pkt); ok {
		h.tunneled = append(h.tunneled, f)
	}
}

// newHarness bypasses through dial, which defaults to a local echo server whatever the address.
func newHarness(t *testing.T, dial DialFunc) *harness {
	t.Helper()
	if dial == nil {
		addr := echoServer(t)
		dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			if network == "udp" {
				return d.DialContext(ctx, "udp", udpEchoServer(t))
			}
			return d.DialContext(ctx, network, addr)
		}
	}
	h := &harness{app: newAppTUN(t)}
	h.eng = New(h.app, dial)
	h.start(t)
	return h
}

func (h *harness) tunneledCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.tunneled)
}

func echoServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); c.Close() }()
		}
	}()
	return ln.Addr().String()
}

func udpEchoServer(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
	return pc.LocalAddr().String()
}

func (h *harness) dialTCP(t *testing.T, dst string) (*gonet.TCPConn, error) {
	t.Helper()
	ap := netip.MustParseAddrPort(dst)
	proto := ipv4.ProtocolNumber
	if ap.Addr().Is6() {
		proto = ipv6.ProtocolNumber
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return gonet.DialContextTCP(ctx, h.app.stk, tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(ap.Addr().AsSlice()), Port: ap.Port()}, proto)
}

func (h *harness) dialUDP(t *testing.T, dst string) *gonet.UDPConn {
	t.Helper()
	ap := netip.MustParseAddrPort(dst)
	proto := ipv4.ProtocolNumber
	if ap.Addr().Is6() {
		proto = ipv6.ProtocolNumber
	}
	c, err := gonet.DialUDP(h.app.stk, nil, &tcpip.FullAddress{NIC: 1, Addr: tcpip.AddrFromSlice(ap.Addr().AsSlice()), Port: ap.Port()}, proto)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func echo(t *testing.T, c net.Conn, msg string) error {
	t.Helper()
	// Generous: a megabyte takes milliseconds, but up to ten seconds under the race detector on
	// macOS, where every atomic in gVisor's TCP workers goes through it.
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	// Write while reading: the echo comes back before the whole message is sent, and buffers
	// along the way may hold less than the message
	werr := make(chan error, 1)
	go func() {
		_, err := c.Write([]byte(msg))
		werr <- err
	}()
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(c, buf); err != nil {
		return err
	}
	if err := <-werr; err != nil {
		return err
	}
	if string(buf) != msg {
		t.Fatalf("echo %q, want %q", buf, msg)
	}
	return nil
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestNoPolicyPassesThrough(t *testing.T) {
	h := newHarness(t, nil)
	go func() { _, _ = h.dialTCP(t, "203.0.113.5:80") }()
	waitFor(t, "SYN in the tunnel", func() bool { return h.tunneledCount() > 0 })
	if s := h.eng.Stats(); s.Tunneled+s.Bypassed+s.Blocked != 0 {
		t.Fatalf("flows decided without a policy: %+v", s)
	}
}

func TestTunnel(t *testing.T) {
	h := newHarness(t, nil)
	h.eng.SetPolicy(all(Tunnel))
	go func() { _, _ = h.dialTCP(t, "203.0.113.5:80") }()
	waitFor(t, "SYN in the tunnel", func() bool { return h.tunneledCount() > 0 })
	if s := h.eng.Stats(); s.Tunneled != 1 {
		t.Fatalf("stats %+v", s)
	}
}

func TestBypassTCP(t *testing.T) {
	for _, dst := range []string{"203.0.113.5:80", "[2001:db8::5]:443"} {
		h := newHarness(t, nil)
		h.eng.SetPolicy(all(Bypass))
		c, err := h.dialTCP(t, dst)
		if err != nil {
			t.Fatalf("%s: dial: %v", dst, err)
		}
		if err := echo(t, c, "hello through the bypass"); err != nil {
			t.Fatalf("%s: %v", dst, err)
		}
		big := string(make([]byte, 1<<20))
		if err := echo(t, c, big); err != nil {
			t.Fatalf("%s: 1 MiB: %v", dst, err)
		}
		if n := h.tunneledCount(); n != 0 {
			t.Fatalf("%s: %d packets reached the tunnel", dst, n)
		}
		if s := h.eng.Stats(); s.Bypassed != 1 || s.Relays != 1 {
			t.Fatalf("%s: stats %+v", dst, s)
		}
		c.Close()
		waitFor(t, "relay to end", func() bool { return h.eng.Stats().Relays == 0 })
	}
}

func TestBypassUDP(t *testing.T) {
	h := newHarness(t, nil)
	h.eng.SetPolicy(all(Bypass))
	c := h.dialUDP(t, "203.0.113.5:53")
	if err := echo(t, c, "query"); err != nil {
		t.Fatal(err)
	}
	if n := h.tunneledCount(); n != 0 {
		t.Fatalf("%d packets reached the tunnel", n)
	}
}

func TestBypassRefusedResetsApp(t *testing.T) {
	h := newHarness(t, func(context.Context, string, string) (net.Conn, error) {
		return nil, errors.New("refused")
	})
	h.eng.SetPolicy(all(Bypass))
	start := time.Now()
	if _, err := h.dialTCP(t, "203.0.113.5:80"); err == nil {
		t.Fatal("connected through a refused dial")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("refusal took %v", time.Since(start))
	}
}

func TestBlockRejects(t *testing.T) {
	h := newHarness(t, nil)
	h.eng.SetPolicy(all(Block))
	start := time.Now()
	if _, err := h.dialTCP(t, "203.0.113.5:80"); err == nil {
		t.Fatal("connected while blocked")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatalf("block took %v to fail", time.Since(start))
	}
	c := h.dialUDP(t, "203.0.113.5:53")
	_, _ = c.Write([]byte("query"))
	waitFor(t, "port unreachable", h.app.sawICMPUnreachable)
	if n := h.tunneledCount(); n != 0 {
		t.Fatalf("%d blocked packets reached the tunnel", n)
	}
}

func TestPolicyChangeCutsBypass(t *testing.T) {
	h := newHarness(t, nil)
	h.eng.SetPolicy(all(Bypass))
	c, err := h.dialTCP(t, "203.0.113.5:80")
	if err != nil {
		t.Fatal(err)
	}
	if err := echo(t, c, "before"); err != nil {
		t.Fatal(err)
	}

	// The same verdict keeps the connection
	h.eng.SetPolicy(all(Bypass))
	if err := echo(t, c, "still bypassed"); err != nil {
		t.Fatalf("connection cut although still bypassed: %v", err)
	}

	// The kill switch going on, or a rule change, cuts it
	h.eng.SetPolicy(all(Block))
	if err := echo(t, c, "after"); err == nil {
		t.Fatal("bypassed connection survived a block")
	}
	waitFor(t, "relay to end", func() bool { return h.eng.Stats().Relays == 0 })
	if _, err := h.dialTCP(t, "203.0.113.5:80"); err == nil {
		t.Fatal("new connection made while blocked")
	}
}

func TestClearingPolicyCutsBypass(t *testing.T) {
	h := newHarness(t, nil)
	h.eng.SetPolicy(all(Bypass))
	c, err := h.dialTCP(t, "203.0.113.5:80")
	if err != nil {
		t.Fatal(err)
	}
	// Established on both sides first. Cut mid-handshake, the app's next packets follow the new
	// verdict instead, and the far end resets them.
	waitFor(t, "relay", func() bool { return h.eng.Stats().Relays == 1 })
	h.eng.SetPolicy(nil)
	time.Sleep(100 * time.Millisecond) // the reset on its way to the app
	start := time.Now()
	if err := echo(t, c, "after"); err == nil {
		t.Fatal("bypassed connection survived clearing the rules")
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("the app learned of the cut after %v, not from a reset", d)
	}
}

func TestFragmentsFollowTheirFlow(t *testing.T) {
	first := udp4(0x2000, 7)
	later := udp4(0x0010, 7)
	other := udp4(0x0010, 8)
	icmpPkt := udp4(0, 9)
	icmpPkt[9] = 1

	for _, v := range []Verdict{Tunnel, Bypass, Block} {
		h := newHarness(t, nil)
		// Decided on the read path, so route gives the verdict; held fragments: TestHeldFragments
		h.eng.release.Store(nil)
		p := all(v)
		p.unknown = Block
		h.eng.SetPolicy(p)
		if got := h.eng.route(p, first); got != (v == Tunnel) {
			t.Errorf("%v: first fragment tunneled=%v", v, got)
		}
		if got := h.eng.route(p, later); got != (v == Tunnel) {
			t.Errorf("%v: later fragment tunneled=%v", v, got)
		}
		if h.eng.route(p, other) {
			t.Errorf("%v: fragment of an unseen datagram tunneled, want Unknown (block)", v)
		}
		if h.eng.route(p, icmpPkt) {
			t.Errorf("%v: ICMP tunneled, want Unknown (block)", v)
		}
		p.unknown = Tunnel
		if !h.eng.route(p, icmpPkt) {
			t.Errorf("%v: ICMP not tunneled with Unknown tunnel", v)
		}
	}
}

// udp4 is an IPv4 UDP packet from the app, with the given flags and fragment offset and IP id.
func udp4(frag uint16, id byte) []byte {
	p := make([]byte, 36)
	p[0] = 0x45
	p[3] = 36
	p[5] = id
	p[6], p[7] = byte(frag>>8), byte(frag)
	p[8] = 64
	p[9] = protoUDP
	copy(p[12:16], appV4.AsSlice())
	copy(p[16:20], []byte{203, 0, 113, 5})
	p[20], p[21] = 0xc3, 0x50
	p[22], p[23] = 0x00, 0x35
	p[25] = 16
	return p
}

// A table full of live flows stays bounded and keeps deciding new flows, without walking the
// table for each.
func TestFullFlowTable(t *testing.T) {
	e := newHarness(t, nil).eng
	e.release.Store(nil)
	var decided atomic.Int64
	p := testPolicy{decide: func(Flow) Verdict { decided.Add(1); return Tunnel }}
	flow := func(i int) Flow {
		return Flow{Proto: protoUDP,
			Src: netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 66, byte(i >> 16), byte(i >> 8)}), uint16(i)),
			Dst: netip.MustParseAddrPort("203.0.113.5:53")}
	}
	start := time.Now()
	for i := range maxFlows + 5000 {
		if v, _ := e.verdict(p, packetInfo{flow: flow(i)}, nil); v != Tunnel {
			t.Fatal("wrong verdict")
		}
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("filling past the cap took %v", d)
	}
	if n := len(e.flows); n > maxFlows {
		t.Fatalf("%d flows kept, cap %d", n, maxFlows)
	}
	// A flow past the cap is decided per packet; one kept isn't decided again
	before := decided.Load()
	e.verdict(p, packetInfo{flow: flow(1)}, nil)
	if decided.Load() != before {
		t.Error("a kept flow was decided again")
	}
}

func tcp4(flags byte) []byte {
	p := make([]byte, 40)
	p[0] = 0x45
	p[3] = 40
	p[8] = 64
	p[9] = protoTCP
	copy(p[12:16], appV4.AsSlice())
	copy(p[16:20], []byte{203, 0, 113, 6})
	p[20], p[21] = 0xc3, 0x51
	p[22], p[23] = 0x01, 0xbb
	p[32] = 0x50
	p[33] = flags
	return p
}

// A new TCP connection on an earlier connection's ports, which may be another app's, is decided
// afresh at its SYN instead of taking the earlier verdict. The packets after the SYN keep it.
func TestNewConnectionOnSamePortsIsDecidedAgain(t *testing.T) {
	h := newHarness(t, nil)
	h.eng.release.Store(nil)
	var asked atomic.Int32
	p := testPolicy{decide: func(Flow) Verdict {
		if asked.Add(1) == 1 {
			return Bypass
		}
		return Tunnel
	}, unknown: Tunnel}
	h.eng.SetPolicy(p)
	if h.eng.route(p, tcp4(tcpSYN)) {
		t.Fatal("first connection tunneled, want bypassed")
	}
	if h.eng.route(p, tcp4(tcpACK)) || h.eng.route(p, tcp4(tcpSYN|tcpACK)) || asked.Load() != 1 {
		t.Fatalf("packets after the SYN didn't keep its verdict (asked %d times)", asked.Load())
	}
	if !h.eng.route(p, tcp4(tcpSYN)) || asked.Load() != 2 {
		t.Fatalf("new connection on the same ports kept the earlier bypass (asked %d times)", asked.Load())
	}
	if !h.eng.route(p, tcp4(tcpACK)) {
		t.Fatal("the new connection's packets didn't follow its verdict")
	}
}

// relayFor reports whether a relay is open for a UDP flow from port.
func (h *harness) relayFor(port uint16) bool {
	h.eng.mu.Lock()
	defer h.eng.mu.Unlock()
	for r := range h.eng.relays {
		if r.flow.Proto == protoUDP && r.flow.Src.Port() == port {
			return true
		}
	}
	return false
}

// A UDP socket that closes takes its bypass with it: its relay ends, and the next packet from its
// port, maybe another app's socket, is decided afresh. Other ports keep theirs.
func TestClosedUDPSocketForgetsBypass(t *testing.T) {
	h := newHarness(t, nil)
	var asked atomic.Int32
	h.eng.SetPolicy(testPolicy{decide: func(Flow) Verdict { asked.Add(1); return Bypass }, unknown: Tunnel})
	closing, other := h.dialUDP(t, "203.0.113.5:53"), h.dialUDP(t, "203.0.113.5:53")
	for _, c := range []net.Conn{closing, other} {
		if err := echo(t, c, "query"); err != nil {
			t.Fatal(err)
		}
	}
	closingPort := uint16(closing.LocalAddr().(*net.UDPAddr).Port)
	otherPort := uint16(other.LocalAddr().(*net.UDPAddr).Port)
	waitFor(t, "both relays", func() bool { return h.relayFor(closingPort) && h.relayFor(otherPort) })
	before := asked.Load()

	// Bound to every address, as most sockets are
	h.eng.ForgetUDPSource(netip.AddrPortFrom(netip.IPv4Unspecified(), closingPort))
	waitFor(t, "the closed socket's relay to end", func() bool { return !h.relayFor(closingPort) })
	if !h.relayFor(otherPort) {
		t.Fatal("another port's relay was cut")
	}
	if err := echo(t, other, "again"); err != nil || asked.Load() != before {
		t.Fatalf("another port's flow was decided again (asked %d more times, %v)", asked.Load()-before, err)
	}
	// The same port again, as another app's socket would be: decided afresh
	if err := echo(t, closing, "new socket"); err != nil {
		t.Fatal(err)
	}
	if asked.Load() == before {
		t.Fatal("the closed socket's port kept its bypass")
	}
}

// A UDP flow's verdict ends with its relay, where no close notice comes.
func TestUDPVerdictEndsWithRelay(t *testing.T) {
	h := newHarness(t, nil)
	h.eng.SetPolicy(all(Bypass))
	c := h.dialUDP(t, "203.0.113.5:53")
	if err := echo(t, c, "query"); err != nil {
		t.Fatal(err)
	}
	port := uint16(c.LocalAddr().(*net.UDPAddr).Port)
	waitFor(t, "the relay", func() bool { return h.relayFor(port) })
	var r *relay
	h.eng.mu.Lock()
	for rr := range h.eng.relays {
		r = rr
	}
	h.eng.mu.Unlock()
	h.eng.udpRelayDone(r)
	h.eng.mu.Lock()
	_, kept := h.eng.flows[r.flow]
	h.eng.mu.Unlock()
	if kept {
		t.Fatal("the flow kept its verdict after its relay ended")
	}
}

// A socket closing on a UDP port ends every verdict from that port, not only bypasses: the
// next app on it, maybe block-listed, doesn't take an allowed app's Tunnel verdict.
func TestClosedUDPSocketForgetsEveryVerdict(t *testing.T) {
	h := newHarness(t, nil)
	h.eng.release.Store(nil)
	verdict := Tunnel
	var asked atomic.Int32
	p := testPolicy{decide: func(Flow) Verdict { asked.Add(1); return verdict }, unknown: Tunnel}
	h.eng.SetPolicy(p)
	pkt := udp4(0, 1)
	if !h.eng.route(p, pkt) {
		t.Fatal("allowed app's UDP not tunneled")
	}
	// Another port's close changes nothing
	h.eng.ForgetUDPSource(netip.AddrPortFrom(netip.IPv4Unspecified(), 50001))
	if !h.eng.route(p, pkt) || asked.Load() != 1 {
		t.Fatalf("another port's close re-decided the flow (asked %d times)", asked.Load())
	}
	// The socket closes, and a block-listed app sends from the same port to the same server
	h.eng.ForgetUDPSource(netip.AddrPortFrom(netip.IPv4Unspecified(), 50000))
	verdict = Block
	if h.eng.route(p, pkt) {
		t.Fatal("the block-listed app took the closed socket's Tunnel verdict")
	}
	if asked.Load() != 2 {
		t.Fatalf("asked %d times, want 2", asked.Load())
	}
	// Its later packets keep the new verdict without asking again
	if h.eng.route(p, pkt) || asked.Load() != 2 {
		t.Fatalf("the new verdict wasn't kept (asked %d times)", asked.Load())
	}
}
