package splitengine

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/miekg/dns"
	tunDns "github.com/wgtunnel/backend/tunwrap/dns"
	wrap "github.com/wgtunnel/backend/tunwrap/tun"
)

// The desktop tunnel stacks the DNS engine in front of this one (vpn_shared.go): the OS's TUN,
// then the DNS wrapper, then the split engine, then WireGuard. These tests run the real DNS
// wrapper over the app stack to check how the two meet.

const (
	stackFakeDNS  = "10.66.0.53"
	stackUpstream = "1.1.1.1" // a plain upstream, let through so the engine's own queries aren't caught again
	stackForeign  = "9.9.9.9"
)

var stackAnswer = netip.MustParseAddr("203.0.113.7")

// stubUpstream answers every question with stackAnswer, standing in for DoH, DoT or plain.
type stubUpstream struct{ calls atomic.Int32 }

func (s *stubUpstream) Exchange(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	s.calls.Add(1)
	r := new(dns.Msg)
	r.SetReply(q)
	r.Answer = append(r.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   stackAnswer.AsSlice(),
	})
	return r, nil
}

func (s *stubUpstream) Close() error { return nil }

// recordingPolicy returns verdict for every flow and remembers what it was asked about.
type recordingPolicy struct {
	verdict Verdict
	mu      sync.Mutex
	decided []Flow
}

func (p *recordingPolicy) Decide(f Flow) Verdict {
	p.mu.Lock()
	p.decided = append(p.decided, f)
	p.mu.Unlock()
	return p.verdict
}

func (p *recordingPolicy) Unknown() Verdict { return Tunnel }

func (p *recordingPolicy) sawPort(port uint16) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.ContainsFunc(p.decided, func(f Flow) bool { return f.Dst.Port() == port })
}

// newDNSStack is newHarness with the DNS wrapper between the app stack and the engine.
func newDNSStack(t *testing.T, policy *recordingPolicy, foreign string) (*harness, *stubUpstream) {
	t.Helper()
	tcpEcho, udpEcho := echoServer(t), udpEchoServer(t)
	dial := func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		if network == "udp" {
			return d.DialContext(ctx, "udp", udpEcho)
		}
		return d.DialContext(ctx, network, tcpEcho)
	}
	upstream := &stubUpstream{}
	eng := tunDns.NewEngine()
	eng.RegisterTransport("doh", upstream)
	eng.SetRouter(tunDns.NewSimpleRouter(eng, "doh", func() bool { return false }))
	h := &harness{app: newAppTUN(t)}
	dnsTUN, err := wrap.NewWrapperTUN(
		h.app, eng, stackFakeDNS, "", foreign, nil,
		[]netip.Addr{netip.MustParseAddr(stackUpstream)}, nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	h.eng = New(dnsTUN, dial)
	h.eng.SetPolicy(policy)
	h.start(t)
	return h, upstream
}

// lookup sends one A query from the app stack to server:53 and returns the reply, or nil when
// none comes back within wait. The reply is what came back, parsed or not.
func lookup(t *testing.T, h *harness, server string, wait time.Duration) []byte {
	t.Helper()
	c := h.dialUDP(t, server+":53")
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	raw, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(raw); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, 1500)
	n, err := c.Read(buf)
	if err != nil {
		return nil
	}
	return buf[:n]
}

// answeredByEngine reports whether reply is the DNS engine's answer, not the query echoed back.
func answeredByEngine(t *testing.T, reply []byte) bool {
	t.Helper()
	m := new(dns.Msg)
	if err := m.Unpack(reply); err != nil || !m.Response || len(m.Answer) != 1 {
		return false
	}
	a, ok := m.Answer[0].(*dns.A)
	return ok && netip.AddrFrom4([4]byte(a.A.To4())) == stackAnswer
}

func (h *harness) tunneledPort(port uint16) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.ContainsFunc(h.tunneled, func(f Flow) bool { return f.Dst.Port() == port })
}

// Lookups through the system resolver go to the tunnel's DNS address. They're answered before
// the split engine, whatever the app rules say: no owner lookup, no relay, nothing tunneled.
func TestDNSAnsweredInFrontOfSplit(t *testing.T) {
	for _, v := range []Verdict{Tunnel, Bypass, Block} {
		t.Run(v.String(), func(t *testing.T) {
			p := &recordingPolicy{verdict: v}
			h, upstream := newDNSStack(t, p, "redirect")
			reply := lookup(t, h, stackFakeDNS, 5*time.Second)
			if !answeredByEngine(t, reply) {
				t.Fatalf("no answer from the DNS engine")
			}
			if upstream.calls.Load() != 1 {
				t.Fatalf("upstream asked %d times, want 1", upstream.calls.Load())
			}
			if p.sawPort(53) || h.tunneledPort(53) {
				t.Fatal("the split engine saw the lookup")
			}
		})
	}
}

// Other traffic still goes through the split engine behind the DNS wrapper.
func TestSplitStillDecidesBehindDNS(t *testing.T) {
	p := &recordingPolicy{verdict: Bypass}
	h, _ := newDNSStack(t, p, "redirect")
	c, err := h.dialTCP(t, "203.0.113.5:80")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := echo(t, c, "bypassed behind the DNS wrapper"); err != nil {
		t.Fatal(err)
	}
	if !p.sawPort(80) {
		t.Fatal("the flow wasn't decided")
	}
	if h.tunneledPort(80) {
		t.Fatal("a bypassed flow reached the tunnel")
	}
}

// DNS an app sends to another server follows the DNS setting for other servers first.
func TestForeignDNS(t *testing.T) {
	t.Run("redirect answers it in front", func(t *testing.T) {
		p := &recordingPolicy{verdict: Bypass}
		h, _ := newDNSStack(t, p, "redirect")
		if !answeredByEngine(t, lookup(t, h, stackForeign, 5*time.Second)) {
			t.Fatal("not answered by the DNS engine")
		}
		if p.sawPort(53) {
			t.Fatal("the split engine saw a redirected lookup")
		}
	})
	t.Run("drop never reaches the split engine", func(t *testing.T) {
		p := &recordingPolicy{verdict: Bypass}
		h, upstream := newDNSStack(t, p, "drop")
		if reply := lookup(t, h, stackForeign, 300*time.Millisecond); reply != nil {
			t.Fatalf("dropped lookup got a reply")
		}
		if p.sawPort(53) || upstream.calls.Load() != 0 {
			t.Fatal("a dropped lookup went somewhere")
		}
	})
	t.Run("allow follows the app's rule", func(t *testing.T) {
		p := &recordingPolicy{verdict: Bypass}
		h, upstream := newDNSStack(t, p, "allow")
		reply := lookup(t, h, stackForeign, 5*time.Second)
		// Bypassed: relayed outside (the echo server sends the query back), not answered here
		if reply == nil || answeredByEngine(t, reply) {
			t.Fatal("allowed lookup wasn't relayed by the split engine")
		}
		if !p.sawPort(53) || upstream.calls.Load() != 0 {
			t.Fatal("allowed lookup wasn't decided by the app's rule")
		}
	})
}

// The engine's own plain upstream queries pass the DNS wrapper (so they aren't caught again) and
// reach the split engine as an ordinary flow. The real policy tunnels them, as the daemon's own
// traffic and as DNS to the tunnel's resolvers. Checked here with a tunneling policy.
func TestUpstreamQueriesReachSplitEngine(t *testing.T) {
	p := &recordingPolicy{verdict: Tunnel}
	h, upstream := newDNSStack(t, p, "redirect")
	// Sent without waiting for the answer, which never comes: the tunnel here leads nowhere
	c := h.dialUDP(t, stackUpstream+":53")
	q := new(dns.Msg)
	q.SetQuestion("example.com.", dns.TypeA)
	raw, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(raw); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "upstream query in the tunnel", func() bool { return h.tunneledPort(53) })
	if !p.sawPort(53) || upstream.calls.Load() != 0 {
		t.Fatal("the upstream query was caught by the DNS wrapper")
	}
}

// staticTUN hands out the same batch of packets on every read, to measure per-packet cost.
type staticTUN struct {
	pkts [][]byte
}

func (s *staticTUN) File() *os.File           { return nil }
func (s *staticTUN) MTU() (int, error)        { return 1420, nil }
func (s *staticTUN) Name() (string, error)    { return "static", nil }
func (s *staticTUN) Events() <-chan tun.Event { return nil }
func (s *staticTUN) BatchSize() int           { return len(s.pkts) }
func (s *staticTUN) Close() error             { return nil }
func (s *staticTUN) Write(bufs [][]byte, _ int) (int, error) {
	return len(bufs), nil
}

func (s *staticTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for i, p := range s.pkts {
		sizes[i] = copy(bufs[i][offset:], p)
	}
	return len(s.pkts), nil
}

func benchPackets(n int) [][]byte {
	pkts := make([][]byte, n)
	for i := range pkts {
		// A 1280 byte UDP packet from the app to 203.0.113.5:443, one flow per source port
		p := make([]byte, 1280)
		p[0], p[2], p[3], p[8], p[9] = 0x45, 0x05, 0x00, 64, 17
		copy(p[12:16], appV4.AsSlice())
		copy(p[16:20], []byte{203, 0, 113, 5})
		binary.BigEndian.PutUint16(p[20:22], uint16(40000+i))
		p[22], p[23] = 0x01, 0xbb
		p[24], p[25] = 0x04, 0xec
		pkts[i] = p
	}
	return pkts
}

func benchRead(b *testing.B, dev tun.Device, batch int) {
	bufs := make([][]byte, batch)
	for i := range bufs {
		bufs[i] = make([]byte, 1500+16)
	}
	sizes := make([]int, batch)
	b.SetBytes(int64(1280 * batch))
	b.ResetTimer()
	for range b.N {
		if _, err := dev.Read(bufs, sizes, 16); err != nil {
			b.Fatal(err)
		}
	}
}

// Per batch of 64 packets: the bare device, the split engine without rules, the DNS wrapper in
// front of it, and the split engine with rules on flows it already knows.
func BenchmarkReadStack(b *testing.B) {
	const batch = 64
	newDNS := func(base tun.Device) tun.Device {
		eng := tunDns.NewEngine()
		eng.RegisterTransport("doh", &stubUpstream{})
		eng.SetRouter(tunDns.NewSimpleRouter(eng, "doh", func() bool { return false }))
		w, err := wrap.NewWrapperTUN(base, eng, stackFakeDNS, "", "redirect", nil, nil, nil)
		if err != nil {
			b.Fatal(err)
		}
		return w
	}
	b.Run("bare", func(b *testing.B) {
		benchRead(b, &staticTUN{pkts: benchPackets(batch)}, batch)
	})
	b.Run("split no rules", func(b *testing.B) {
		e := New(&staticTUN{pkts: benchPackets(batch)}, nil)
		defer e.Close()
		benchRead(b, e, batch)
	})
	b.Run("dns+split no rules", func(b *testing.B) {
		e := New(newDNS(&staticTUN{pkts: benchPackets(batch)}), nil)
		defer e.Close()
		benchRead(b, e, batch)
	})
	b.Run("dns+split rules", func(b *testing.B) {
		e := New(newDNS(&staticTUN{pkts: benchPackets(batch)}), nil)
		defer e.Close()
		e.SetPolicy(all(Tunnel))
		benchRead(b, e, batch)
	})
}
