package tun

import (
	"context"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"

	awgtun "github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/miekg/dns"
	tunDns "github.com/wgtunnel/backend/tunwrap/dns"
)

// recTUN records what the wrapper writes back toward the apps.
type recTUN struct{ writes chan []byte }

func (r *recTUN) File() *os.File              { return nil }
func (r *recTUN) MTU() (int, error)           { return 1420, nil }
func (r *recTUN) Name() (string, error)       { return "rec", nil }
func (r *recTUN) Events() <-chan awgtun.Event { return nil }
func (r *recTUN) BatchSize() int              { return 1 }
func (r *recTUN) Close() error                { return nil }
func (r *recTUN) Read([][]byte, []int, int) (int, error) {
	select {}
}

func (r *recTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		r.writes <- append([]byte(nil), b[offset:]...)
	}
	return len(bufs), nil
}

type answerAll struct{}

func (answerAll) Exchange(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	r := new(dns.Msg)
	r.SetReply(q)
	return r, nil
}

func (answerAll) Close() error { return nil }

var (
	fakeV4     = netip.MustParseAddr("10.66.0.53")
	fakeV6     = netip.MustParseAddr("fd00:66::53")
	foreignV4  = netip.MustParseAddr("9.9.9.9")
	foreignV6  = netip.MustParseAddr("2620:fe::9")
	upstreamV4 = netip.MustParseAddr("1.1.1.1") // plain upstream, let through
	dotV4      = netip.MustParseAddr("1.0.0.1") // our own DoT upstream
	appV4      = netip.MustParseAddr("10.66.0.2")
	appV6      = netip.MustParseAddr("fd00:66::2")
)

func newTestWrapper(t *testing.T, policy string) (*WrapperTUN, *recTUN) {
	t.Helper()
	eng := tunDns.NewEngine()
	eng.RegisterTransport("doh", answerAll{})
	eng.SetRouter(tunDns.NewSimpleRouter(eng, "doh", func() bool { return false }))
	rec := &recTUN{writes: make(chan []byte, 8)}
	w, err := NewWrapperTUN(rec, eng, fakeV4.String(), fakeV6.String(), policy,
		[]string{"lan"}, []netip.Addr{upstreamV4}, []netip.Addr{dotV4})
	if err != nil {
		t.Fatal(err)
	}
	return w, rec
}

func query(name string) []byte {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	b, _ := m.Pack()
	return b
}

// v4 builds an IPv4 packet; ihl in 32-bit words, frag is the fragment offset in 8-byte units.
func v4(proto uint8, dst netip.Addr, dstPort uint16, payload []byte, ihl int, frag uint16) []byte {
	hl := ihl * 4
	l4 := 8
	if proto == 6 {
		l4 = 20
	}
	if proto == 1 {
		l4 = 8
	}
	p := make([]byte, hl+l4+len(payload))
	p[0] = 0x40 | byte(ihl)
	binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
	binary.BigEndian.PutUint16(p[6:8], frag)
	p[8], p[9] = 64, proto
	copy(p[12:16], appV4.AsSlice())
	copy(p[16:20], dst.AsSlice())
	switch proto {
	case 6, 17:
		binary.BigEndian.PutUint16(p[hl:], 40000)
		binary.BigEndian.PutUint16(p[hl+2:], dstPort)
		if proto == 17 {
			binary.BigEndian.PutUint16(p[hl+4:], uint16(8+len(payload)))
		} else {
			p[hl+12] = 5 << 4
			p[hl+13] = 0x02 // SYN
		}
	case 1:
		p[hl] = 8 // echo request
	}
	copy(p[hl+l4:], payload)
	return p
}

// v6 builds an IPv6 packet; next is the first next-header value, ext adds a hop-by-hop header.
func v6(proto uint8, dst netip.Addr, dstPort uint16, payload []byte, ext bool) []byte {
	l4 := 8
	if proto == 6 {
		l4 = 20
	}
	extLen := 0
	if ext {
		extLen = 8
	}
	p := make([]byte, 40+extLen+l4+len(payload))
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:6], uint16(len(p)-40))
	p[6], p[7] = proto, 64
	if ext {
		p[6] = 0
		p[40] = proto
	}
	copy(p[8:24], appV6.AsSlice())
	copy(p[24:40], dst.AsSlice())
	o := 40 + extLen
	switch proto {
	case 6, 17:
		binary.BigEndian.PutUint16(p[o:], 40000)
		binary.BigEndian.PutUint16(p[o+2:], dstPort)
		if proto == 17 {
			binary.BigEndian.PutUint16(p[o+4:], uint16(8+len(payload)))
		} else {
			p[o+12] = 5 << 4
			p[o+13] = 0x02
		}
	case 58:
		p[o] = 128 // echo request
	}
	copy(p[o+l4:], payload)
	return p
}

// ext is an IPv6 extension header for v6x: 0 hop-by-hop, 43 routing, 60 destination options,
// 51 authentication, 44 fragment (frag holds the offset in 8-byte units shifted left by 3, and
// the more-fragments flag in its lowest bit).
type ext struct {
	kind uint8
	frag uint16
}

// v6x builds an IPv6 packet with extension headers between the IPv6 and transport headers.
func v6x(proto uint8, dst netip.Addr, dstPort uint16, payload []byte, exts ...ext) []byte {
	base := v6(proto, dst, dstPort, payload, false)
	var hdrs []byte
	for i, e := range exts {
		var h []byte
		switch e.kind {
		case 51:
			h = make([]byte, 16)
			h[1] = 2 // (2+2)*4 bytes
		case 44:
			h = make([]byte, 8)
			binary.BigEndian.PutUint16(h[2:4], e.frag)
		default:
			h = make([]byte, 8)
		}
		h[0] = proto
		if i+1 < len(exts) {
			h[0] = exts[i+1].kind
		}
		hdrs = append(hdrs, h...)
	}
	p := append(append(append([]byte(nil), base[:40]...), hdrs...), base[40:]...)
	p[6] = exts[0].kind
	binary.BigEndian.PutUint16(p[4:6], uint16(len(p)-40))
	return p
}

type outcome string

const (
	pass   outcome = "pass"   // handed on toward the tunnel
	drop   outcome = "drop"   // taken, nothing sent back
	reply  outcome = "reply"  // taken, a DNS answer sent back
	reject outcome = "reject" // taken, a TCP reset or ICMP unreachable sent back
)

func classify(t *testing.T, w *WrapperTUN, rec *recTUN, pkt []byte) outcome {
	t.Helper()
	if !w.handleDNSIfNeeded(pkt) {
		select {
		case <-rec.writes:
			t.Fatal("passed packet also wrote something back")
		case <-time.After(20 * time.Millisecond):
		}
		return pass
	}
	select {
	case out := <-rec.writes:
		p, err := parseIPPacket(out)
		if err == nil && p.Protocol == 17 && p.SrcPort == 53 {
			return reply
		}
		return reject
	case <-time.After(300 * time.Millisecond):
		return drop
	}
}

// The DNS wrapper's decision for every kind of packet under each policy for DNS sent to other
// servers. Written against the original parser, so a faster path must give the same answers.
func TestTransitDecisions(t *testing.T) {
	q := query("example.com")
	cases := []struct {
		name string
		pkt  []byte
		// allow, drop, redirect
		want [3]outcome
	}{
		{"icmp v4", v4(1, foreignV4, 0, nil, 5, 0), [3]outcome{pass, pass, pass}},
		{"icmp v6", v6(58, foreignV6, 0, nil, false), [3]outcome{pass, pass, pass}},
		{"gre v4", v4(47, foreignV4, 0, make([]byte, 8), 5, 0), [3]outcome{pass, pass, pass}},
		{"tcp 443", v4(6, foreignV4, 443, nil, 5, 0), [3]outcome{pass, pass, pass}},
		{"udp 443 quic", v4(17, foreignV4, 443, make([]byte, 32), 5, 0), [3]outcome{pass, pass, pass}},
		{"udp 5353 mdns", v4(17, netip.MustParseAddr("224.0.0.251"), 5353, q, 5, 0), [3]outcome{pass, pass, pass}},
		{"tcp 443 v6", v6(6, foreignV6, 443, nil, false), [3]outcome{pass, pass, pass}},

		{"udp 53 to tunnel dns", v4(17, fakeV4, 53, q, 5, 0), [3]outcome{reply, reply, reply}},
		{"udp 53 to tunnel dns v6", v6(17, fakeV6, 53, q, false), [3]outcome{reply, reply, reply}},
		{"udp 53 to tunnel dns, ip options", v4(17, fakeV4, 53, q, 6, 0), [3]outcome{reply, reply, reply}},
		{"udp 53 to other server", v4(17, foreignV4, 53, q, 5, 0), [3]outcome{pass, drop, reply}},
		{"udp 53 to other server v6", v6(17, foreignV6, 53, q, false), [3]outcome{pass, drop, reply}},
		{"udp 53 local suffix to other server", v4(17, foreignV4, 53, query("printer.lan"), 5, 0), [3]outcome{reply, reply, reply}},
		{"udp 53 to our plain upstream", v4(17, upstreamV4, 53, q, 5, 0), [3]outcome{pass, pass, pass}},
		{"udp 53 empty", v4(17, foreignV4, 53, nil, 5, 0), [3]outcome{drop, drop, drop}},
		{"udp 53 to tunnel dns behind a v6 hop-by-hop header", v6(17, fakeV6, 53, q, true), [3]outcome{reply, reply, reply}},
		{"udp 53 to tunnel dns behind a v6 authentication header", v6x(17, fakeV6, 53, q, ext{kind: 51}), [3]outcome{reply, reply, reply}},
		{"udp 53 to other server behind v6 options and routing headers", v6x(17, foreignV6, 53, q, ext{kind: 60}, ext{kind: 43}), [3]outcome{pass, drop, reply}},
		{"udp 53 to tunnel dns, unfragmented v6 fragment header", v6x(17, fakeV6, 53, q, ext{kind: 44}), [3]outcome{reply, reply, reply}},
		{"udp 53 behind too many v6 extension headers", v6x(17, fakeV6, 53, q, ext{}, ext{}, ext{}, ext{}, ext{}, ext{}, ext{}, ext{}, ext{}), [3]outcome{pass, pass, pass}},
		{"v6 extension header cut short", v6x(17, fakeV6, 53, nil, ext{kind: 60})[:45], [3]outcome{pass, pass, pass}},

		{"tcp 53 to tunnel dns", v4(6, fakeV4, 53, nil, 5, 0), [3]outcome{drop, drop, drop}},
		{"tcp 53 to other server", v4(6, foreignV4, 53, nil, 5, 0), [3]outcome{pass, drop, drop}},
		{"tcp 53 to our plain upstream", v4(6, upstreamV4, 53, nil, 5, 0), [3]outcome{pass, pass, pass}},

		{"tcp 853 dot", v4(6, foreignV4, 853, nil, 5, 0), [3]outcome{pass, reject, pass}},
		{"udp 853 doq", v4(17, foreignV4, 853, make([]byte, 32), 5, 0), [3]outcome{pass, reject, pass}},
		{"tcp 853 dot v6", v6(6, foreignV6, 853, nil, false), [3]outcome{pass, reject, pass}},
		{"tcp 853 dot behind a v6 extension header", v6x(6, foreignV6, 853, nil, ext{kind: 0}), [3]outcome{pass, reject, pass}},
		{"tcp 53 to other server behind a v6 extension header", v6x(6, foreignV6, 53, nil, ext{kind: 60}), [3]outcome{pass, drop, drop}},
		{"tcp 853 to our dot upstream", v4(6, dotV4, 853, nil, 5, 0), [3]outcome{pass, pass, pass}},

		// A later fragment has no ports: the bytes where they'd be are another packet's payload
		{"later fragment, bytes look like udp 53", v4(17, foreignV4, 53, q, 5, 100), [3]outcome{pass, pass, pass}},
		{"later v6 fragment, bytes look like udp 53", v6x(17, foreignV6, 53, q, ext{kind: 44, frag: 100 << 3}), [3]outcome{pass, pass, pass}},
		{"too short", []byte{0x45, 0, 0, 10, 0, 0, 0, 0, 64, 17}, [3]outcome{pass, pass, pass}},
		{"ip version 5", append([]byte{0x50}, make([]byte, 59)...), [3]outcome{pass, pass, pass}},
		{"empty", nil, [3]outcome{pass, pass, pass}},
		// UDP header cut short: once a panic on the read path
		{"udp 53 v6 with a short udp header", v6(17, fakeV6, 53, nil, false)[:44], [3]outcome{drop, drop, drop}},
		{"udp 443 v6 with a short udp header", v6(17, foreignV6, 443, nil, false)[:45], [3]outcome{pass, pass, pass}},
	}
	for i, policy := range []string{"allow", "drop", "redirect"} {
		t.Run(policy, func(t *testing.T) {
			for _, c := range cases {
				w, rec := newTestWrapper(t, policy)
				if got := classify(t, w, rec, c.pkt); got != c.want[i] {
					t.Errorf("%s: %s, want %s", c.name, got, c.want[i])
				}
			}
		})
	}
}

func BenchmarkHandleNonDNS(b *testing.B) {
	eng := tunDns.NewEngine()
	eng.RegisterTransport("doh", answerAll{})
	eng.SetRouter(tunDns.NewSimpleRouter(eng, "doh", func() bool { return false }))
	w, err := NewWrapperTUN(&recTUN{writes: make(chan []byte, 1)}, eng, fakeV4.String(), "", "drop", nil, nil, nil)
	if err != nil {
		b.Fatal(err)
	}
	for _, c := range []struct {
		name string
		pkt  []byte
	}{
		{"udp 443", v4(17, foreignV4, 443, make([]byte, 1252), 5, 0)},
		{"tcp 443 v6", v6(6, foreignV6, 443, make([]byte, 1220), false)},
		{"icmp", v4(1, foreignV4, 0, make([]byte, 56), 5, 0)},
	} {
		b.Run(c.name, func(b *testing.B) {
			b.ReportAllocs()
			for range b.N {
				if w.handleDNSIfNeeded(c.pkt) {
					b.Fatal("taken")
				}
			}
		})
	}
}

// dnsCandidate must turn away exactly the packets the parser path would have passed on: it may
// let through more (the full checks follow), but never fewer.
func TestDNSCandidateMatchesParser(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	ports := []uint16{53, 853, 443, 80, 5353, 0, 65535}
	for i := range 1_000_000 {
		p := make([]byte, r.IntN(80))
		for j := range p {
			p[j] = byte(r.Uint32())
		}
		// Bias toward real headers, so the interesting branches get exercised
		if len(p) > 0 && i%4 != 0 {
			if r.IntN(2) == 0 {
				p[0] = 0x40 | byte(5+r.IntN(3))
				if len(p) > 9 {
					p[9] = []byte{6, 17, 1, 47}[r.IntN(4)]
				}
				if ihl := int(p[0]&0x0f) * 4; len(p) >= ihl+4 {
					binary.BigEndian.PutUint16(p[ihl+2:], ports[r.IntN(len(ports))])
				}
			} else {
				p[0] = 0x60
				if len(p) > 6 {
					p[6] = []byte{6, 17, 58, 0, 44, 60}[r.IntN(6)]
				}
				if len(p) >= 44 {
					binary.BigEndian.PutUint16(p[42:], ports[r.IntN(len(ports))])
				}
			}
		}
		parsed, err := parseIPPacket(p)
		acts := err == nil && (parsed.DstPort == 53 || parsed.DstPort == dotPort)
		if got := dnsCandidate(p); got != acts {
			t.Fatalf("packet % x: dnsCandidate %v, parser path acts %v", p, got, acts)
		}
	}
}

// The first fragment of a DNS query that doesn't fit in one packet is judged the same in both
// families: policy applies to it, as it holds the ports.
func TestFirstFragmentSameInBothFamilies(t *testing.T) {
	q := query("example.com")
	v4First := v4(17, foreignV4, 53, q, 5, 0x2000) // more fragments
	binary.BigEndian.PutUint16(v4First[24:26], uint16(8+len(q)+100))
	v6First := v6x(17, foreignV6, 53, q, ext{kind: 44, frag: 1})
	binary.BigEndian.PutUint16(v6First[52:54], uint16(8+len(q)+100))
	for _, policy := range []string{"allow", "drop", "redirect"} {
		w4, rec4 := newTestWrapper(t, policy)
		w6, rec6 := newTestWrapper(t, policy)
		got4, got6 := classify(t, w4, rec4, v4First), classify(t, w6, rec6, v6First)
		if got4 != got6 {
			t.Errorf("%s: v4 first fragment %s, v6 %s", policy, got4, got6)
		}
		if policy == "allow" && got6 != pass || policy == "drop" && got6 != drop {
			t.Errorf("%s: first fragment %s", policy, got6)
		}
	}
}

// A reset for a packet with IPv6 extension headers answers its real ports.
func TestRejectBehindIPv6ExtensionHeaders(t *testing.T) {
	p, err := parseIPPacket(v6x(6, foreignV6, 853, nil, ext{kind: 0}, ext{kind: 60}))
	if err != nil {
		t.Fatal(err)
	}
	out, err := buildReject(p)
	if err != nil || out == nil {
		t.Fatalf("reject: %v", err)
	}
	r, err := parseIPPacket(out)
	if err != nil {
		t.Fatal(err)
	}
	if r.SrcPort != 853 || r.DstPort != 40000 || r.SrcIP != foreignV6 || r.DstIP != appV6 {
		t.Fatalf("reset %s:%d -> %s:%d", r.SrcIP, r.SrcPort, r.DstIP, r.DstPort)
	}
}

// flaky answers with an A record until failing is set, then errors like a dead link.
type flaky struct{ failing atomic.Bool }

func (f *flaky) Exchange(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
	if f.failing.Load() {
		return nil, errors.New("i/o timeout")
	}
	r := new(dns.Msg)
	r.SetReply(q)
	r.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
		A:   net.IPv4(192, 0, 2, 7),
	}}
	return r, nil
}

func (*flaky) Close() error { return nil }

// An expired answer stands in for a failed lookup within maxStale, and only then.
func TestStaleAnswerOnFailure(t *testing.T) {
	up := &flaky{}
	eng := tunDns.NewEngine()
	eng.RegisterTransport("doh", up)
	eng.SetRouter(tunDns.NewSimpleRouter(eng, "doh", func() bool { return false }))
	rec := &recTUN{writes: make(chan []byte, 8)}
	w, err := NewWrapperTUN(rec, eng, fakeV4.String(), "", "redirect", nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	ask := func(name string) *dns.Msg {
		t.Helper()
		if !w.handleDNSIfNeeded(v4(17, fakeV4, 53, query(name), 5, 0)) {
			t.Fatal("query not taken")
		}
		select {
		case out := <-rec.writes:
			p, err := parseIPPacket(out)
			if err != nil {
				t.Fatal(err)
			}
			m := new(dns.Msg)
			if err := m.Unpack(p.Payload); err != nil {
				t.Fatal(err)
			}
			return m
		case <-time.After(time.Second):
			t.Fatal("no reply")
			return nil
		}
	}
	age := func(name string, by time.Duration) {
		w.cacheMu.Lock()
		defer w.cacheMu.Unlock()
		key := cacheKey(dns.Question{Name: dns.Fqdn(name), Qtype: dns.TypeA, Qclass: dns.ClassINET})
		e := w.cache[key]
		e.expiry = e.expiry.Add(-by)
		e.staleUntil = e.staleUntil.Add(-by)
		w.cache[key] = e
	}

	ask("example.com")
	ask("old.example.com")
	up.failing.Store(true)
	age("example.com", 10*time.Minute)
	age("old.example.com", 2*time.Hour)

	if m := ask("example.com"); m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1 || m.Answer[0].Header().Ttl != staleTTL {
		t.Fatalf("expired answer within the stale window: got rcode %d, answers %v", m.Rcode, m.Answer)
	}
	if m := ask("old.example.com"); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("answer past the stale window: got rcode %d", m.Rcode)
	}
	if m := ask("new.example.com"); m.Rcode != dns.RcodeServerFailure {
		t.Fatalf("never answered name: got rcode %d", m.Rcode)
	}
}
