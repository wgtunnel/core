package tun

import (
	"context"
	"encoding/binary"
	"math/rand/v2"
	"net/netip"
	"os"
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
		{"udp 53 behind a v6 extension header", v6(17, fakeV6, 53, q, true), [3]outcome{pass, pass, pass}},

		{"tcp 53 to tunnel dns", v4(6, fakeV4, 53, nil, 5, 0), [3]outcome{drop, drop, drop}},
		{"tcp 53 to other server", v4(6, foreignV4, 53, nil, 5, 0), [3]outcome{pass, drop, drop}},
		{"tcp 53 to our plain upstream", v4(6, upstreamV4, 53, nil, 5, 0), [3]outcome{pass, pass, pass}},

		{"tcp 853 dot", v4(6, foreignV4, 853, nil, 5, 0), [3]outcome{pass, reject, pass}},
		{"udp 853 doq", v4(17, foreignV4, 853, make([]byte, 32), 5, 0), [3]outcome{pass, reject, pass}},
		{"tcp 853 dot v6", v6(6, foreignV6, 853, nil, false), [3]outcome{pass, reject, pass}},
		{"tcp 853 to our dot upstream", v4(6, dotV4, 853, nil, 5, 0), [3]outcome{pass, pass, pass}},

		// A later fragment has no ports: the bytes where they'd be are read as ports all the same
		{"later fragment, bytes look like udp 53", v4(17, foreignV4, 53, q, 5, 100), [3]outcome{pass, drop, reply}},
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
					p[6] = []byte{6, 17, 58, 0}[r.IntN(4)]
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
