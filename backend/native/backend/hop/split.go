package hop

import (
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/amnezia-vpn/amneziawg-go/v3/uidfilter"
	"github.com/wgtunnel/backend/log"
)

// Multihop routes the AllowedIPs of both hops into the device. Each packet goes to the hop whose
// AllowedIPs match its destination most specifically, the exit on a tie:
//   - exit: the exit device encrypts it and sends it through the entry, as before
//   - entry: it skips the exit and goes straight into the entry with the entry's address, so a
//     full-tunnel entry carries everything a split exit leaves out, and a LAN range on the entry
//     isn't swallowed by a full-tunnel exit
//
// Replies to those entry flows are matched in a flow table and handed back to the device.
//
// Strict split tunneling (uidfilter) judges entry traffic here, as the exit device judges its own,
// so an app the policy keeps out of the tunnel can't send through the entry by binding to the tun.

const (
	tcpFlowTTL   = 2 * time.Hour
	otherFlowTTL = 5 * time.Minute
	sweepEvery   = time.Minute
	injectQueue  = 1024
)

type route struct {
	prefix netip.Prefix
	entry  bool
}

// buildRoutes orders prefixes most specific first, with the exit ahead of the entry on equal
// prefix lengths. It returns nil when no entry prefix can ever win, so the split isn't needed.
func buildRoutes(exit, entry []netip.Prefix) []route {
	var needed bool
	for _, p := range entry {
		if !slices.Contains(exit, p.Masked()) {
			needed = true
			break
		}
	}
	if !needed {
		return nil
	}
	routes := make([]route, 0, len(exit)+len(entry))
	for _, p := range exit {
		routes = append(routes, route{p.Masked(), false})
	}
	for _, p := range entry {
		routes = append(routes, route{p.Masked(), true})
	}
	slices.SortStableFunc(routes, func(a, b route) int { return b.prefix.Bits() - a.prefix.Bits() })
	return routes
}

func lookupEntry(routes []route, dst netip.Addr) bool {
	for _, r := range routes {
		if r.prefix.Contains(dst) {
			return r.entry
		}
	}
	return false
}

type flowKey struct {
	proto  uint8
	remote netip.AddrPort
	local  uint16
}

type flow struct {
	device netip.Addr // the device address the flow was sent from
	seen   atomic.Int64
}

// SplitTUN wraps the device's tun on the exit device's side.
type SplitTUN struct {
	tun.Device
	outer  *outerTUN
	routes []route
	entry4 netip.Addr
	entry6 netip.Addr

	flows sync.Map // flowKey -> *flow
	// gate is used only from Read, which runs on the tun reader goroutine.
	gate    uidfilter.Gate
	device4 atomic.Pointer[netip.Addr]
	device6 atomic.Pointer[netip.Addr]

	done      chan struct{}
	closeOnce sync.Once
}

// NewSplitTUN puts the split in front of dev when outer's AllowedIPs ever win over exitRoutes.
// Otherwise it returns dev unchanged.
func NewSplitTUN(dev tun.Device, outer *Outer, exitRoutes []netip.Prefix) tun.Device {
	if outer == nil || outer.tun == nil {
		return dev
	}
	routes := buildRoutes(exitRoutes, outer.Routes)
	if routes == nil {
		return dev
	}
	s := &SplitTUN{Device: dev, outer: outer.tun, routes: routes, done: make(chan struct{})}
	for _, a := range outer.Addrs {
		if a.Is4() && !s.entry4.IsValid() {
			s.entry4 = a
		} else if a.Is6() && !s.entry6.IsValid() {
			s.entry6 = a
		}
	}
	outer.tun.split.Store(s)
	go s.sweep()
	log.Debug(tag, "split routing between hops: %d routes", len(routes))
	return s
}

func (s *SplitTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for {
		n, err := s.Device.Read(bufs, sizes, offset)
		if err != nil || n == 0 {
			return n, err
		}
		out := 0
		for i := range n {
			pkt := bufs[i][offset : offset+sizes[i]]
			if dst, ok := destination(pkt); ok && lookupEntry(s.routes, dst) {
				// A held packet is released through ReleaseOutboundPacket once allowed.
				if !uidfilter.Supported || s.gate.AllowOutboundPacket(pkt, s) {
					s.toEntry(pkt)
				}
				continue
			}
			if out != i {
				copy(bufs[out][offset:], pkt)
				sizes[out] = sizes[i]
			}
			out++
		}
		if out > 0 {
			return out, nil
		}
	}
}

// toEntry sends a device packet into the entry from the entry's own address.
func (s *SplitTUN) toEntry(pkt []byte) {
	info, ok := parsePacket(pkt)
	if !ok {
		return
	}
	from := s.entry4
	if info.v6 {
		from = s.entry6
	}
	if !from.IsValid() {
		return
	}
	device := info.src
	if info.v6 {
		s.device6.Store(&device)
	} else {
		s.device4.Store(&device)
	}
	if info.hasPorts {
		key := flowKey{info.proto, netip.AddrPortFrom(info.dst, info.dstPort), info.srcPort}
		f, _ := s.flows.LoadOrStore(key, &flow{device: device})
		f.(*flow).seen.Store(time.Now().Unix())
	}
	out := make([]byte, len(pkt))
	copy(out, pkt)
	setSrc(out, &info, from)
	select {
	case s.outer.inject <- out:
	default:
		// Full queue: drop like an overloaded link.
	}
}

// Release returns a send for packets held below the split, by the app split engine, that routes
// each as Read would have: into the entry when the entry's routes win, else to next. The engine
// runs only where strict split tunneling's gate doesn't, so there is no gate to pass here.
func (s *SplitTUN) Release(next func([]byte)) func([]byte) {
	return func(pkt []byte) {
		if dst, ok := destination(pkt); ok && lookupEntry(s.routes, dst) {
			s.toEntry(pkt)
			return
		}
		next(pkt)
	}
}

// ReleaseOutboundPacket sends a packet strict split tunneling held while judging its flow.
func (s *SplitTUN) ReleaseOutboundPacket(packet []byte) { s.toEntry(packet) }

// fromEntry hands a reply to an entry flow back to the device. It reports whether it took the
// packet; anything else belongs to the entry's own netstack.
func (s *SplitTUN) fromEntry(buf []byte, offset int) bool {
	pkt := buf[offset:]
	info, ok := parsePacket(pkt)
	if !ok {
		return false
	}
	if info.dst != s.entry4 && info.dst != s.entry6 {
		return false
	}
	var device netip.Addr
	switch {
	case info.hasPorts:
		v, found := s.flows.Load(flowKey{info.proto, netip.AddrPortFrom(info.src, info.srcPort), info.dstPort})
		if !found {
			return false
		}
		f := v.(*flow)
		f.seen.Store(time.Now().Unix())
		device = f.device
	case info.l4 < 0:
		// A later fragment has no ports. The entry's own traffic isn't fragmented (its MTU fits
		// the exit's packets), so fragments belong to the device.
		p := s.device4.Load()
		if info.v6 {
			p = s.device6.Load()
		}
		if p == nil {
			return false
		}
		device = *p
	default:
		return false
	}
	setDst(pkt, &info, device)
	_, _ = s.Device.Write([][]byte{buf}, offset)
	return true
}

func (s *SplitTUN) sweep() {
	t := time.NewTicker(sweepEvery)
	defer t.Stop()
	for {
		select {
		case <-s.done:
			return
		case now := <-t.C:
			s.flows.Range(func(k, v any) bool {
				ttl := otherFlowTTL
				if k.(flowKey).proto == protoTCP {
					ttl = tcpFlowTTL
				}
				if now.Unix()-v.(*flow).seen.Load() > int64(ttl.Seconds()) {
					s.flows.Delete(k)
				}
				return true
			})
		}
	}
}

func (s *SplitTUN) Close() error {
	s.closeOnce.Do(func() {
		close(s.done)
		s.outer.split.CompareAndSwap(s, nil)
	})
	return s.Device.Close()
}

// outerTUN wraps the entry's netstack tun so the entry device also carries packets the split
// sends it, and hands replies to them back.
type outerTUN struct {
	tun.Device
	packets   chan []byte
	inject    chan []byte
	split     atomic.Pointer[SplitTUN]
	done      chan struct{}
	closeOnce sync.Once
}

func newOuterTUN(ns tun.Device) *outerTUN {
	t := &outerTUN{
		Device:  ns,
		packets: make(chan []byte, 256),
		inject:  make(chan []byte, injectQueue),
		done:    make(chan struct{}),
	}
	go t.pump()
	return t
}

// pump moves the netstack's packets onto a channel so Read can also wait for injected ones.
func (t *outerTUN) pump() {
	defer close(t.packets)
	buf := make([]byte, 65535)
	sizes := make([]int, 1)
	for {
		n, err := t.Device.Read([][]byte{buf}, sizes, 0)
		if err != nil {
			return
		}
		if n == 0 {
			continue
		}
		pkt := make([]byte, sizes[0])
		copy(pkt, buf[:sizes[0]])
		select {
		case t.packets <- pkt:
		case <-t.done:
			return
		}
	}
}

func (t *outerTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	var pkt []byte
	select {
	case p, ok := <-t.packets:
		if !ok {
			return 0, os.ErrClosed
		}
		pkt = p
	case pkt = <-t.inject:
	case <-t.done:
		return 0, os.ErrClosed
	}
	sizes[0] = copy(bufs[0][offset:], pkt)
	return 1, nil
}

func (t *outerTUN) Write(bufs [][]byte, offset int) (int, error) {
	s := t.split.Load()
	if s == nil {
		return t.Device.Write(bufs, offset)
	}
	rest := make([][]byte, 0, len(bufs))
	for _, buf := range bufs {
		if !s.fromEntry(buf, offset) {
			rest = append(rest, buf)
		}
	}
	if len(rest) > 0 {
		if _, err := t.Device.Write(rest, offset); err != nil {
			return 0, err
		}
	}
	return len(bufs), nil
}

func (t *outerTUN) BatchSize() int { return 1 }

// UIDFilterExempt keeps the entry device out of strict split tunneling, as the netstack tun it
// wraps is. Its packets come from the netstack, which no app owns, or are device packets
// SplitTUN already judged.
func (t *outerTUN) UIDFilterExempt() {}

func (t *outerTUN) Close() error {
	t.closeOnce.Do(func() { close(t.done) })
	return t.Device.Close()
}
