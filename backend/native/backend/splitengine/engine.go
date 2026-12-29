// Package splitengine decides per flow whether an app's traffic goes into the tunnel, around it or
// nowhere. It sits between the TUN and WireGuard: tunneled packets pass through unchanged, and
// bypassed connections end in a gVisor stack and are sent again from the OS, through sockets the
// tunnel doesn't catch. The first packet of a flow waits for its verdict, so nothing leaves early.
package splitengine

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/wgtunnel/backend/log"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const tag = "SplitEngine"

type Verdict uint8

const (
	Tunnel Verdict = iota
	Bypass
	Block
)

func (v Verdict) String() string {
	switch v {
	case Tunnel:
		return "tunnel"
	case Bypass:
		return "bypass"
	case Block:
		return "block"
	}
	return "unknown"
}

// Flow is a connection as its first packet shows it: Src is the app's end.
type Flow struct {
	Proto uint8
	Src   netip.AddrPort
	Dst   netip.AddrPort
}

// Policy decides what happens to the traffic that enters the TUN.
type Policy interface {
	// Decide gives a new flow's verdict. Once SetRelease is called it runs on worker goroutines,
	// several at once, while the flow's packets wait; before that, on the TUN read path.
	Decide(Flow) Verdict
	// Unknown is the verdict for packets the engine can't tie to a flow: not TCP or UDP, or a
	// fragment whose first fragment it never saw.
	Unknown() Verdict
}

// DialFunc opens the OS connection a bypassed flow is sent through. It must not be caught by
// the tunnel.
type DialFunc func(ctx context.Context, network, address string) (net.Conn, error)

const (
	nicID       = 1
	flowIdle    = 2 * time.Minute
	fragIdle    = 30 * time.Second
	sweepEvery  = 30 // ticks of a second
	udpIdle     = time.Minute
	dialTimeout = 10 * time.Second
	// maxFlows bounds the flow table. Past it, flows are decided per packet and not kept.
	maxFlows = 1 << 16
	maxFrags = 1 << 12
	// A flow waiting for its verdict holds this many packets, and drops the rest like a full link
	maxHeld = 32
	// Once its verdict is known, while the worker releases what it held
	maxHeldDecided = 256
	// Rounds a worker releases a busy flow's packets in before the read path takes it over
	maxReleaseRounds = 4
	// Flows waiting for a worker. Past it, flows are decided on the read path.
	maxWaiting = 1024
	workers    = 4
	// Room in front of packets written to the TUN, which the Linux TUN needs for its header
	writeOffset = 16
	writeBatch  = 64
)

type flowState struct {
	v    Verdict
	seen atomic.Int64
	// While a worker decides the flow, under Engine.mu: its packets so far, in order
	pending bool
	held    [][]byte
	// v is the worker's verdict, set before the held packets are released, while still pending
	decided bool
	// closes is Engine.udpCloses when the flow was first seen
	closes uint64
}

func (s *flowState) heldLimit() int {
	if s.decided {
		return maxHeldDecided
	}
	return maxHeld
}

type fragState struct {
	v    Verdict
	seen int64
	// The flow of the first fragment, when it was held: later fragments follow it
	flow *flowState
}

type decideJob struct {
	p   Policy
	f   Flow
	s   *flowState
	gen uint64
}

// relay is a bypassed connection the stack terminates.
type relay struct {
	flow  Flow
	abort func()
}

// Stats counts flows by verdict since the engine started.
type Stats struct {
	Tunneled, Bypassed, Blocked, Unknown int64
	Relays                               int
}

// Engine is a tun.Device that WireGuard reads in place of the TUN. With no policy set, every
// packet passes through.
type Engine struct {
	base   tun.Device
	dial   DialFunc
	mtu    int
	policy atomic.Pointer[policyBox]

	mu        sync.Mutex
	fullSweep int64 // when the full table was last swept
	flows     map[Flow]*flowState
	frags     map[fragKey]*fragState
	relays    map[*relay]struct{}
	now       atomic.Int64
	// gen counts Resets: a verdict reached under an earlier one is dropped with its packets
	gen uint64
	// udpCloses counts app UDP sockets reported closed, and udpClosed holds the count at each
	// source port's latest close: a UDP verdict from before it may belong to another app's
	// socket now, and is decided again (see ForgetUDPSource)
	udpCloses uint64
	udpClosed map[uint16]uint64

	// release sends a held tunnel packet on to WireGuard, see SetRelease
	release     atomic.Pointer[func([]byte)]
	jobs        chan decideJob
	workersOnce sync.Once
	// releasing is held for reading while held packets are sent, and for writing by Reset, so
	// once Reset returns no packet leaves on a verdict from before it
	releasing sync.RWMutex

	stackMu sync.Mutex
	stk     *stack.Stack
	ep      *channel.Endpoint

	tunneled, bypassed, blocked, unknown atomic.Int64

	ctx    context.Context
	cancel context.CancelFunc
	once   sync.Once
}

type policyBox struct{ p Policy }

func New(base tun.Device, dial DialFunc) *Engine {
	mtu, err := base.MTU()
	if err != nil || mtu <= 0 {
		mtu = 1420
	}
	ctx, cancel := context.WithCancel(context.Background())
	e := &Engine{
		base:   base,
		dial:   dial,
		mtu:    mtu,
		flows:  map[Flow]*flowState{},
		frags:  map[fragKey]*fragState{},
		relays: map[*relay]struct{}{},
		jobs:   make(chan decideJob, maxWaiting),
		ctx:    ctx,
		cancel: cancel,
	}
	e.now.Store(time.Now().UnixNano())
	go e.tick()
	return e
}

// SetPolicy replaces the policy, nil for none, and decides every flow again.
func (e *Engine) SetPolicy(p Policy) {
	if p == nil {
		e.policy.Store(nil)
	} else {
		e.policy.Store(&policyBox{p})
	}
	e.Reset()
}

func (e *Engine) currentPolicy() Policy {
	if b := e.policy.Load(); b != nil {
		return b.p
	}
	return nil
}

// Reset forgets every verdict, so the next packet of each flow is decided again, and cuts the
// bypassed connections the policy no longer bypasses: nothing keeps going around the tunnel on an
// earlier decision.
func (e *Engine) Reset() {
	e.releasing.Lock()
	e.mu.Lock()
	e.gen++
	clear(e.flows)
	clear(e.frags)
	relays := make([]*relay, 0, len(e.relays))
	for r := range e.relays {
		relays = append(relays, r)
	}
	e.mu.Unlock()
	e.releasing.Unlock()
	p := e.currentPolicy()
	for _, r := range relays {
		if p == nil || p.Decide(r.flow) != Bypass {
			r.abort()
		}
	}
}

// SetRelease moves new flows' decisions off the TUN read path. The decision can take a while,
// an owner lookup on a busy machine, and on the read path every app's traffic waits for it. With
// a release set, a new flow's packets are held while a worker decides, and only that flow waits.
// send must take a tunnel packet as Read would have returned it, from any goroutine.
func (e *Engine) SetRelease(send func(pkt []byte)) {
	if send == nil {
		return
	}
	e.release.Store(&send)
	e.workersOnce.Do(func() {
		for range workers {
			go e.decideLoop()
		}
	})
}

func (e *Engine) Stats() Stats {
	e.mu.Lock()
	n := len(e.relays)
	e.mu.Unlock()
	return Stats{
		Tunneled: e.tunneled.Load(),
		Bypassed: e.bypassed.Load(),
		Blocked:  e.blocked.Load(),
		Unknown:  e.unknown.Load(),
		Relays:   n,
	}
}

func (e *Engine) File() *os.File           { return e.base.File() }
func (e *Engine) MTU() (int, error)        { return e.base.MTU() }
func (e *Engine) Name() (string, error)    { return e.base.Name() }
func (e *Engine) Events() <-chan tun.Event { return e.base.Events() }
func (e *Engine) BatchSize() int           { return e.base.BatchSize() }

func (e *Engine) Write(bufs [][]byte, offset int) (int, error) {
	return e.base.Write(bufs, offset)
}

func (e *Engine) Close() error {
	e.once.Do(func() {
		e.policy.Store(nil)
		e.cancel()
		e.mu.Lock()
		relays := make([]*relay, 0, len(e.relays))
		for r := range e.relays {
			relays = append(relays, r)
		}
		e.mu.Unlock()
		for _, r := range relays {
			r.abort()
		}
		e.stackMu.Lock()
		if e.stk != nil {
			e.stk.Close()
			e.ep.Close()
		}
		e.stackMu.Unlock()
	})
	return e.base.Close()
}

// Read returns only the packets bound for the tunnel.
func (e *Engine) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	for {
		n, err := e.base.Read(bufs, sizes, offset)
		if err != nil {
			return 0, err
		}
		p := e.currentPolicy()
		if p == nil {
			return n, nil
		}
		out := 0
		for i := range n {
			pkt := bufs[i][offset : offset+sizes[i]]
			if !e.route(p, pkt) {
				continue
			}
			if out != i {
				copy(bufs[out][offset:], pkt)
				sizes[out] = sizes[i]
			}
			out++
		}
		if out > 0 || n == 0 {
			return out, nil
		}
	}
}

// route reports whether pkt goes into the tunnel; otherwise the engine has taken or dropped it.
func (e *Engine) route(p Policy, pkt []byte) bool {
	info, kind := parsePacket(pkt)
	var v Verdict
	switch kind {
	case kindFlow:
		var held bool
		if v, held = e.verdict(p, info, pkt); held {
			return false
		}
		if info.isFrag {
			e.rememberFrag(info.frag, v)
		}
	case kindFragment:
		var ok, held bool
		if v, ok, held = e.fragVerdict(info.frag, pkt); held {
			return false
		} else if !ok {
			v = p.Unknown()
		}
	default:
		v = p.Unknown()
	}
	if v == Tunnel {
		return true
	}
	e.handle(v, pkt, info, kind)
	return false
}

// handle sends on a packet that doesn't go into the tunnel.
func (e *Engine) handle(v Verdict, pkt []byte, info packetInfo, kind packetKind) {
	switch v {
	case Bypass:
		e.inject(pkt)
	case Block:
		if kind == kindFlow {
			e.reject(pkt, info)
		}
	}
}

// verdict gives the flow's verdict, or holds pkt while a worker decides it.
func (e *Engine) verdict(p Policy, info packetInfo, pkt []byte) (Verdict, bool) {
	return e.verdictTry(p, info, pkt, 0)
}

func (e *Engine) verdictTry(p Policy, info packetInfo, pkt []byte, tries int) (Verdict, bool) {
	f := info.flow
	now := e.now.Load()
	e.mu.Lock()
	if s := e.flows[f]; s != nil && !s.pending && (opensConnection(info, pkt) || e.closedSinceLocked(f, s)) {
		// A new TCP connection on the ports of an earlier one, or UDP from a port whose socket
		// closed since: maybe another app's, so decided afresh, not given the earlier verdict
		delete(e.flows, f)
	} else if s != nil {
		s.seen.Store(now)
		if s.pending {
			e.holdLocked(s, info, pkt)
			e.mu.Unlock()
			return 0, true
		}
		v := s.v
		e.mu.Unlock()
		return v, false
	}
	// Full: forget flows idle 10s, at most once a second, so a flood of new flows doesn't walk
	// the whole table for each
	if len(e.flows) >= maxFlows && now-e.fullSweep >= int64(time.Second) {
		e.fullSweep = now
		e.sweepLocked(now - int64(10*time.Second))
	}
	// The policy that goes with this generation: one Read loaded earlier may have been replaced
	// since, and a verdict from it must not be kept past its Reset
	gen, closes := e.gen, e.udpCloses
	if p = e.currentPolicy(); p == nil {
		e.mu.Unlock()
		return Tunnel, false
	}
	if e.release.Load() != nil && len(e.flows) < maxFlows {
		s := &flowState{pending: true, closes: closes}
		s.seen.Store(now)
		select {
		case e.jobs <- decideJob{p, f, s, gen}:
			e.flows[f] = s
			e.holdLocked(s, info, pkt)
			e.mu.Unlock()
			return 0, true
		default:
			// Every worker busy and the queue full: decided here, as without workers
		}
	}
	e.mu.Unlock()

	s := &flowState{v: p.Decide(f), closes: closes}
	s.seen.Store(now)
	e.count(s.v)
	e.mu.Lock()
	if e.gen != gen {
		e.mu.Unlock()
		// Reset while deciding: decided again under the new policy, not lost (a one-shot UDP
		// query would wait out its timeout). Dropped only if resets keep coming, as a full link
		// drops it.
		if tries < 2 {
			return e.verdictTry(nil, info, pkt, tries+1)
		}
		return 0, true
	}
	if len(e.flows) < maxFlows {
		e.flows[f] = s
	}
	e.mu.Unlock()
	return s.v, false
}

func (e *Engine) count(v Verdict) {
	switch v {
	case Tunnel:
		e.tunneled.Add(1)
	case Bypass:
		e.bypassed.Add(1)
	default:
		e.blocked.Add(1)
	}
}

// holdLocked keeps a copy of a waiting flow's packet. A first fragment makes the rest of its
// datagram wait with the flow.
func (e *Engine) holdLocked(s *flowState, info packetInfo, pkt []byte) {
	if len(s.held) < s.heldLimit() {
		s.held = append(s.held, slices.Clone(pkt))
	}
	if info.isFrag && len(e.frags) < maxFrags {
		e.frags[info.frag] = &fragState{seen: e.now.Load(), flow: s}
	}
}

func (e *Engine) decideLoop() {
	for {
		select {
		case <-e.ctx.Done():
			return
		case j := <-e.jobs:
			e.decide(j)
		}
	}
}

// decide reaches a held flow's verdict and sends its packets on, in order. Packets that arrive
// while the held ones are sent wait behind them.
func (e *Engine) decide(j decideJob) {
	v := j.p.Decide(j.f)
	e.count(v)
	send := e.release.Load()
	for round := 1; ; round++ {
		// Per round, so a Reset waits for one batch, not for a busy flow to go quiet
		e.releasing.RLock()
		e.mu.Lock()
		if j.gen != e.gen || e.ctx.Err() != nil {
			held, closed := j.s.held, e.ctx.Err() != nil
			j.s.held = nil
			e.mu.Unlock()
			e.releasing.RUnlock()
			if !closed {
				// Reset since: what it held is decided again under the new policy, as on the
				// read path, so a one-shot UDP query isn't lost
				e.reroute(held, send)
			}
			return
		}
		j.s.v = v
		j.s.decided = true
		held := j.s.held
		j.s.held = nil
		// Done once nothing more came in, or after a few rounds: a busy flow's next packets then
		// take the read path, and only this last batch can be overtaken by them
		last := len(held) == 0 || round >= maxReleaseRounds
		if last {
			j.s.pending = false
		}
		e.mu.Unlock()
		for _, pkt := range held {
			if v == Tunnel {
				(*send)(pkt)
				continue
			}
			info, kind := parsePacket(pkt)
			e.handle(v, pkt, info, kind)
		}
		e.releasing.RUnlock()
		if last {
			return
		}
	}
}

// reroute sends packets through the engine again, in order, as if just read. A new flow is held
// and decided again; its later packets wait behind the first.
func (e *Engine) reroute(pkts [][]byte, send *func([]byte)) {
	for _, pkt := range pkts {
		p := e.currentPolicy()
		if p == nil || e.route(p, pkt) {
			(*send)(pkt)
		}
	}
}

func (e *Engine) rememberFrag(k fragKey, v Verdict) {
	e.mu.Lock()
	if len(e.frags) < maxFrags {
		e.frags[k] = &fragState{v: v, seen: e.now.Load()}
	}
	e.mu.Unlock()
}

// fragVerdict gives the verdict of a later fragment's datagram, or holds it with its flow.
func (e *Engine) fragVerdict(k fragKey, pkt []byte) (v Verdict, ok, held bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.frags[k]
	if s == nil {
		e.unknown.Add(1)
		return 0, false, false
	}
	if s.flow == nil {
		return s.v, true, false
	}
	if s.flow.pending {
		if len(s.flow.held) < s.flow.heldLimit() {
			s.flow.held = append(s.flow.held, slices.Clone(pkt))
		}
		return 0, false, true
	}
	return s.flow.v, true, false
}

func (e *Engine) sweepLocked(cutoff int64) {
	for f, s := range e.flows {
		if s.seen.Load() < cutoff {
			delete(e.flows, f)
		}
	}
}

// reject answers a blocked packet, so the app fails at once instead of waiting out a timeout.
func (e *Engine) reject(pkt []byte, info packetInfo) {
	out := rejectPacket(pkt, info)
	if out == nil {
		return
	}
	b := make([]byte, writeOffset+len(out))
	copy(b[writeOffset:], out)
	_, _ = e.base.Write([][]byte{b}, writeOffset)
}

// netstack returns the stack bypassed packets go into, made on first use.
func (e *Engine) netstack() (*channel.Endpoint, error) {
	e.stackMu.Lock()
	defer e.stackMu.Unlock()
	if e.ep != nil {
		return e.ep, nil
	}
	if e.ctx.Err() != nil {
		return nil, net.ErrClosed
	}
	stk := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol},
	})
	sack := tcpip.TCPSACKEnabled(true)
	moderate := tcpip.TCPModerateReceiveBufferOption(true)
	rcv := tcpip.TCPReceiveBufferSizeRangeOption{Min: 4 << 10, Default: 1 << 20, Max: 8 << 20}
	snd := tcpip.TCPSendBufferSizeRangeOption{Min: 4 << 10, Default: 1 << 20, Max: 8 << 20}
	for _, opt := range []tcpip.SettableTransportProtocolOption{&sack, &moderate, &rcv, &snd} {
		if terr := stk.SetTransportProtocolOption(tcp.ProtocolNumber, opt); terr != nil {
			stk.Close()
			return nil, errors.New(terr.String())
		}
	}
	ep := channel.New(1024, uint32(e.mtu), "")
	if terr := stk.CreateNIC(nicID, ep); terr != nil {
		stk.Close()
		return nil, errors.New(terr.String())
	}
	// Accept connections to any address, and answer from it
	stk.SetPromiscuousMode(nicID, true)
	stk.SetSpoofing(nicID, true)
	stk.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})
	stk.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(stk, 0, 1024, e.handleTCP).HandlePacket)
	stk.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(stk, e.handleUDP).HandlePacket)
	e.stk, e.ep = stk, ep
	go e.writeLoop(ep)
	return ep, nil
}

func (e *Engine) inject(pkt []byte) {
	ep, err := e.netstack()
	if err != nil {
		log.Error(tag, "stack: %v", err)
		return
	}
	proto := header.IPv4ProtocolNumber
	if pkt[0]>>4 == 6 {
		proto = header.IPv6ProtocolNumber
	}
	pkb := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(pkt)})
	ep.InjectInbound(proto, pkb)
	pkb.DecRef()
}

// writeLoop sends what the stack answers bypassed apps back to them through the TUN.
func (e *Engine) writeLoop(ep *channel.Endpoint) {
	// The TUN copies what it's given before Write returns, so the buffers are reused
	store := make([][]byte, writeBatch)
	for i := range store {
		store[i] = make([]byte, writeOffset+e.mtu+128)
	}
	bufs := make([][]byte, 0, writeBatch)
	for {
		pkt := ep.ReadContext(e.ctx)
		if pkt == nil {
			return
		}
		bufs = append(bufs[:0], fill(&store[0], pkt))
		for len(bufs) < writeBatch {
			more := ep.Read()
			if more == nil {
				break
			}
			bufs = append(bufs, fill(&store[len(bufs)], more))
		}
		if _, err := e.base.Write(bufs, writeOffset); err != nil && e.ctx.Err() == nil {
			log.Debug(tag, "write: %v", err)
		}
	}
}

// fill copies pkt after the write offset into *b, growing it if needed, and releases pkt.
func fill(b *[]byte, pkt *stack.PacketBuffer) []byte {
	n := pkt.Size()
	if cap(*b) < writeOffset+n {
		*b = make([]byte, writeOffset+n)
	}
	out := (*b)[:writeOffset+n]
	off := writeOffset
	for _, s := range pkt.AsSlices() {
		off += copy(out[off:], s)
	}
	pkt.DecRef()
	return out
}

// tick keeps a coarse clock for flow ages and forgets idle flows and fragments.
func (e *Engine) tick() {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	sweep := 0
	for {
		select {
		case <-e.ctx.Done():
			return
		case now := <-t.C:
			e.now.Store(now.UnixNano())
			if sweep++; sweep < sweepEvery {
				continue
			}
			sweep = 0
			fragCutoff := now.Add(-fragIdle).UnixNano()
			e.mu.Lock()
			e.sweepLocked(now.Add(-flowIdle).UnixNano())
			for k, s := range e.frags {
				if s.seen < fragCutoff {
					delete(e.frags, k)
				}
			}
			e.mu.Unlock()
		}
	}
}

// track registers a relay for Reset to find. A reset since its flow was decided cleared the
// flow's verdict and may have missed the relay, so then the relay is decided again here.
func (e *Engine) track(r *relay) bool {
	e.mu.Lock()
	if e.ctx.Err() != nil {
		e.mu.Unlock()
		return false
	}
	e.relays[r] = struct{}{}
	s, ok := e.flows[r.flow]
	// A flow still waiting for its verdict has none yet: decided here like a flow not in the table
	decided := ok && (!s.pending || s.decided)
	var v Verdict
	if decided {
		v = s.v
	}
	e.mu.Unlock()
	keep := decided && v == Bypass
	if !decided {
		p := e.currentPolicy()
		keep = p != nil && p.Decide(r.flow) == Bypass
	}
	if !keep {
		e.untrack(r)
	}
	return keep
}

func (e *Engine) untrack(r *relay) {
	e.mu.Lock()
	delete(e.relays, r)
	e.mu.Unlock()
}

// udpRelayDone ends a UDP relay and forgets its flow's verdict with it. UDP has no connection to
// end: a verdict kept past its relay could be taken by another app's socket on the same port.
// closedSinceLocked reports whether a UDP socket on the flow's source port was reported closed
// after the flow's verdict. Caller holds mu.
func (e *Engine) closedSinceLocked(f Flow, s *flowState) bool {
	return f.Proto == protoUDP && e.udpClosed[f.Src.Port()] > s.closes
}

func (e *Engine) udpRelayDone(r *relay) {
	e.mu.Lock()
	// Already gone if ForgetUDPSource cut it: the flow may have a newer verdict by now
	if _, ok := e.relays[r]; ok {
		delete(e.relays, r)
		if s, ok := e.flows[r.flow]; ok && !s.pending {
			delete(e.flows, r.flow)
		}
	}
	e.mu.Unlock()
}

// ForgetUDPSource is told that src, an app's UDP socket, has closed. Every UDP flow from its port
// is decided again on its next packet, whatever its verdict: another app's socket on the port
// mustn't take the closed one's bypass, nor an allowed app's verdict past the block list. The
// flows the closed socket bypassed have their relays ended. An unspecified address, a socket
// bound to every address, stands for any.
func (e *Engine) ForgetUDPSource(src netip.AddrPort) {
	addr := src.Addr().Unmap()
	every := !addr.IsValid() || addr.IsUnspecified()
	var cut []*relay
	e.mu.Lock()
	// By port alone: a flow decided again needlessly costs one more lookup
	e.udpCloses++
	if e.udpClosed == nil {
		e.udpClosed = map[uint16]uint64{}
	}
	e.udpClosed[src.Port()] = e.udpCloses
	for r := range e.relays {
		f := r.flow
		if f.Proto != protoUDP || f.Src.Port() != src.Port() || (!every && f.Src.Addr() != addr) {
			continue
		}
		if s, ok := e.flows[f]; ok && !s.pending {
			delete(e.flows, f)
		}
		delete(e.relays, r)
		cut = append(cut, r)
	}
	e.mu.Unlock()
	for _, r := range cut {
		r.abort()
	}
}

// ForgetUDP forgets every UDP verdict, so each flow is decided again on its next packet, for when
// socket closes may have been missed. Relays are left running: a flow whose app still owns it is
// bypassed again, into the same relay.
func (e *Engine) ForgetUDP() {
	e.mu.Lock()
	for f, s := range e.flows {
		if f.Proto == protoUDP && !s.pending {
			delete(e.flows, f)
		}
	}
	e.mu.Unlock()
}

func (e *Engine) handleTCP(r *tcp.ForwarderRequest) {
	id := r.ID()
	dst := netip.AddrPortFrom(addrOf(id.LocalAddress), id.LocalPort)
	ctx, cancel := context.WithTimeout(e.ctx, dialTimeout)
	out, err := e.dial(ctx, "tcp", dst.String())
	cancel()
	if err != nil {
		// Refused or unreachable: the app sees a reset, as it would without the tunnel
		r.Complete(true)
		return
	}
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		out.Close()
		r.Complete(true)
		return
	}
	r.Complete(false)
	app := gonet.NewTCPConn(&wq, ep)
	rl := &relay{
		flow: Flow{Proto: protoTCP, Src: keyAddrPort(id.RemoteAddress, id.RemotePort), Dst: keyAddrPort(id.LocalAddress, id.LocalPort)},
		abort: func() {
			// A reset to the app, so it reconnects and its next connection is decided again
			ep.Abort()
			_ = out.Close()
		},
	}
	if !e.track(rl) {
		rl.abort()
		return
	}
	defer e.untrack(rl)
	relayTCP(app, out)
}

func relayTCP(app *gonet.TCPConn, out net.Conn) {
	done := make(chan struct{}, 2)
	go func() {
		_, _ = io.Copy(out, app)
		if c, ok := out.(interface{ CloseWrite() error }); ok {
			_ = c.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		_, _ = io.Copy(app, out)
		_ = app.CloseWrite()
		done <- struct{}{}
	}()
	<-done
	<-done
	_ = app.Close()
	_ = out.Close()
}

func (e *Engine) handleUDP(r *udp.ForwarderRequest) bool {
	id := r.ID()
	dst := netip.AddrPortFrom(addrOf(id.LocalAddress), id.LocalPort)
	var wq waiter.Queue
	ep, terr := r.CreateEndpoint(&wq)
	if terr != nil {
		return true
	}
	app := gonet.NewUDPConn(&wq, ep)
	go func() {
		ctx, cancel := context.WithTimeout(e.ctx, dialTimeout)
		out, err := e.dial(ctx, "udp", dst.String())
		cancel()
		if err != nil {
			_ = app.Close()
			return
		}
		rl := &relay{
			flow: Flow{Proto: protoUDP, Src: keyAddrPort(id.RemoteAddress, id.RemotePort), Dst: keyAddrPort(id.LocalAddress, id.LocalPort)},
			abort: func() {
				_ = app.Close()
				_ = out.Close()
			},
		}
		if !e.track(rl) {
			rl.abort()
			return
		}
		defer e.udpRelayDone(rl)
		relayUDP(app, out)
	}()
	return true
}

// relayUDP copies datagrams both ways until neither side has sent anything for udpIdle.
func relayUDP(app *gonet.UDPConn, out net.Conn) {
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	copyDatagrams := func(dst, src net.Conn) {
		buf := make([]byte, 65535)
		for {
			_ = src.SetReadDeadline(time.Now().Add(udpIdle))
			n, err := src.Read(buf)
			if err != nil {
				var ne net.Error
				if errors.As(err, &ne) && ne.Timeout() && time.Since(time.Unix(0, last.Load())) < udpIdle {
					continue
				}
				break
			}
			last.Store(time.Now().UnixNano())
			if _, err := dst.Write(buf[:n]); err != nil {
				break
			}
		}
		_ = app.Close()
		_ = out.Close()
	}
	go copyDatagrams(out, app)
	copyDatagrams(app, out)
}

// addrOf is a stack address as a plain address, v4-mapped ones unmapped, for dialing.
func addrOf(a tcpip.Address) netip.Addr {
	ip, _ := netip.AddrFromSlice(a.AsSlice())
	return ip.Unmap()
}

// keyAddrPort is a stack address and port as parsePacket reads them from a packet.
func keyAddrPort(a tcpip.Address, port uint16) netip.AddrPort {
	ip, _ := netip.AddrFromSlice(a.AsSlice())
	return netip.AddrPortFrom(ip, port)
}
