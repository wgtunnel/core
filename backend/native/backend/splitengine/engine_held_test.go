package splitengine

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"
)

// The engine's suite again with flows decided on the read path, the fallback when every worker is
// busy and the queue is full, or before WireGuard gives the engine its release.
func TestReadPathDecisions(t *testing.T) {
	decideOnReadPath = true
	defer func() { decideOnReadPath = false }()
	for name, test := range map[string]func(*testing.T){
		"NoPolicyPassesThrough":     TestNoPolicyPassesThrough,
		"Tunnel":                    TestTunnel,
		"BypassTCP":                 TestBypassTCP,
		"BypassUDP":                 TestBypassUDP,
		"BypassRefusedResetsApp":    TestBypassRefusedResetsApp,
		"BlockRejects":              TestBlockRejects,
		"PolicyChangeCutsBypass":    TestPolicyChangeCutsBypass,
		"ClearingPolicyCutsBypass":  TestClearingPolicyCutsBypass,
		"DNSAnsweredInFrontOfSplit": TestDNSAnsweredInFrontOfSplit,
	} {
		t.Run(name, test)
	}
}

// gatedPolicy decides flows to port 81 only once gate is closed, and the rest at once.
type gatedPolicy struct {
	v       Verdict
	gate    chan struct{}
	waiting atomic.Int32
}

func (p *gatedPolicy) Decide(f Flow) Verdict {
	if f.Dst.Port() == 81 {
		p.waiting.Add(1)
		<-p.gate
	}
	return p.v
}

func (p *gatedPolicy) Unknown() Verdict { return Tunnel }

// The point of deciding off the read path: a slow decision holds up only its own flow.
func TestHeldFlowDoesNotStallOthers(t *testing.T) {
	h := newHarness(t, nil)
	p := &gatedPolicy{v: Tunnel, gate: make(chan struct{})}
	h.eng.SetPolicy(p)
	go func() { _, _ = h.dialTCP(t, "203.0.113.5:81") }()
	waitFor(t, "the slow decision", func() bool { return p.waiting.Load() == 1 })
	go func() { _, _ = h.dialTCP(t, "203.0.113.5:80") }()
	waitFor(t, "the other flow in the tunnel", func() bool { return h.sawPort(80) })
	if h.sawPort(81) {
		t.Fatal("the undecided flow reached the tunnel")
	}
	close(p.gate)
	waitFor(t, "the held flow released", func() bool { return h.sawPort(81) })
}

func (h *harness) sawPort(port uint16) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, f := range h.tunneled {
		if f.Dst.Port() == port {
			return true
		}
	}
	return false
}

// Packets that arrive while the flow is decided and while its held packets are sent all reach the
// tunnel, in the order the app sent them.
func TestHeldPacketsKeepOrder(t *testing.T) {
	h := newHarness(t, nil)
	p := &gatedPolicy{v: Tunnel, gate: make(chan struct{})}
	h.eng.SetPolicy(p)
	c := h.dialUDP(t, "203.0.113.5:81")
	const n = 60
	sent := make(chan struct{})
	go func() {
		defer close(sent)
		for i := range n {
			_, _ = c.Write([]byte{byte(i)})
			if i == 20 {
				close(p.gate)
			}
		}
	}()
	<-sent
	// Until no more arrive: past maxHeld while held, datagrams are dropped, maybe the last ones
	last := -1
	waitFor(t, "datagrams to stop arriving", func() bool {
		time.Sleep(100 * time.Millisecond)
		h.mu.Lock()
		defer h.mu.Unlock()
		done := len(h.packets) > 0 && len(h.packets) == last
		last = len(h.packets)
		return done
	})
	h.mu.Lock()
	defer h.mu.Unlock()
	prev := -1
	for _, pkt := range h.packets {
		seq := int(pkt[28])
		if seq <= prev {
			t.Fatalf("datagram %d after %d", seq, prev)
		}
		prev = seq
	}
	// More than maxHeld while held are dropped, like a full link; the rest all arrive
	if len(h.packets) < min(n, maxHeld) {
		t.Fatalf("%d of %d datagrams arrived", len(h.packets), n)
	}
}

// A policy change while a flow is decided sends what it held under the new policy: nothing leaves
// on a verdict from before the change.
func TestPolicyChangeRedecidesHeldPackets(t *testing.T) {
	h := newHarness(t, nil)
	p := &gatedPolicy{v: Tunnel, gate: make(chan struct{})}
	h.eng.SetPolicy(p)
	c := h.dialUDP(t, "203.0.113.5:81")
	_, _ = c.Write([]byte("held"))
	waitFor(t, "the slow decision", func() bool { return p.waiting.Load() == 1 })
	h.eng.SetPolicy(all(Block))
	close(p.gate)
	waitFor(t, "the held packet rejected under the new policy", h.app.sawICMPUnreachable)
	if n := h.tunneledCount(); n != 0 {
		t.Fatalf("%d packets left on the old verdict", n)
	}
	_, _ = c.Write([]byte("after"))
	waitFor(t, "port unreachable under the new policy", h.app.sawICMPUnreachable)
	if n := h.tunneledCount(); n != 0 {
		t.Fatalf("%d packets reached the tunnel", n)
	}
}

// A held flow that's bypassed or blocked ends as one decided at once.
func TestHeldBypassAndBlock(t *testing.T) {
	t.Run("bypass", func(t *testing.T) {
		h := newHarness(t, nil)
		p := &gatedPolicy{v: Bypass, gate: make(chan struct{})}
		h.eng.SetPolicy(p)
		go func() {
			for p.waiting.Load() == 0 {
				time.Sleep(time.Millisecond)
			}
			time.Sleep(50 * time.Millisecond)
			close(p.gate)
		}()
		c, err := h.dialTCP(t, "203.0.113.5:81")
		if err != nil {
			t.Fatal(err)
		}
		if err := echo(t, c, "through the bypass after a slow decision"); err != nil {
			t.Fatal(err)
		}
		if n := h.tunneledCount(); n != 0 {
			t.Fatalf("%d packets reached the tunnel", n)
		}
	})
	t.Run("block", func(t *testing.T) {
		h := newHarness(t, nil)
		p := &gatedPolicy{v: Block, gate: make(chan struct{})}
		h.eng.SetPolicy(p)
		close(p.gate)
		start := time.Now()
		if _, err := h.dialTCP(t, "203.0.113.5:81"); err == nil {
			t.Fatal("connected while blocked")
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("block took %v to fail", d)
		}
	})
}

// Later fragments of a held datagram wait with it, and follow its verdict.
func TestHeldFragments(t *testing.T) {
	first := udp4(0x2000, 7)
	later := udp4(0x0010, 7)
	first[23] = 81 // to port 81, which the policy decides slowly
	for _, v := range []Verdict{Tunnel, Block} {
		h := newHarness(t, nil)
		p := &gatedPolicy{v: v, gate: make(chan struct{})}
		h.eng.SetPolicy(p)
		if h.eng.route(p, first) {
			t.Fatalf("%v: first fragment passed before its verdict", v)
		}
		waitFor(t, "the slow decision", func() bool { return p.waiting.Load() == 1 })
		if h.eng.route(p, later) {
			t.Fatalf("%v: later fragment passed before its verdict", v)
		}
		close(p.gate)
		time.Sleep(50 * time.Millisecond)
		h.mu.Lock()
		got := len(h.packets)
		h.mu.Unlock()
		want := 0
		if v == Tunnel {
			want = 2
		}
		if got != want {
			t.Fatalf("%v: %d fragments in the tunnel, want %d", v, got, want)
		}
		// Decided now: the next fragment goes the same way at once
		if h.eng.route(p, later) != (v == Tunnel) {
			t.Fatalf("%v: fragment after the verdict", v)
		}
	}
}

// With every worker busy and the queue full, a new flow is decided on the read path rather than
// dropped or let through undecided.
func TestFullQueueDecidesOnReadPath(t *testing.T) {
	h := newHarness(t, nil)
	p := &gatedPolicy{v: Tunnel, gate: make(chan struct{})}
	defer close(p.gate)
	h.eng.SetPolicy(p)
	flow := func(i int, port uint16) packetInfo {
		return packetInfo{flow: Flow{Proto: protoUDP,
			Src: netip.AddrPortFrom(appV4, uint16(10000+i)),
			Dst: netip.AddrPortFrom(netip.MustParseAddr("203.0.113.5"), port)}}
	}
	for i := range workers + maxWaiting {
		if _, held := h.eng.verdict(p, flow(i, 81), nil); !held {
			t.Fatalf("flow %d decided on the read path with room in the queue", i)
		}
	}
	waitFor(t, "every worker busy", func() bool { return p.waiting.Load() == workers })
	v, held := h.eng.verdict(p, flow(0, 80), nil)
	if held || v != Tunnel {
		t.Fatalf("with the queue full: held=%v verdict=%v", held, v)
	}
}

// A decision still running on the read path when the policy changes doesn't outlive the change:
// its packet is dropped, and the flow is decided again under the new policy.
func TestPolicyChangeDuringReadPathDecision(t *testing.T) {
	h := newHarness(t, nil)
	h.eng.release.Store(nil)
	p := &gatedPolicy{v: Tunnel, gate: make(chan struct{})}
	h.eng.SetPolicy(p)
	pkt := udp4(0, 7)
	pkt[23] = 81
	passed := make(chan bool)
	go func() { passed <- h.eng.route(p, pkt) }()
	waitFor(t, "the slow decision", func() bool { return p.waiting.Load() == 1 })
	h.eng.SetPolicy(all(Block))
	close(p.gate)
	if <-passed {
		t.Fatal("a packet passed on the verdict of a replaced policy")
	}
	if h.eng.route(all(Block), pkt) {
		t.Fatal("the flow kept the replaced policy's verdict")
	}
}

// A relay whose flow is still waiting for its verdict is decided, not taken for a tunneled flow:
// a SYN retransmit after a Reset leaves the flow pending while the first SYN's dial completes.
func TestTrackPendingFlowIsDecided(t *testing.T) {
	h := newHarness(t, nil)
	h.eng.SetPolicy(all(Bypass))
	f := Flow{Proto: 6, Src: netip.MustParseAddrPort("10.0.0.2:40000"), Dst: netip.MustParseAddrPort("1.1.1.1:443")}
	h.eng.mu.Lock()
	h.eng.flows[f] = &flowState{pending: true}
	h.eng.mu.Unlock()
	r := &relay{flow: f, abort: func() {}}
	if !h.eng.track(r) {
		t.Fatal("relay of a pending flow the policy bypasses was dropped")
	}
	h.eng.untrack(r)
}

// A relay whose flow has its verdict but is still releasing held packets keeps that verdict: the
// owner isn't looked up again, which could fail by now and cut a relay already bypassed.
func TestTrackDecidedPendingFlowKeepsVerdict(t *testing.T) {
	h := newHarness(t, nil)
	h.eng.SetPolicy(all(Tunnel))
	f := Flow{Proto: 17, Src: netip.MustParseAddrPort("10.0.0.2:40001"), Dst: netip.MustParseAddrPort("1.1.1.1:443")}
	h.eng.mu.Lock()
	h.eng.flows[f] = &flowState{pending: true, decided: true, v: Bypass}
	h.eng.mu.Unlock()
	r := &relay{flow: f, abort: func() {}}
	if !h.eng.track(r) {
		t.Fatal("relay of a flow already decided Bypass was dropped")
	}
	h.eng.untrack(r)
}

// A flow whose packets keep coming while the worker releases them is handed to the read path
// after a few rounds, rather than kept on the worker and holding off Reset for as long as it runs.
func TestBusyHeldFlowLeavesTheWorker(t *testing.T) {
	h := newHarness(t, nil)
	f := Flow{Proto: 17, Src: netip.MustParseAddrPort("10.0.0.2:40002"), Dst: netip.MustParseAddrPort("1.1.1.1:443")}
	s := &flowState{pending: true, held: [][]byte{{1}}}
	h.eng.mu.Lock()
	h.eng.flows[f] = s
	gen := h.eng.gen
	h.eng.mu.Unlock()
	// Every packet released brings in another, as a stream that never pauses would
	more := func([]byte) {
		h.eng.mu.Lock()
		s.held = append(s.held, []byte{1})
		h.eng.mu.Unlock()
	}
	h.eng.release.Store(&more)
	done := make(chan struct{})
	go func() {
		h.eng.decide(decideJob{all(Tunnel), f, s, gen})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the worker never let go of a busy flow")
	}
	h.eng.mu.Lock()
	defer h.eng.mu.Unlock()
	if s.pending || !s.decided || s.v != Tunnel {
		t.Fatalf("flow left pending=%t decided=%t v=%v", s.pending, s.decided, s.v)
	}
}

// A packet whose verdict a Reset interrupts on the read path is decided again under the new
// policy, rather than reported held and lost: a one-shot UDP query would wait out its timeout.
func TestReadPathResetRedecides(t *testing.T) {
	e := New(newAppTUN(t), nil)
	t.Cleanup(func() { _ = e.Close() })
	var calls atomic.Int32
	e.SetPolicy(testPolicy{decide: func(Flow) Verdict {
		if calls.Add(1) == 1 {
			e.SetPolicy(all(Tunnel))
		}
		return Block
	}, unknown: Tunnel})
	pkt := udp4(0, 7)
	info, _ := parsePacket(pkt)
	v, held := e.verdict(nil, info, pkt)
	if held || v != Tunnel {
		t.Fatalf("verdict = %v held = %t, want the new policy's Tunnel", v, held)
	}
}

// A held packet isn't lost to a Reset: the new policy sends it on, as on the read path.
func TestResetRedecidesHeldPackets(t *testing.T) {
	h := newHarness(t, nil)
	p := &gatedPolicy{v: Block, gate: make(chan struct{})}
	h.eng.SetPolicy(p)
	c := h.dialUDP(t, "203.0.113.5:81")
	_, _ = c.Write([]byte("query"))
	waitFor(t, "the slow decision", func() bool { return p.waiting.Load() == 1 })
	h.eng.SetPolicy(all(Tunnel))
	close(p.gate)
	waitFor(t, "the held packet in the tunnel", func() bool { return h.sawPort(81) })
}
