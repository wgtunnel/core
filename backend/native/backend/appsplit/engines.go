package appsplit

import (
	"net/netip"
	"os"
	"slices"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	"github.com/wgtunnel/backend/log"
	"github.com/wgtunnel/backend/splitengine"
	"github.com/wgtunnel/backend/vpn/firewall"
	"github.com/wgtunnel/backend/vpn/firewall/osfirewall/firewallmgr"
)

// A kill switch or local network change decides every flow again before the call that made it
// returns, so no bypassed connection outlives the kill switch going on. Every change to the
// kill switch's state sends the notice, so nothing polls for it.
func init() { firewall.OnChange(onFirewallChange) }

// onFirewallChange closes the relays the kill switch forbids, then has the engines decide every
// flow again.
func onFirewallChange() {
	closeForbidden()
	resetAll()
}

func resetAll() {
	mu.Lock()
	active := make([]*wrapped, 0, len(engines))
	for w := range engines {
		active = append(active, w)
	}
	mu.Unlock()
	for _, w := range active {
		w.Reset()
	}
}

// policyMu makes building a policy and setting it on an engine one step. Wrap and apply build
// under mu but call SetPolicy after releasing it, so without policyMu a tunnel starting while the
// rules change could set a policy built from the old rules after apply set the new one. Lock
// order: policyMu, then mu.
var policyMu sync.Mutex

// The engines of the VPN tunnels that are up, and the rules they enforce.
var (
	mu      sync.Mutex
	rules   *Rules
	engines = map[*wrapped]struct{}{}
	lookup  ownerLookup
)

// wrapped is a tunnel's engine, which leaves the registry when the tunnel closes.
type wrapped struct {
	*splitengine.Engine
	dns  []netip.Addr
	once sync.Once
}

func (w *wrapped) Close() error {
	w.once.Do(func() {
		mu.Lock()
		delete(engines, w)
		mu.Unlock()
		s := w.Stats()
		log.Debug(tag, "engine closed: %d tunneled, %d bypassed, %d blocked, %d unknown", s.Tunneled, s.Bypassed, s.Blocked, s.Unknown)
	})
	return w.Engine.Close()
}

// Wrap puts a VPN tunnel's TUN behind the split tunneling engine. dns is the tunnel's resolvers.
// On a host that can't split, dev comes back unchanged.
func Wrap(dev tun.Device, dns []netip.Addr) tun.Device {
	if !support().Supported {
		return dev
	}
	w := &wrapped{Engine: splitengine.New(dev, guardDial(bypassDial())), dns: slices.Clone(dns)}
	policyMu.Lock()
	defer policyMu.Unlock()
	mu.Lock()
	engines[w] = struct{}{}
	p := policyLocked(w)
	mu.Unlock()
	if p != nil {
		w.SetPolicy(p)
	}
	return w
}

// apply makes r the rules every engine enforces, now and for tunnels that come up later.
func apply(r *Rules) error {
	if r != nil && r.Mode == ModeNone && len(r.Block) == 0 {
		r = nil
	}
	policyMu.Lock()
	defer policyMu.Unlock()
	mu.Lock()
	rules = r
	type update struct {
		w *wrapped
		p *policy
	}
	updates := make([]update, 0, len(engines))
	for w := range engines {
		updates = append(updates, update{w, policyLocked(w)})
	}
	mu.Unlock()
	syncCloseWatch(r != nil)
	for _, u := range updates {
		if u.p == nil {
			u.w.SetPolicy(nil)
		} else {
			u.w.SetPolicy(u.p)
		}
	}
	return nil
}

// stopCloseWatch ends the watch on app sockets closing, nil when there is none. Under policyMu.
var stopCloseWatch func()

// syncCloseWatch follows app UDP sockets closing while there are rules, so a verdict doesn't
// outlive its socket and pass to another app's socket on the same port. Where the OS gives no
// such notice, a bypass ends with its relay instead. Caller holds policyMu.
func syncCloseWatch(on bool) {
	switch {
	case on && stopCloseWatch == nil:
		stop, err := watchSocketCloses(forgetUDPSource, forgetUDP)
		if err != nil {
			log.Error(tag, "watch for closed sockets: %v", err)
			return
		}
		stopCloseWatch = stop
	case !on && stopCloseWatch != nil:
		stopCloseWatch()
		stopCloseWatch = nil
	}
}

// forgetUDPSource has every engine decide again the UDP flows from a socket that closed.
func forgetUDPSource(src netip.AddrPort) {
	for _, w := range wrappedEngines() {
		w.ForgetUDPSource(src)
	}
}

// forgetUDP has every engine decide its UDP flows again, when closes may have been missed.
func forgetUDP() {
	log.Error(tag, "closed socket notices were dropped: deciding UDP flows again")
	for _, w := range wrappedEngines() {
		w.ForgetUDP()
	}
}

func wrappedEngines() []*wrapped {
	mu.Lock()
	defer mu.Unlock()
	ws := make([]*wrapped, 0, len(engines))
	for w := range engines {
		ws = append(ws, w)
	}
	return ws
}

// policyLocked builds w's policy from the rules, nil when there are none.
func policyLocked(w *wrapped) *policy {
	if rules == nil {
		return nil
	}
	if lookup == nil {
		l, err := newOwnerLookup()
		if err != nil {
			log.Error(tag, "owner lookup: %v", err)
		} else {
			lookup = l
		}
	}
	p := &policy{
		mode:       rules.Mode,
		split:      compileApps(rules.Apps),
		block:      compileApps(rules.Block),
		dns:        w.dns,
		self:       os.Getpid(),
		killSwitch: currentKillSwitch,
	}
	if lookup != nil {
		p.lookup = lookup
		if name, err := w.Name(); err == nil {
			p.lookup = lookupOn(lookup, name)
		}
	}
	return p
}

func currentKillSwitch() (bool, []netip.Prefix) {
	fw, err := firewallmgr.Get()
	if err != nil {
		// Unknown: hold bypassed apps back, as the kill switch would
		return true, nil
	}
	// Persistent alone: it is set as soon as the kill switch is asked for, before its rules are
	// in, so bypassed apps are held back from the start
	if !fw.IsPersistent() {
		return false, nil
	}
	// What the firewall lets through, not the setting alone: a full tunnel keeps the LAN inside,
	// so bypassing to it would only be dropped, and the app would wait out a timeout
	return true, fw.KillSwitchNetworks()
}
