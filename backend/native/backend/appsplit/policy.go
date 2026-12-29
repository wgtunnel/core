package appsplit

import (
	"net/netip"
	"slices"

	"github.com/wgtunnel/backend/splitengine"
)

// ownerLookup finds the process a flow belongs to.
type ownerLookup interface {
	Lookup(splitengine.Flow) (splitengine.Owner, error)
}

// procSet is a list of apps from the rules.
type procSet interface {
	// resolve reads what the listed paths are now, following their links, and returns the
	// matcher for one decision. Nothing is kept between decisions, so a link an update repoints
	// is followed from the next decision on.
	resolve() procMatcher
	empty() bool
}

// procMatcher matches processes against a list of apps as one decision resolved it.
type procMatcher interface {
	match(pid int, exe string) bool
}

// killSwitchState reports whether the kill switch is on, and the local networks it lets through.
type killSwitchState func() (on bool, lan []netip.Prefix)

// maxAncestors bounds the walk up a process's parents.
const maxAncestors = 32

// policy is one tunnel's view of the rules.
type policy struct {
	mode   Mode
	split  procSet
	block  procSet
	lookup ownerLookup
	// dns is the tunnel's resolvers: DNS follows the tunnel, whichever app sends it
	dns        []netip.Addr
	self       int
	killSwitch killSwitchState
}

// Unknown tunnels what can't be tied to an app: the design fails closed into the tunnel.
func (p *policy) Unknown() splitengine.Verdict { return splitengine.Tunnel }

func (p *policy) Decide(f splitengine.Flow) splitengine.Verdict {
	if f.Dst.Port() == 53 && slices.Contains(p.dns, f.Dst.Addr()) {
		return splitengine.Tunnel
	}
	if p.lookup == nil {
		return p.Unknown()
	}
	o, err := p.lookup.Lookup(f)
	if err != nil {
		return p.Unknown()
	}
	if o.PID == p.self {
		// The daemon's own traffic in the TUN was meant for the tunnel, like DNS upstreams bound to it
		return splitengine.Tunnel
	}
	listed, blocked := p.classify(o)
	if blocked {
		return splitengine.Block
	}
	v := splitengine.Tunnel
	switch p.mode {
	case ModeInclude:
		if !listed {
			v = splitengine.Bypass
		}
	case ModeExclude:
		if listed {
			v = splitengine.Bypass
		}
	}
	if v == splitengine.Bypass && p.killSwitch != nil {
		if on, lan := p.killSwitch(); on && !inPrefixes(f.Dst.Addr(), lan) {
			// The kill switch holds bypassed apps to the local network
			return splitengine.Block
		}
	}
	return v
}

// classify walks up from the owner: an app's children follow its rule. Block wins over a split.
// On macOS a helper the system started for an app, like Safari's search suggestions, isn't
// the app's child, so when the owner's own line doesn't decide it, the app responsible for it
// is walked too.
// Each list is resolved once here, for every process the walks check.
func (p *policy) classify(o splitengine.Owner) (listed, blocked bool) {
	var split, block procMatcher
	if !p.split.empty() {
		split = p.split.resolve()
	}
	if !p.block.empty() {
		block = p.block.resolve()
	}
	listed, blocked = walk(o.PID, o.Exe, split, block)
	if blocked || (listed && block == nil) {
		return listed, blocked
	}
	if r := procResponsible(o.PID); r > 1 && r != o.PID {
		l, b := walk(r, procExe(r), split, block)
		return listed || l, b
	}
	return listed, false
}

// walk checks a process and its ancestors. A nil list is empty.
func walk(pid int, exe string, split, block procMatcher) (listed, blocked bool) {
	for range maxAncestors {
		if pid <= 1 {
			break
		}
		if block != nil && block.match(pid, exe) {
			return listed, true
		}
		if !listed && split != nil && split.match(pid, exe) {
			listed = true
			if block == nil {
				break
			}
		}
		pid = procParent(pid)
		if pid <= 1 {
			break
		}
		exe = procExe(pid)
	}
	return listed, false
}

func inPrefixes(a netip.Addr, prefixes []netip.Prefix) bool {
	a = a.Unmap()
	for _, p := range prefixes {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
