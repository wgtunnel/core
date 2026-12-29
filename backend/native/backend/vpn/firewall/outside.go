package firewall

import (
	"net/netip"
	"slices"

	"go4.org/netipx"
)

// Scope is what the active tunnel's config routes. The firewall lets out of the physical NIC only
// what the config keeps outside the tunnel, so a route the network installs can't pull tunneled
// traffic out (TunnelCrack's LocalNet attack).
type Scope struct {
	// Routes are the tunnel's AllowedIPs, with DisallowedIPs already taken out.
	Routes []netip.Prefix
	// Exceptions are the DisallowedIPs of a full tunnel.
	Exceptions []netip.Prefix
}

// PrivateRanges are the addresses that never reach past the local networks: private,
// link-local, multicast and broadcast.
var PrivateRanges = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

func (s Scope) Equal(o Scope) bool {
	return slices.Equal(s.Routes, o.Routes) && slices.Equal(s.Exceptions, o.Exceptions)
}

// Outside returns the destinations a blocking firewall lets out of the physical NIC for one
// address family.
//
// The config decides first: what it routes into the tunnel never leaves outside it, and a family
// the tunnel isolates without routing any of it (required, no routes) lets out only its
// exceptions. The kill switch then narrows that to the local networks the user allowed. Routing
// can keep a range outside the tunnel, but only "Allow local network" lets it through the kill
// switch, with the tunnel up or down, so DisallowedIPs and bypassed apps never get past it.
func Outside(v4 bool, s Scope, local []netip.Prefix, killSwitch, required bool) []netip.Prefix {
	all := netip.MustParsePrefix("::/0")
	if v4 {
		all = netip.MustParsePrefix("0.0.0.0/0")
	}
	routes := family(s.Routes, v4)

	var b netipx.IPSetBuilder
	switch {
	case len(routes) > 0:
		b.AddPrefix(all)
		for _, p := range routes {
			b.RemovePrefix(p)
		}
		for _, p := range family(s.Exceptions, v4) {
			b.AddPrefix(p)
		}
	case required:
		for _, p := range family(s.Exceptions, v4) {
			b.AddPrefix(p)
		}
	default:
		b.AddPrefix(all)
	}
	if killSwitch {
		var l netipx.IPSetBuilder
		for _, p := range family(local, v4) {
			l.AddPrefix(p)
		}
		ls, err := l.IPSet()
		if err != nil {
			return nil
		}
		b.Intersect(ls)
	}
	set, err := b.IPSet()
	if err != nil {
		return nil
	}
	return set.Prefixes()
}

// KillSwitchOutside is Outside for both families with the kill switch on.
func KillSwitchOutside(s Scope, local []netip.Prefix, requiredV4, requiredV6 bool) []netip.Prefix {
	return append(Outside(true, s, local, true, requiredV4), Outside(false, s, local, true, requiredV6)...)
}

func family(prefixes []netip.Prefix, v4 bool) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range prefixes {
		if p.IsValid() && p.Addr().Is4() == v4 {
			out = append(out, p.Masked())
		}
	}
	return out
}

// GuestOutside returns where a VM guest may send while the host blocks, for a guest whose
// traffic the host firewall never sees: WSL2 and other Hyper-V guests on Windows. Their filter
// sits on the virtual switch, ahead of the host's routing, so it can't tell tunneled packets from
// the rest and works by destination alone.
//
// The guest gets the host's pass set, plus what the tunnel routes. A route that only partly
// covers private space, such as a default route, leaves the private ranges out, since the host
// routes its local networks outside the tunnel and the guest must not reach them where the host
// can't. A route entirely inside private space, such as a corporate subnet, stays. A family the
// host doesn't block is left open.
func GuestOutside(s Scope, pass []netip.Prefix, blockV4, blockV6 bool) []netip.Prefix {
	private, err := privateSet()
	if err != nil {
		return nil
	}

	var b netipx.IPSetBuilder
	if !blockV4 {
		b.AddPrefix(netip.MustParsePrefix("0.0.0.0/0"))
	}
	if !blockV6 {
		b.AddPrefix(netip.MustParsePrefix("::/0"))
	}
	for _, r := range s.Routes {
		if !r.IsValid() {
			continue
		}
		r = r.Masked()
		if private.ContainsPrefix(r) {
			b.AddPrefix(r)
			continue
		}
		var rb netipx.IPSetBuilder
		rb.AddPrefix(r)
		rb.RemoveSet(private)
		rs, err := rb.IPSet()
		if err != nil {
			return nil
		}
		b.AddSet(rs)
	}
	for _, p := range pass {
		if p.IsValid() {
			b.AddPrefix(p.Masked())
		}
	}
	set, err := b.IPSet()
	if err != nil {
		return nil
	}
	return set.Prefixes()
}

// PrivateRoutes returns the tunnel routes that lie entirely inside private space, such as a
// corporate subnet. A VM guest may reach these through the tunnel while the host blocks.
func PrivateRoutes(s Scope) []netip.Prefix {
	private, err := privateSet()
	if err != nil {
		return nil
	}
	var b netipx.IPSetBuilder
	for _, r := range s.Routes {
		if r.IsValid() && private.ContainsPrefix(r.Masked()) {
			b.AddPrefix(r.Masked())
		}
	}
	set, err := b.IPSet()
	if err != nil {
		return nil
	}
	return set.Prefixes()
}

func privateSet() (*netipx.IPSet, error) {
	var b netipx.IPSetBuilder
	for _, p := range PrivateRanges {
		b.AddPrefix(p)
	}
	return b.IPSet()
}
