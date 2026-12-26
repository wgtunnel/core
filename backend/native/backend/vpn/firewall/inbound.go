package firewall

import (
	"cmp"
	"net/netip"
	"slices"
)

// InboundPort is a local proxy port that devices on the local network may connect to
// while the kill switch is on. Proto is "tcp" or "udp".
type InboundPort struct {
	Proto string
	Port  uint16
}

// ProxyInbound is implemented by firewalls that block inbound traffic, so local proxies
// bound to a network address stay reachable from the local network.
type ProxyInbound interface {
	// SetProxyInbound sets the inbound ports of one proxy tunnel. Nil removes them.
	// Ports are kept while the kill switch is off and applied whenever it blocks.
	SetProxyInbound(handle int32, ports []InboundPort) error
}

// LocalSources are the local network ranges an InboundPort accepts connections from.
var LocalSources = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("fc00::/7"),
	netip.MustParsePrefix("fe80::/10"),
}

// InboundPortList merges the ports of every proxy tunnel, sorted and without duplicates.
func InboundPortList(byHandle map[int32][]InboundPort) []InboundPort {
	seen := map[InboundPort]bool{}
	var out []InboundPort
	for _, ports := range byHandle {
		for _, p := range ports {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	slices.SortFunc(out, func(a, b InboundPort) int {
		return cmp.Or(cmp.Compare(a.Port, b.Port), cmp.Compare(a.Proto, b.Proto))
	})
	return out
}
