package router

import (
	"net/netip"
	"strings"

	"go4.org/netipx"
)

// TunnelExceptions returns the DisallowedIPs of every peer whose AllowedIPs and DisallowedIPs
// together cover a whole address family, so a full tunnel with exceptions is still a full tunnel.
// The client has already taken DisallowedIPs out of AllowedIPs. Exceptions for a split tunnel are
// left out, as its other traffic already goes outside the tunnel.
func TunnelExceptions(config string) []netip.Prefix {
	var out []netip.Prefix
	for _, peer := range peerRanges(config) {
		for _, all := range []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")} {
			var b netipx.IPSetBuilder
			var excluded []netip.Prefix
			for _, p := range peer.allowed {
				if p.Addr().Is4() == all.Addr().Is4() {
					b.AddPrefix(p)
				}
			}
			for _, p := range peer.disallowed {
				if p.Addr().Is4() == all.Addr().Is4() {
					b.AddPrefix(p)
					excluded = append(excluded, p)
				}
			}
			set, err := b.IPSet()
			if err == nil && len(excluded) > 0 && set.ContainsPrefix(all) {
				out = append(out, excluded...)
			}
		}
	}
	return out
}

type peerRange struct{ allowed, disallowed []netip.Prefix }

// peerRanges reads AllowedIPs and DisallowedIPs per [Peer] from a wg-quick style config.
func peerRanges(config string) []peerRange {
	var peers []peerRange
	inPeer := false
	for _, line := range strings.Split(config, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			inPeer = strings.EqualFold(strings.Trim(line, "[] "), "peer")
			if inPeer {
				peers = append(peers, peerRange{})
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !inPeer || !ok {
			continue
		}
		cur := &peers[len(peers)-1]
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "allowedips":
			cur.allowed = append(cur.allowed, parsePrefixes(value)...)
		case "disallowedips":
			cur.disallowed = append(cur.disallowed, parsePrefixes(value)...)
		}
	}
	return peers
}

func parsePrefixes(value string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range strings.Split(value, ",") {
		if p, err := netip.ParsePrefix(strings.TrimSpace(s)); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out
}
