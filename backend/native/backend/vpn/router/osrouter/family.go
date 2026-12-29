// Copyright (c) 2026 Zane Schepke / WG Tunnel
//
// Portions of this file are derived from Tailscale
// Copyright (c) Tailscale Inc & contributors
// Licensed under the BSD 3-Clause License
// See NOTICE and LICENSES/BSD-3-Clause.txt in the project root

package osrouter

import (
	"slices"

	"github.com/wgtunnel/backend/log"
	"github.com/wgtunnel/backend/vpn/firewall"
	"github.com/wgtunnel/backend/vpn/router"
)

// syncScope hands the firewall what the tunnel routes when it changed. applied holds what it
// has now.
func syncScope(
	fw interface{ SetTunnelScope(firewall.Scope) error },
	applied *firewall.Scope,
	c *router.Config,
) {
	var want firewall.Scope
	if c != nil {
		want = firewall.Scope{Routes: slices.Clone(c.Routes), Exceptions: slices.Clone(c.Exceptions)}
	}
	if applied.Equal(want) {
		return
	}
	if err := fw.SetTunnelScope(want); err != nil {
		log.Error(tag, "set tunnel scope: %v", err)
		return
	}
	*applied = want
}

// familyCaptures reports whether this config has a default route for the family.
func familyCaptures(c *router.Config, v4 bool) bool {
	return c.CapturesFamily(v4)
}

func hasFamilyAddress(c *router.Config, v4 bool) bool {
	if c == nil {
		return false
	}
	for _, a := range c.TunnelAddrs {
		if (v4 && a.Addr().Is4()) || (!v4 && a.Addr().Is6()) {
			return true
		}
	}
	return false
}

func familyUsable(c *router.Config, v4 bool) bool {
	if c == nil {
		return false
	}
	if v4 {
		return c.HasDefaultRouteV4()
	}
	return c.HasDefaultRouteV6()
}

// familyIsolated reports whether unmarked traffic for this family must stay
// off the physical NIC.
func familyIsolated(c *router.Config, v4 bool) bool {
	if c == nil {
		return false
	}
	if familyUsable(c, v4) || familyCaptures(c, v4) {
		return true
	}
	return familyUsable(c, !v4) && !hasFamilyAddress(c, v4)
}

// familyUnsupported is an isolated family the tun cannot carry.
func familyUnsupported(c *router.Config, v4 bool) bool {
	return familyIsolated(c, v4) && !familyUsable(c, v4)
}

// familyGuarded reports whether the firewall must block this family while the tunnel is up: an
// isolated family, or one the tunnel routes any of. The OS lets a more specific route win over
// ours, and a network that installs one inside AllowedIPs would otherwise pull that traffic out
// (TunnelCrack's LocalNet). The firewall lets out only what the config keeps outside the tunnel,
// see firewall.Outside. Linux routing already gives the tunnel those prefixes first.
func familyGuarded(c *router.Config, v4 bool) bool {
	if familyIsolated(c, v4) {
		return true
	}
	if c == nil {
		return false
	}
	for _, p := range c.Routes {
		if p.Addr().Is4() == v4 {
			return true
		}
	}
	return false
}
