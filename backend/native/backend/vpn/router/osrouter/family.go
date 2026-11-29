// Copyright (c) 2026 Zane Schepke / WG Tunnel
//
// Portions of this file are derived from Tailscale
// Copyright (c) Tailscale Inc & contributors
// Licensed under the BSD 3-Clause License
// See NOTICE and LICENSES/BSD-3-Clause.txt in the project root

package osrouter

import (
	"net/netip"
	"slices"

	"github.com/wgtunnel/backend/log"
	"github.com/wgtunnel/backend/vpn/router"
)

// syncExceptions hands the firewall the tunnel's exceptions when they changed. applied holds
// what it has now.
func syncExceptions(
	fw interface{ SetTunnelExceptions([]netip.Prefix) error },
	applied *[]netip.Prefix,
	c *router.Config,
) {
	var want []netip.Prefix
	if c != nil {
		want = c.Exceptions
	}
	if slices.Equal(*applied, want) {
		return
	}
	if err := fw.SetTunnelExceptions(want); err != nil {
		log.Error(tag, "set tunnel exceptions: %v", err)
		return
	}
	*applied = slices.Clone(want)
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
