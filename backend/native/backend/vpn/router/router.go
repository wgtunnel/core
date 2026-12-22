// Copyright (c) 2026 Zane Schepke / WG Tunnel
//
// Portions of this file are derived from Tailscale
// Copyright (c) Tailscale Inc & contributors
// Licensed under the BSD 3-Clause License
// See NOTICE and LICENSES/BSD-3-Clause.txt in the project root

package router

import (
	"net/netip"
	"reflect"
	"slices"
)

// Router is responsible for managing the system network stack.
type Router interface {
	// Set updates the OS network stack with a new Config. It may be
	// called multiple times with identical Configs, which the
	// implementation should handle gracefully. If it is a full tunnel config, kill switch is enabled
	// for the duration of the tunnel already independently enabled.
	Set(*Config) error

	// Close closes the router, cleaning up routes and disabling kill switch if it was enabled by the router.
	Close() error

	// GetPhysicalInterfaceIndex only relevant for windows, returns the index of the default physical interface
	GetPhysicalInterfaceIndex() uint32
}

// Config is the subset of configuration that is relevant to our Router
type Config struct {
	// TunnelAddrs are the addresses for the tunnel interface
	TunnelAddrs []netip.Prefix

	// DNS configured for the tunnel, falls back to system if not set
	DNS []netip.Addr

	SearchDomains []string

	// Routes are the routes that point into the tunnel
	// interface.  These are the /32 and /128 routes to peers, (AllowedIps).
	Routes []netip.Prefix

	// Falls back to WG default if not set
	MTU int

	// PeerEndpoints are /32 or /128 prefixes for every peer's public endpoint.
	PeerEndpoints []netip.Prefix

	// Exceptions are the DisallowedIPs of a full tunnel, see TunnelExceptions. Their family
	// still counts as full tunnel and the firewall lets them through.
	Exceptions []netip.Prefix
}

func (c *Config) Equal(b *Config) bool {
	if c == nil && b == nil {
		return true
	}
	if (c == nil) != (b == nil) {
		return false
	}
	return reflect.DeepEqual(c, b)
}

func (c *Config) Clone() *Config {
	if c == nil {
		return nil
	}
	c2 := *c
	c2.TunnelAddrs = slices.Clone(c.TunnelAddrs)
	c2.DNS = slices.Clone(c.DNS)
	c2.SearchDomains = slices.Clone(c.SearchDomains)
	c2.Routes = slices.Clone(c.Routes)
	c2.PeerEndpoints = slices.Clone(c.PeerEndpoints)
	c2.Exceptions = slices.Clone(c.Exceptions)
	return &c2
}

// AddRoutes adds routes as network prefixes, skipping ones already present. AllowedIPs may carry
// host bits, like 10.0.0.1/24, which WireGuard accepts but Linux and Windows reject as a route.
func (c *Config) AddRoutes(routes ...netip.Prefix) {
	for _, p := range routes {
		p = p.Masked()
		if !slices.Contains(c.Routes, p) {
			c.Routes = append(c.Routes, p)
		}
	}
}

// hasDefaultRoute checks if tunnel is full tunnel for the given family
func (c *Config) hasDefaultRoute(v4 bool) bool {
	if c == nil {
		return false
	}
	if !c.CapturesFamily(v4) {
		return false
	}
	for _, a := range c.TunnelAddrs {
		if (v4 && a.Addr().Is4()) || (!v4 && a.Addr().Is6()) {
			return true
		}
	}
	return false
}

// CapturesFamily reports a default route for the family, or exceptions to one.
func (c *Config) CapturesFamily(v4 bool) bool {
	if c == nil {
		return false
	}
	family := func(p netip.Prefix) bool { return p.Addr().Is4() == v4 }
	for _, rt := range c.Routes {
		if rt.Bits() == 0 && family(rt) {
			return true
		}
	}
	return slices.ContainsFunc(c.Exceptions, family)
}

func (c *Config) HasAnyDefaultRoute() bool {
	return c.hasDefaultRoute(true) || c.hasDefaultRoute(false)
}

// HasDefaultRouteV4 reports whether this Config is a full tunnel for IPv4 specifically.
func (c *Config) HasDefaultRouteV4() bool {
	return c.hasDefaultRoute(true)
}

// HasDefaultRouteV6 is the IPv6 counterpart of HasDefaultRouteV4.
func (c *Config) HasDefaultRouteV6() bool {
	return c.hasDefaultRoute(false)
}
