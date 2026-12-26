package dns

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"
)

// TunnelDNSConfig configures WrapperTUN DNS hijacking and split DNS
// If JSON is empty, feature is off
// Upstreams are expected to be pre-resolved, unless UpstreamResolver is set
// If localSuffixes is not empty registers local transport and split rules
//
// SplitMode controls suffix routing when LocalSuffixes is non-empty:
//   - "system" or empty: suffixes routed to local, everything else to default transport
//   - "tunnel": suffixes to default transport, everything else to local
type TunnelDNSConfig struct {
	FakeDNS          string   `json:"fakeDns"`   // IPv4, required when hijack on
	FakeDNSV6        string   `json:"fakeDnsV6"` // optional; empty = no v6 fake
	DefaultTransport string   `json:"defaultTransport"`
	LocalSuffixes    []string `json:"localSuffixes"`
	Upstream         []string `json:"upstream"`
	ServerName       string   `json:"serverName"`
	// UpstreamResolver lists plain DNS servers (literal IPs, optional port)
	// queried through the tunnel to resolve doh/dot upstream hostnames.
	// Empty means upstreams are pre-resolved.
	UpstreamResolver []string `json:"upstreamResolver"`
	ForeignDNSPolicy string   `json:"foreignDnsPolicy"` // redirect | drop/block | allow
	SplitMode        string   `json:"splitMode"`        // system | tunnel
	// KillSwitchEnabled is a start-time snapshot used only on Android
	// because Android does a full teardown on kill switch enabled
	KillSwitchEnabled bool `json:"killSwitchEnabled"`
}

// ParseTunnelDNSConfig parses the TunnelDNSConfig from JSON string
// Returns (nil, nil) when jsonStr is empty (feature disabled)
func ParseTunnelDNSConfig(jsonStr string) (*TunnelDNSConfig, error) {
	if strings.TrimSpace(jsonStr) == "" {
		return nil, nil
	}
	var c TunnelDNSConfig
	if err := json.Unmarshal([]byte(jsonStr), &c); err != nil {
		return nil, fmt.Errorf("dns config: %w", err)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *TunnelDNSConfig) Validate() error {
	if c == nil {
		return fmt.Errorf("dns config: nil")
	}
	if strings.TrimSpace(c.FakeDNS) == "" {
		return fmt.Errorf("dns config: fakeDns is required")
	}

	switch c.DefaultTransport {
	case "doh", "dot", "plain", "ddr", "local":
	case "":
		return fmt.Errorf("dns config: defaultTransport is required")
	default:
		return fmt.Errorf("dns config: invalid defaultTransport %q", c.DefaultTransport)
	}

	if err := c.validateUpstreamResolver(); err != nil {
		return err
	}

	switch c.DefaultTransport {
	case "local":
		return nil

	case "plain":
		return requireUpstream(c.Upstream)

	case "ddr":
		// Upstream holds the plain resolvers that are asked for their
		// designated encrypted resolver. ServerName is optional and limits
		// which one is accepted.
		if err := requireUpstream(c.Upstream); err != nil {
			return err
		}
		for i, u := range c.Upstream {
			if _, err := ParseResolverAddr(u); err != nil {
				return fmt.Errorf("dns config: upstream[%d]: %w", i, err)
			}
		}
		return nil

	case "dot":
		if strings.TrimSpace(c.ServerName) == "" {
			return fmt.Errorf("dns config: serverName is required for dot")
		}
		return requireUpstream(c.Upstream)

	case "doh":
		if strings.TrimSpace(c.ServerName) == "" {
			return fmt.Errorf("dns config: serverName is required for doh")
		}
		if err := requireUpstream(c.Upstream); err != nil {
			return err
		}
		for i, u := range c.Upstream {
			u = strings.TrimSpace(u)
			if !strings.HasPrefix(u, "https://") {
				return fmt.Errorf("dns config: upstream[%d] must be an https URL for doh", i)
			}
		}
		return nil
	}

	return nil
}

func requireUpstream(upstream []string) error {
	if len(upstream) == 0 {
		return fmt.Errorf("dns config: upstream is required")
	}
	for i, u := range upstream {
		if strings.TrimSpace(u) == "" {
			return fmt.Errorf("dns config: upstream[%d] is empty", i)
		}
	}
	return nil
}

func (c *TunnelDNSConfig) validateUpstreamResolver() error {
	if len(c.UpstreamResolver) == 0 {
		return nil
	}
	if c.DefaultTransport != "doh" && c.DefaultTransport != "dot" {
		return fmt.Errorf("dns config: upstreamResolver requires doh or dot")
	}
	for i, r := range c.UpstreamResolver {
		if _, err := ParseResolverAddr(r); err != nil {
			return fmt.Errorf("dns config: upstreamResolver[%d]: %w", i, err)
		}
	}
	return nil
}

// ParseResolverAddr parses an upstream resolver entry: a literal IP with an
// optional port ("10.0.0.1", "10.0.0.1:5353", "fd00::1", "[fd00::1]:53").
// Hostnames are rejected, they would need a resolver of their own.
func ParseResolverAddr(s string) (netip.AddrPort, error) {
	s = strings.TrimSpace(s)
	if ap, err := netip.ParseAddrPort(s); err == nil {
		if ap.Port() == 0 {
			return netip.AddrPort{}, fmt.Errorf("invalid port in %q", s)
		}
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()), nil
	}
	a, err := netip.ParseAddr(strings.TrimSuffix(strings.TrimPrefix(s, "["), "]"))
	if err != nil || a.Zone() != "" {
		return netip.AddrPort{}, fmt.Errorf("%q is not an IP address", s)
	}
	return netip.AddrPortFrom(a.Unmap(), 53), nil
}

// Summary describes the DNS setup without upstreams, server names or suffixes.
func (c *TunnelDNSConfig) Summary() string {
	split := "none"
	if len(c.LocalSuffixes) > 0 || strings.EqualFold(strings.TrimSpace(c.SplitMode), "tunnel") {
		split = c.SplitMode
		if split == "" {
			split = "system"
		}
	}
	return fmt.Sprintf(
		"tunnel dns: transport=%s upstreams=%d serverName=%t split=%s suffixes=%d foreignPolicy=%s fakeDnsV6=%t killSwitch=%t",
		c.DefaultTransport, len(c.Upstream), c.ServerName != "", split, len(c.LocalSuffixes),
		c.ForeignDNSPolicy, c.FakeDNSV6 != "", c.KillSwitchEnabled,
	)
}
