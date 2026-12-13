package log

import (
	"fmt"
	"net"
	"net/netip"
	"strings"
)

// RedactName returns a debug-log-safe version of a DNS name
func RedactName(name string) string {
	hasTrailingDot := strings.HasSuffix(name, ".")
	trimmed := strings.TrimSuffix(name, ".")
	if trimmed == "" {
		return name
	}

	labels := strings.Split(trimmed, ".")
	out := trimmed
	if len(labels) > 2 {
		out = "***." + strings.Join(labels[len(labels)-2:], ".")
	}
	if hasTrailingDot {
		out += "."
	}
	return out
}

// RedactIP keeps only the address family and network part, since a peer
// endpoint can be someone's home address.
func RedactIP(a netip.Addr) string {
	a = a.Unmap()
	switch {
	case !a.IsValid():
		return "invalid"
	case a.Is4():
		b := a.As4()
		return fmt.Sprintf("%d.%d.x.x", b[0], b[1])
	default:
		b := a.As16()
		return fmt.Sprintf("%x:%x:x", uint16(b[0])<<8|uint16(b[1]), uint16(b[2])<<8|uint16(b[3]))
	}
}

// RedactEndpoint redacts the host of a host:port, keeping the port.
func RedactEndpoint(endpoint string) string {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return "invalid"
	}
	if a, err := netip.ParseAddr(host); err == nil {
		return net.JoinHostPort(RedactIP(a), port)
	}
	return net.JoinHostPort(RedactName(host), port)
}
