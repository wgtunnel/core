//go:build !android && !linux

package bind

import "github.com/amnezia-vpn/amneziawg-go/v3/conn"

// NewBind ignores the bypass flag. Windows keeps the tunnel process out of
// its own VPN routing via a daemon-level rule. A packet TTL needs a socket
// option, which the Windows RIO bind has no hook for, so it uses the std bind.
func NewBind(_ bool) conn.Bind {
	ttl := PacketTTL()
	if ttl == 0 {
		return conn.NewDefaultBind()
	}
	return conn.NewStdNetBindWithControl(withTTL(ttl))
}
