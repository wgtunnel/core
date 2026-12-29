//go:build vmtest

package appsplit

import (
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
)

// useRelease wires the engine's held packets to WireGuard, as the daemon does (vpn.releaseHeld).
func useRelease(dev tun.Device, d *device.Device) {
	if r, ok := dev.(interface{ SetRelease(func([]byte)) }); ok {
		r.SetRelease(d.ReleaseOutboundPacket)
	}
}
