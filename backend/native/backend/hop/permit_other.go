//go:build !darwin

package hop

import "github.com/amnezia-vpn/amneziawg-go/v3/device"

// The Linux bind marks its sockets, Windows passes the daemon, and Android protects them.
func PermitProxyPort(_ int32, _ *device.Device) {}

func ReleaseProxyPort(_ int32) {}
