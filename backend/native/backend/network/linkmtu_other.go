//go:build !windows

package network

import "net"

func linkMTU(n NetworkInfo) int {
	iface, err := net.InterfaceByIndex(int(n.IfIndex))
	if err != nil {
		return 0
	}
	return iface.MTU
}
