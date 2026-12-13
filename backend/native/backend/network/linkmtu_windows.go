package network

import "golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"

// The default route interface's MTU
func linkMTU(n NetworkInfo) int {
	luid, err := winipcfg.LUIDFromIndex(n.IfIndex)
	if err != nil {
		return 0
	}
	row, err := luid.Interface()
	if err != nil {
		return 0
	}
	return int(row.MTU)
}
