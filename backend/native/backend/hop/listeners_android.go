//go:build android

package hop

import "net/netip"

// ProxyListeners needs no firewall on Android. Inbound connections reach the proxy, and
// the protected UDP relay keeps its replies off the VPN.
type ProxyListeners struct{}

func TrackProxyListeners(int32) *ProxyListeners { return &ProxyListeners{} }

func (*ProxyListeners) Report(string, netip.AddrPort, bool) {}

func (*ProxyListeners) Release() {}
