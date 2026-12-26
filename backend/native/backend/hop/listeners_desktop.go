//go:build !android

package hop

import (
	"net/netip"
	"slices"
	"sync"

	"github.com/wgtunnel/backend/log"
	"github.com/wgtunnel/backend/vpn/firewall"
	"github.com/wgtunnel/backend/vpn/firewall/osfirewall/firewallmgr"
)

// ProxyListeners tracks one proxy tunnel's listeners and opens those on a network address
// to the local network, so local devices can use the proxy while the kill switch is on.
type ProxyListeners struct {
	handle int32
	mu     sync.Mutex
	ports  []firewall.InboundPort
	closed bool
}

func TrackProxyListeners(handle int32) *ProxyListeners {
	return &ProxyListeners{handle: handle}
}

// Report is the proxy's listener hook. Loopback listeners need nothing.
func (l *ProxyListeners) Report(network string, addr netip.AddrPort, open bool) {
	if addr.Addr().IsLoopback() {
		return
	}
	p := firewall.InboundPort{Proto: network, Port: addr.Port()}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	if open {
		if slices.Contains(l.ports, p) {
			return
		}
		l.ports = append(l.ports, p)
	} else {
		i := slices.Index(l.ports, p)
		if i < 0 {
			return
		}
		l.ports = slices.Delete(l.ports, i, i+1)
	}
	l.apply()
}

// Release closes the tunnel's listeners in the firewall. Later reports are ignored.
func (l *ProxyListeners) Release() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	l.closed = true
	l.ports = nil
	l.apply()
}

func (l *ProxyListeners) apply() {
	fw, err := firewallmgr.Get()
	if err != nil {
		log.Debug(tag, "proxy listeners: firewall: %v", err)
		return
	}
	in, ok := fw.(firewall.ProxyInbound)
	if !ok {
		return
	}
	if err := in.SetProxyInbound(l.handle, slices.Clone(l.ports)); err != nil {
		log.Error(tag, "proxy listeners for handle %d: %v", l.handle, err)
	}
}
