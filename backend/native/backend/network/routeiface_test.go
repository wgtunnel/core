//go:build darwin || windows

package network

import (
	"net"
	"net/netip"
	"testing"
)

// The loopback address routes to the loopback interface, which isn't a tunnel.
func TestRouteInterfaceLoopback(t *testing.T) {
	idx := RouteInterface(netip.MustParseAddr("127.0.0.1"))
	if idx == 0 {
		t.Fatal("no interface for 127.0.0.1")
	}
	iface, err := net.InterfaceByIndex(int(idx))
	if err != nil {
		t.Fatal(err)
	}
	if iface.Flags&net.FlagLoopback == 0 {
		t.Errorf("127.0.0.1 routes to %s, not a loopback", iface.Name)
	}
}
