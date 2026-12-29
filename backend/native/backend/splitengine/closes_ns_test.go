//go:build nstest && linux

package splitengine

import (
	"net"
	"net/netip"
	"testing"
	"time"
)

// The kernel announces a UDP socket closing, with its local address and port. Run in a network
// namespace, where the test has CAP_NET_ADMIN:
//
//	go test -c -tags nstest ./splitengine -o /tmp/se.test
//	unshare -Urn /tmp/se.test -test.run TestNSUDPCloses -test.v
func TestNSUDPCloses(t *testing.T) {
	got := make(chan netip.AddrPort, 16)
	stop, err := WatchUDPCloses(func(a netip.AddrPort) { got <- a }, func() { t.Error("notices lost") })
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	for _, network := range []string{"udp4", "udp6"} {
		c, err := net.ListenUDP(network, nil)
		if err != nil {
			t.Fatal(err)
		}
		port := uint16(c.LocalAddr().(*net.UDPAddr).Port)
		_ = c.Close()
		deadline := time.After(2 * time.Second)
		for found := false; !found; {
			select {
			case a := <-got:
				found = a.Port() == port && a.Addr().IsUnspecified()
			case <-deadline:
				t.Fatalf("%s socket on port %d: no close notice", network, port)
			}
		}
	}
}
