package appsplit

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
)

func TestRelayGuard(t *testing.T) {
	var on atomic.Bool
	lan := []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")}
	killSwitchNow = func() (bool, []netip.Prefix) { return on.Load(), lan }
	relayMu.Lock()
	relays = map[*guardedConn]struct{}{}
	relayMu.Unlock()
	t.Cleanup(func() {
		killSwitchNow = currentKillSwitch
		relayMu.Lock()
		relays = map[*guardedConn]struct{}{}
		relayMu.Unlock()
	})

	var far []net.Conn // the far ends, to see the relay close
	var onDial func()
	dial := guardDial(func(context.Context, string, string) (net.Conn, error) {
		a, b := net.Pipe()
		far = append(far, b)
		if onDial != nil {
			onDial()
		}
		return a, nil
	})
	closed := func(c net.Conn) bool {
		_, err := c.Read(make([]byte, 1))
		return err != nil
	}
	ctx := context.Background()

	wan, err := dial(ctx, "tcp", "203.0.113.7:443")
	if err != nil {
		t.Fatal(err)
	}
	local, err := dial(ctx, "tcp", "192.168.1.20:80")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := dial(ctx, "tcp", "example.com:443"); err == nil {
		t.Fatal("dialed a name")
	}

	on.Store(true)
	if n := closeForbidden(); n != 1 {
		t.Fatalf("closed %d relays, want 1", n)
	}
	if !closed(far[0]) {
		t.Fatal("relay to the internet still open with the kill switch on")
	}
	go func() { _, _ = far[1].Write([]byte{1}) }()
	if closed(local) {
		t.Fatal("relay to an allowed local network was closed")
	}
	if _, err := dial(ctx, "udp", "[2001:db8::1]:53"); !errors.Is(err, errKillSwitch) {
		t.Fatalf("dial with the kill switch on: %v", err)
	}
	if _, err := dial(ctx, "tcp", "192.168.1.21:22"); err != nil {
		t.Fatalf("local network refused: %v", err)
	}

	// The kill switch goes on while a relay is being dialed
	on.Store(false)
	onDial = func() { on.Store(true) }
	if _, err := dial(ctx, "tcp", "203.0.113.8:443"); !errors.Is(err, errKillSwitch) {
		t.Fatalf("dial racing the kill switch: %v", err)
	}
	if !closed(far[len(far)-1]) {
		t.Fatal("relay dialed during the switch left open")
	}
	_ = wan.Close()
	_ = local.Close()
	relayMu.Lock()
	n := len(relays)
	relayMu.Unlock()
	if n != 1 { // the second local relay, never closed
		t.Fatalf("%d relays registered, want 1", n)
	}
}
