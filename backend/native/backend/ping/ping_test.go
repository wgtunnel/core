package ping

import (
	"context"
	"net/netip"
	"testing"
	"time"
)

func TestPingLoopback(t *testing.T) {
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			rtts, err := Ping(context.Background(), netip.MustParseAddr(host), 3, 10*time.Millisecond, time.Second)
			if err != nil {
				t.Skipf("no ICMP socket here: %v", err)
			}
			if len(rtts) != 3 {
				t.Fatalf("got %d replies, want 3", len(rtts))
			}
		})
	}
}
