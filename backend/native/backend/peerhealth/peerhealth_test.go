package peerhealth

import (
	"sync"
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
)

var peerA, peerB, peerC = device.NoisePublicKey{1}, device.NoisePublicKey{2}, device.NoisePublicKey{3}

func healthy(pk device.NoisePublicKey) device.StatusEvent {
	return device.StatusEvent{Peer: pk, Code: device.StatusHealthy}
}

func failing(pk device.NoisePublicKey, active bool) device.StatusEvent {
	return device.StatusEvent{Peer: pk, Code: device.StatusUnhealthy, Reason: device.StatusReasonNoResponse, Active: active}
}

func TestStatus(t *testing.T) {
	for _, tc := range []struct {
		name   string
		events []device.StatusEvent
		want   device.StatusCode
	}{
		{"one healthy peer", []device.StatusEvent{healthy(peerA)}, device.StatusHealthy},
		{"one active failing peer", []device.StatusEvent{failing(peerA, true)}, device.StatusUnhealthy},
		{"one idle failing peer", []device.StatusEvent{failing(peerA, false)}, device.StatusUnhealthy},
		{
			"active failing peer beside a healthy one",
			[]device.StatusEvent{healthy(peerB), failing(peerA, true), healthy(peerB)},
			device.StatusUnhealthy,
		},
		{
			"idle failing peer beside a healthy one",
			[]device.StatusEvent{healthy(peerB), failing(peerC, false)},
			device.StatusHealthy,
		},
		{
			"idle failing peers and nothing healthy",
			[]device.StatusEvent{failing(peerB, false), failing(peerC, false)},
			device.StatusUnhealthy,
		},
		{
			"failing peer that recovers",
			[]device.StatusEvent{healthy(peerB), failing(peerA, true), healthy(peerA)},
			device.StatusHealthy,
		},
		{
			"failing peer that goes idle beside a healthy one",
			[]device.StatusEvent{healthy(peerB), failing(peerA, true), failing(peerA, false)},
			device.StatusHealthy,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reported []device.StatusCode
			tun := New("test", func(code device.StatusCode) { reported = append(reported, code) })
			for _, ev := range tc.events {
				tun.OnStatus(ev)
			}
			if len(reported) != len(tc.events) {
				t.Fatalf("reported %d times, want once per event", len(reported))
			}
			if got := reported[len(reported)-1]; got != tc.want {
				t.Errorf("last report %v, want %v", got, tc.want)
			}
			if got, ok := tun.Status(); !ok || got != tc.want {
				t.Errorf("Status() = %v, %v, want %v", got, ok, tc.want)
			}
		})
	}
}

func TestStatusBeforeAnyEvent(t *testing.T) {
	if _, ok := New("test", nil).Status(); ok {
		t.Fatal("status known before any peer reported")
	}
}

func TestNilReportOnlyLogs(t *testing.T) {
	tun := New("test", nil)
	tun.OnStatus(failing(peerA, true))
	if got, _ := tun.Status(); got != device.StatusUnhealthy {
		t.Fatalf("Status() = %v, want unhealthy", got)
	}
}

// Events from different peers arrive on different goroutines. The last status passed to report
// must match the tunnel's final state.
func TestConcurrentEventsReportInOrder(t *testing.T) {
	for range 200 {
		var mu sync.Mutex
		var last device.StatusCode
		tun := New("test", func(code device.StatusCode) {
			mu.Lock()
			last = code
			mu.Unlock()
		})
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for i := range 50 {
				tun.OnStatus(failing(peerA, i%2 == 0))
			}
		}()
		go func() {
			defer wg.Done()
			for range 50 {
				tun.OnStatus(healthy(peerB))
			}
		}()
		wg.Wait()
		want, _ := tun.Status()
		if last != want {
			t.Fatalf("last report %v, final status %v", last, want)
		}
	}
}

func TestShortKey(t *testing.T) {
	var pk device.NoisePublicKey
	for i := range pk {
		pk[i] = byte(i)
	}
	if got, want := shortKey(pk), "AAEC…dHh8"; got != want {
		t.Errorf("shortKey = %q, want %q", got, want)
	}
}
