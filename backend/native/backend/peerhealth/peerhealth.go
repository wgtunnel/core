// Package peerhealth turns a device's per-peer health events into one status for the tunnel.
//
// A tunnel is unhealthy when a peer that had data to send is failing. A failing peer with
// nothing to send, such as one that only sends keepalives, counts only when no peer is healthy.
// That keeps an unused offline peer from marking a working tunnel unhealthy, while a tunnel
// whose only peer is down is still unhealthy with or without traffic.
package peerhealth

import (
	"encoding/base64"
	"errors"
	"sync"
	"syscall"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"

	"github.com/wgtunnel/backend/log"
)

type peerState struct {
	code   device.StatusCode
	active bool
}

// Tunnel tracks the health of one device's peers.
type Tunnel struct {
	tag    string
	report func(device.StatusCode)

	// Held while reporting, so the tunnel status reaches report in the order events arrived.
	mu    sync.Mutex
	peers map[device.NoisePublicKey]peerState
}

// New returns a Tunnel that logs peer changes under tag and passes the tunnel's status to
// report after every peer change. A nil report only logs.
func New(tag string, report func(device.StatusCode)) *Tunnel {
	return &Tunnel{
		tag:    tag,
		report: report,
		peers:  make(map[device.NoisePublicKey]peerState),
	}
}

// OnStatus is the device's status callback.
func (t *Tunnel) OnStatus(ev device.StatusEvent) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.peers[ev.Peer] = peerState{code: ev.Code, active: ev.Active}
	logEvent(t.tag, ev)
	if t.report != nil {
		t.report(t.statusLocked())
	}
}

// Status is the tunnel's current status, and false before any peer has reported.
func (t *Tunnel) Status() (device.StatusCode, bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.peers) == 0 {
		return device.StatusHealthy, false
	}
	return t.statusLocked(), true
}

func (t *Tunnel) statusLocked() device.StatusCode {
	anyHealthy, idleFailing := false, false
	for _, p := range t.peers {
		switch {
		case p.code == device.StatusHealthy:
			anyHealthy = true
		case p.active:
			return device.StatusUnhealthy
		default:
			idleFailing = true
		}
	}
	if idleFailing && !anyHealthy {
		return device.StatusUnhealthy
	}
	return device.StatusHealthy
}

func logEvent(tag string, ev device.StatusEvent) {
	key := shortKey(ev.Peer)
	if ev.Code == device.StatusHealthy {
		log.Debug(tag, "Peer %s healthy", key)
		return
	}
	// The error's text includes the endpoint, so only its errno is logged
	var errno syscall.Errno
	if errors.As(ev.Err, &errno) {
		log.Debug(tag, "Peer %s unhealthy: %s, active=%t, errno %d (%v)", key, ev.Reason, ev.Active, uint64(errno), errno)
		return
	}
	log.Debug(tag, "Peer %s unhealthy: %s, active=%t", key, ev.Reason, ev.Active)
}

// shortKey abbreviates a public key the way WireGuard's own logs do.
func shortKey(pk device.NoisePublicKey) string {
	b64 := base64.StdEncoding.EncodeToString(pk[:])
	return b64[0:4] + "…" + b64[39:43]
}
