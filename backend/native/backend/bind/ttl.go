package bind

import (
	"sync/atomic"
	"syscall"
)

var packetTTL atomic.Int32

// SetPacketTTL sets the TTL (IPv4) and hop limit (IPv6) of the tunnel's outgoing UDP packets.
// 0 keeps the system default. Each bind takes the value once when it is created, so a change
// applies to tunnels started afterwards, never to a running one.
func SetPacketTTL(ttl int) {
	if ttl < 0 || ttl > 255 {
		ttl = 0
	}
	packetTTL.Store(int32(ttl))
}

func PacketTTL() int {
	return int(packetTTL.Load())
}

func applyTTL(ttl int, network string, c syscall.RawConn) error {
	if ttl == 0 {
		return nil
	}
	var opErr error
	err := c.Control(func(fd uintptr) {
		opErr = setTTL(fd, network == "udp6", ttl)
	})
	if err != nil {
		return err
	}
	return opErr
}

type controlFunc func(network, address string, c syscall.RawConn) error

// withTTL runs fns then sets ttl, fixed for the bind's lifetime so rebinds after a network change
// keep the TTL the tunnel started with.
func withTTL(ttl int, fns ...controlFunc) controlFunc {
	return func(network, address string, c syscall.RawConn) error {
		for _, fn := range fns {
			if err := fn(network, address, c); err != nil {
				return err
			}
		}
		return applyTTL(ttl, network, c)
	}
}
