// Package ownflows tracks the DNS engine's own connections for the TUN wrapper.
package ownflows

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
)

const (
	protoTCP = 6
	protoUDP = 17
)

// Flows tracks connections opened by the DNS engine itself, so the wrapper
// lets exactly those through its port 53 and DoT checks. Exempting the
// server address instead would let any app reach that server past the
// foreign DNS policy.
type Flows struct {
	mu    sync.Mutex
	flows map[flowKey]struct{}
	// TCP sends its SYN while the dial is still running, before the local
	// port is known, so the destination is let through for that long.
	dialing map[netip.AddrPort]int
}

type flowKey struct {
	proto   uint8
	srcPort uint16
	dst     netip.AddrPort
}

func New() *Flows {
	return &Flows{
		flows:   make(map[flowKey]struct{}),
		dialing: make(map[netip.AddrPort]int),
	}
}

// Wrap returns dial with every connection it opens registered until closed.
func (o *Flows) Wrap(
	dial func(ctx context.Context, network, addr string) (net.Conn, error),
) func(ctx context.Context, network, addr string) (net.Conn, error) {
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		proto := protoOf(network)
		dst, err := netip.ParseAddrPort(addr)
		if err != nil || proto == 0 {
			return dial(ctx, network, addr)
		}
		dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())

		if proto == protoTCP {
			o.dialStart(dst)
			defer o.dialDone(dst)
		}
		c, err := dial(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		port := localPort(c.LocalAddr())
		if port == 0 {
			return c, nil
		}
		key := flowKey{proto: proto, srcPort: port, dst: dst}
		o.mu.Lock()
		o.flows[key] = struct{}{}
		o.mu.Unlock()
		oc := &ownConn{Conn: c, release: func() {
			o.mu.Lock()
			delete(o.flows, key)
			o.mu.Unlock()
		}}
		// Callers tell datagram from stream connections by net.PacketConn
		// (DNS framing depends on it), so the wrapper has to keep it.
		if pc, ok := c.(net.PacketConn); ok {
			return &ownPacketConn{ownConn: oc, pc: pc}, nil
		}
		return oc, nil
	}
}

func (o *Flows) dialStart(dst netip.AddrPort) {
	o.mu.Lock()
	o.dialing[dst]++
	o.mu.Unlock()
}

func (o *Flows) dialDone(dst netip.AddrPort) {
	o.mu.Lock()
	if o.dialing[dst] <= 1 {
		delete(o.dialing, dst)
	} else {
		o.dialing[dst]--
	}
	o.mu.Unlock()
}

// Owns reports whether a packet with this IP protocol, source port and
// destination belongs to one of the backend's own connections.
func (o *Flows) Owns(proto uint8, srcPort uint16, dst netip.AddrPort) bool {
	if o == nil {
		return false
	}
	dst = netip.AddrPortFrom(dst.Addr().Unmap(), dst.Port())
	o.mu.Lock()
	defer o.mu.Unlock()
	if _, ok := o.flows[flowKey{proto: proto, srcPort: srcPort, dst: dst}]; ok {
		return true
	}
	return proto == protoTCP && o.dialing[dst] > 0
}

type ownConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *ownConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

type ownPacketConn struct {
	*ownConn
	pc net.PacketConn
}

func (c *ownPacketConn) ReadFrom(p []byte) (int, net.Addr, error) { return c.pc.ReadFrom(p) }

func (c *ownPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) { return c.pc.WriteTo(p, addr) }

func protoOf(network string) uint8 {
	switch {
	case strings.HasPrefix(network, "tcp"):
		return protoTCP
	case strings.HasPrefix(network, "udp"):
		return protoUDP
	}
	return 0
}

func localPort(a net.Addr) uint16 {
	if a == nil {
		return 0
	}
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return 0
	}
	return ap.Port()
}
