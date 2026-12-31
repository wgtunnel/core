//go:build !windows

package ping

import (
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"runtime"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
	"golang.org/x/net/ipv6"
)

type pinger struct {
	conn     *icmp.PacketConn
	addr     netip.Addr
	dst      net.Addr
	id       int
	proto    int
	request  icmp.Type
	reply    icmp.Type
	matchID  bool
	readBuf  []byte
	datagram bool
}

// Datagram ICMP sockets need no privileges where net.ipv4.ping_group_range covers the process, as
// on Android, macOS and most desktop Linux. Raw sockets are the fallback for a root daemon on a
// Linux without that range.
func newPinger(addr netip.Addr) (*pinger, error) {
	p := &pinger{
		addr:    addr,
		id:      rand.IntN(1 << 16),
		proto:   1,
		request: ipv4.ICMPTypeEcho,
		reply:   ipv4.ICMPTypeEchoReply,
		readBuf: make([]byte, 1500),
	}
	network, raw, listen := "udp4", "ip4:icmp", "0.0.0.0"
	if addr.Is6() {
		network, raw, listen = "udp6", "ip6:ipv6-icmp", "::"
		p.proto, p.request, p.reply = 58, ipv6.ICMPTypeEchoRequest, ipv6.ICMPTypeEchoReply
	}

	conn, err := icmp.ListenPacket(network, listen)
	if err == nil {
		p.conn, p.datagram = conn, true
		p.dst = &net.UDPAddr{IP: addr.AsSlice(), Zone: addr.Zone()}
	} else {
		var rawErr error
		if conn, rawErr = icmp.ListenPacket(raw, listen); rawErr != nil {
			return nil, fmt.Errorf("datagram socket: %w, raw socket: %w", err, rawErr)
		}
		p.conn = conn
		p.dst = &net.IPAddr{IP: addr.AsSlice(), Zone: addr.Zone()}
	}
	// Linux gives a datagram socket its own echo ID and only its own replies
	p.matchID = !p.datagram || (runtime.GOOS != "linux" && runtime.GOOS != "android")
	return p, nil
}

func (p *pinger) echo(seq uint16, timeout time.Duration) (time.Duration, error) {
	msg := icmp.Message{
		Type: p.request,
		Body: &icmp.Echo{ID: p.id, Seq: int(seq), Data: make([]byte, payloadSize)},
	}
	// The kernel fills in the ICMPv6 checksum, it needs the pseudo header
	b, err := msg.Marshal(nil)
	if err != nil {
		return 0, err
	}
	start := time.Now()
	if err := p.conn.SetReadDeadline(start.Add(timeout)); err != nil {
		return 0, err
	}
	if _, err := p.conn.WriteTo(b, p.dst); err != nil {
		return 0, err
	}
	for {
		n, from, err := p.conn.ReadFrom(p.readBuf)
		if err != nil {
			return 0, err
		}
		rtt := time.Since(start)
		if p.isReply(p.readBuf[:n], from, seq) {
			return rtt, nil
		}
	}
}

func (p *pinger) isReply(b []byte, from net.Addr, seq uint16) bool {
	msg, err := icmp.ParseMessage(p.proto, b)
	if err != nil || msg.Type != p.reply {
		return false
	}
	echo, ok := msg.Body.(*icmp.Echo)
	if !ok || echo.Seq != int(seq) || (p.matchID && echo.ID != p.id) {
		return false
	}
	var ip net.IP
	switch a := from.(type) {
	case *net.UDPAddr:
		ip = a.IP
	case *net.IPAddr:
		ip = a.IP
	}
	got, ok := netip.AddrFromSlice(ip)
	return ok && got.Unmap() == p.addr.WithZone("")
}

func (p *pinger) close() {
	_ = p.conn.Close()
}
