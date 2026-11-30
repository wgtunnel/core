package hop

import (
	"encoding/binary"
	"net/netip"
)

const (
	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58
)

// packetInfo is what the hop split needs from an IP packet. l4 is the offset of the transport
// header, or -1 for a fragment after the first (which carries no transport header).
type packetInfo struct {
	v6       bool
	proto    uint8
	src, dst netip.Addr
	l4       int
	// Ports for TCP and UDP. For ICMP echo both hold the identifier.
	srcPort, dstPort uint16
	hasPorts         bool
}

func parsePacket(pkt []byte) (packetInfo, bool) {
	if len(pkt) < 1 {
		return packetInfo{}, false
	}
	switch pkt[0] >> 4 {
	case 4:
		return parseIPv4(pkt)
	case 6:
		return parseIPv6(pkt)
	}
	return packetInfo{}, false
}

func parseIPv4(pkt []byte) (packetInfo, bool) {
	if len(pkt) < 20 {
		return packetInfo{}, false
	}
	ihl := int(pkt[0]&0x0f) * 4
	if ihl < 20 || len(pkt) < ihl {
		return packetInfo{}, false
	}
	info := packetInfo{
		proto: pkt[9],
		src:   netip.AddrFrom4([4]byte(pkt[12:16])),
		dst:   netip.AddrFrom4([4]byte(pkt[16:20])),
		l4:    ihl,
	}
	if binary.BigEndian.Uint16(pkt[6:8])&0x1fff != 0 {
		info.l4 = -1
	}
	info.parsePorts(pkt)
	return info, true
}

func parseIPv6(pkt []byte) (packetInfo, bool) {
	if len(pkt) < 40 {
		return packetInfo{}, false
	}
	info := packetInfo{
		v6:  true,
		src: netip.AddrFrom16([16]byte(pkt[8:24])),
		dst: netip.AddrFrom16([16]byte(pkt[24:40])),
	}
	next, off := pkt[6], 40
	for {
		switch next {
		case 0, 43, 60: // hop-by-hop, routing, destination options
			if len(pkt) < off+2 {
				return packetInfo{}, false
			}
			next, off = pkt[off], off+(int(pkt[off+1])+1)*8
			continue
		case 44: // fragment
			if len(pkt) < off+8 {
				return packetInfo{}, false
			}
			if binary.BigEndian.Uint16(pkt[off+2:off+4])>>3 != 0 {
				info.proto, info.l4 = pkt[off], -1
				return info, true
			}
			next, off = pkt[off], off+8
			continue
		}
		break
	}
	if off > len(pkt) {
		return packetInfo{}, false
	}
	info.proto, info.l4 = next, off
	info.parsePorts(pkt)
	return info, true
}

func (p *packetInfo) parsePorts(pkt []byte) {
	if p.l4 < 0 {
		return
	}
	switch p.proto {
	case protoTCP, protoUDP:
		if len(pkt) >= p.l4+4 {
			p.srcPort = binary.BigEndian.Uint16(pkt[p.l4:])
			p.dstPort = binary.BigEndian.Uint16(pkt[p.l4+2:])
			p.hasPorts = true
		}
	case protoICMP, protoICMPv6:
		if len(pkt) >= p.l4+6 && isEcho(p.proto, pkt[p.l4]) {
			id := binary.BigEndian.Uint16(pkt[p.l4+4:])
			p.srcPort, p.dstPort = id, id
			p.hasPorts = true
		}
	}
}

// isEcho reports an echo request or reply, the only ICMP messages tracked as flows.
func isEcho(proto, icmpType uint8) bool {
	if proto == protoICMP {
		return icmpType == 8 || icmpType == 0
	}
	return icmpType == 128 || icmpType == 129
}

// setSrc and setDst rewrite an address in place and update the IPv4 header checksum and, for the
// first fragment, the transport checksum (TCP, UDP and ICMPv6 cover the addresses).
func setSrc(pkt []byte, info *packetInfo, addr netip.Addr) {
	if info.v6 {
		rewriteAddr(pkt, info, pkt[8:24], addr.AsSlice())
	} else {
		rewriteAddr(pkt, info, pkt[12:16], addr.AsSlice())
	}
	info.src = addr
}

func setDst(pkt []byte, info *packetInfo, addr netip.Addr) {
	if info.v6 {
		rewriteAddr(pkt, info, pkt[24:40], addr.AsSlice())
	} else {
		rewriteAddr(pkt, info, pkt[16:20], addr.AsSlice())
	}
	info.dst = addr
}

func rewriteAddr(pkt []byte, info *packetInfo, field, addr []byte) {
	old := make([]byte, len(field))
	copy(old, field)
	copy(field, addr)
	if !info.v6 {
		fixChecksum(pkt[10:12], old, addr, false)
	}
	if info.l4 < 0 {
		return
	}
	switch info.proto {
	case protoTCP:
		if len(pkt) >= info.l4+18 {
			fixChecksum(pkt[info.l4+16:info.l4+18], old, addr, false)
		}
	case protoUDP:
		// An IPv4 UDP checksum of 0 means none was computed.
		if len(pkt) >= info.l4+8 && (info.v6 || binary.BigEndian.Uint16(pkt[info.l4+6:]) != 0) {
			fixChecksum(pkt[info.l4+6:info.l4+8], old, addr, true)
		}
	case protoICMPv6:
		if len(pkt) >= info.l4+4 {
			fixChecksum(pkt[info.l4+2:info.l4+4], old, addr, false)
		}
	}
}

// fixChecksum updates a ones' complement checksum for a changed field (RFC 1624). UDP sends a
// computed 0 as 0xffff, since 0 means "no checksum".
func fixChecksum(field, old, new []byte, udp bool) {
	sum := uint32(^binary.BigEndian.Uint16(field))
	for i := 0; i+1 < len(old); i += 2 {
		sum += uint32(^binary.BigEndian.Uint16(old[i:]))
		sum += uint32(binary.BigEndian.Uint16(new[i:]))
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	csum := ^uint16(sum)
	if udp && csum == 0 {
		csum = 0xffff
	}
	binary.BigEndian.PutUint16(field, csum)
}

// destination reads only the destination address, for the per-packet route lookup.
func destination(pkt []byte) (netip.Addr, bool) {
	if len(pkt) < 1 {
		return netip.Addr{}, false
	}
	switch pkt[0] >> 4 {
	case 4:
		if len(pkt) >= 20 {
			return netip.AddrFrom4([4]byte(pkt[16:20])), true
		}
	case 6:
		if len(pkt) >= 40 {
			return netip.AddrFrom16([16]byte(pkt[24:40])), true
		}
	}
	return netip.Addr{}, false
}
