package splitengine

import (
	"encoding/binary"
	"net/netip"
)

const (
	protoTCP = 6
	protoUDP = 17
)

// IPv6 extension headers parsePacket walks past.
const (
	ip6HopByHop = 0
	ip6Routing  = 43
	ip6Fragment = 44
	ip6AH       = 51
	ip6DestOpts = 60
)

type packetKind uint8

const (
	// kindOther is a packet with no flow the engine can tell: not TCP or UDP, or malformed
	kindOther packetKind = iota
	// kindFlow is a TCP or UDP packet with its ports, a first fragment included
	kindFlow
	// kindFragment is a fragment after the first, which carries no ports
	kindFragment
)

// fragKey ties the fragments of one datagram together.
type fragKey struct {
	src, dst netip.Addr
	id       uint32
	proto    uint8
}

type packetInfo struct {
	flow Flow
	// frag is set for a fragment, first or later
	frag   fragKey
	isFrag bool
	// l4 is where the TCP or UDP header starts
	l4 int
}

// parsePacket reads what the engine needs from an IP packet.
func parsePacket(p []byte) (packetInfo, packetKind) {
	var info packetInfo
	if len(p) < 1 {
		return info, kindOther
	}
	var l4 []byte
	var src, dst netip.Addr
	var proto uint8
	switch p[0] >> 4 {
	case 4:
		if len(p) < 20 {
			return info, kindOther
		}
		ihl := int(p[0]&0x0f) * 4
		if ihl < 20 || len(p) < ihl {
			return info, kindOther
		}
		proto = p[9]
		src = netip.AddrFrom4([4]byte(p[12:16]))
		dst = netip.AddrFrom4([4]byte(p[16:20]))
		fl := binary.BigEndian.Uint16(p[6:8])
		if offset, more := fl&0x1fff, fl&0x2000 != 0; offset != 0 || more {
			info.isFrag = true
			info.frag = fragKey{src: src, dst: dst, id: uint32(binary.BigEndian.Uint16(p[4:6])), proto: proto}
			if offset != 0 {
				return info, kindFragment
			}
		}
		l4 = p[ihl:]
		info.l4 = ihl
	case 6:
		if len(p) < 40 {
			return info, kindOther
		}
		src = netip.AddrFrom16([16]byte(p[8:24]))
		dst = netip.AddrFrom16([16]byte(p[24:40]))
		next, off := p[6], 40
	walk:
		for range 8 {
			if next != ip6HopByHop && next != ip6Routing && next != ip6DestOpts && next != ip6AH && next != ip6Fragment {
				break walk
			}
			if len(p) < off+8 {
				return info, kindOther
			}
			switch next {
			case ip6AH:
				next, off = p[off], off+(int(p[off+1])+2)*4
			case ip6Fragment:
				fo := binary.BigEndian.Uint16(p[off+2 : off+4])
				info.isFrag = true
				info.frag = fragKey{src: src, dst: dst, id: binary.BigEndian.Uint32(p[off+4 : off+8]), proto: p[off]}
				next, off = p[off], off+8
				if fo>>3 != 0 {
					return info, kindFragment
				}
			default:
				next, off = p[off], off+(int(p[off+1])+1)*8
			}
		}
		if off > len(p) {
			return info, kindOther
		}
		proto = next
		l4 = p[off:]
		info.l4 = off
	default:
		return info, kindOther
	}
	if (proto != protoTCP && proto != protoUDP) || len(l4) < 4 {
		return info, kindOther
	}
	info.flow = Flow{
		Proto: proto,
		Src:   netip.AddrPortFrom(src, binary.BigEndian.Uint16(l4[0:2])),
		Dst:   netip.AddrPortFrom(dst, binary.BigEndian.Uint16(l4[2:4])),
	}
	return info, kindFlow
}

// opensConnection reports whether a flow's packet is a TCP SYN without ACK, the first packet of a
// connection.
func opensConnection(info packetInfo, pkt []byte) bool {
	flags := info.l4 + 13
	return info.flow.Proto == protoTCP && flags < len(pkt) && pkt[flags]&(tcpSYN|tcpACK) == tcpSYN
}

// parseFlow reads a TCP or UDP packet's addresses and ports. Anything else, and fragments after
// the first, report false.
func parseFlow(p []byte) (Flow, bool) {
	info, kind := parsePacket(p)
	return info.flow, kind == kindFlow
}
