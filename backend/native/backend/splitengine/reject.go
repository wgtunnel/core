package splitengine

import (
	"encoding/binary"
	"net/netip"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/checksum"
	"gvisor.dev/gvisor/pkg/tcpip/header"
)

const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpACK = 0x10

	// An ICMPv6 error carries as much of the packet as fits in the minimum MTU
	icmp6ErrorMax = 1280 - 40 - 8
)

// rejectPacket answers a blocked packet from an app, so it fails at once instead of waiting out a
// timeout: a TCP reset for TCP, port unreachable for UDP. It returns nil for a reset, which is
// never answered.
func rejectPacket(pkt []byte, info packetInfo) []byte {
	switch info.flow.Proto {
	case protoTCP:
		return tcpReset(pkt, info)
	case protoUDP:
		return portUnreachable(pkt, info)
	}
	return nil
}

func tcpReset(pkt []byte, info packetInfo) []byte {
	if len(pkt) < info.l4+20 {
		return nil
	}
	in := pkt[info.l4:]
	flags := in[13]
	if flags&tcpRST != 0 {
		return nil
	}
	seg := make([]byte, 20)
	binary.BigEndian.PutUint16(seg[0:2], info.flow.Dst.Port())
	binary.BigEndian.PutUint16(seg[2:4], info.flow.Src.Port())
	seg[12] = 5 << 4
	if flags&tcpACK != 0 {
		// RFC 9293: a reset takes its sequence number from the segment's acknowledgment
		copy(seg[4:8], in[8:12])
		seg[13] = tcpRST
	} else {
		dataOff := int(in[12]>>4) * 4
		n := uint32(max(len(in)-dataOff, 0))
		if flags&tcpSYN != 0 {
			n++
		}
		if flags&tcpFIN != 0 {
			n++
		}
		binary.BigEndian.PutUint32(seg[8:12], binary.BigEndian.Uint32(in[4:8])+n)
		seg[13] = tcpRST | tcpACK
	}
	return wrapReply(info.flow.Dst.Addr(), info.flow.Src.Addr(), protoTCP, seg)
}

func portUnreachable(pkt []byte, info packetInfo) []byte {
	src, dst := info.flow.Dst.Addr(), info.flow.Src.Addr()
	if src.Is4() {
		quoted := pkt[:min(len(pkt), info.l4+8)]
		msg := make([]byte, 8+len(quoted))
		msg[0], msg[1] = 3, 3 // destination unreachable, port unreachable
		copy(msg[8:], quoted)
		binary.BigEndian.PutUint16(msg[2:4], ^checksum.Checksum(msg, 0))
		return wrapReply(src, dst, 1, msg)
	}
	quoted := pkt[:min(len(pkt), icmp6ErrorMax)]
	msg := make([]byte, 8+len(quoted))
	msg[0], msg[1] = 1, 4 // destination unreachable, port unreachable
	copy(msg[8:], quoted)
	return wrapReply(src, dst, 58, msg)
}

// wrapReply puts l4 in an IP header from src to dst and fills in the checksums the transport
// needs from the pseudo-header.
func wrapReply(src, dst netip.Addr, proto uint8, l4 []byte) []byte {
	sa, da := tcpip.AddrFromSlice(src.AsSlice()), tcpip.AddrFromSlice(dst.AsSlice())
	if proto != 1 {
		var off int
		if proto == protoTCP {
			off = 16
		} else {
			off = 2 // ICMPv6
		}
		xsum := header.PseudoHeaderChecksum(tcpip.TransportProtocolNumber(proto), sa, da, uint16(len(l4)))
		binary.BigEndian.PutUint16(l4[off:off+2], ^checksum.Checksum(l4, xsum))
	}
	if src.Is4() {
		p := make([]byte, 20+len(l4))
		p[0] = 0x45
		binary.BigEndian.PutUint16(p[2:4], uint16(len(p)))
		p[8] = 64
		p[9] = proto
		copy(p[12:16], src.AsSlice())
		copy(p[16:20], dst.AsSlice())
		binary.BigEndian.PutUint16(p[10:12], ^checksum.Checksum(p[:20], 0))
		copy(p[20:], l4)
		return p
	}
	p := make([]byte, 40+len(l4))
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:6], uint16(len(l4)))
	p[6] = proto
	p[7] = 64
	copy(p[8:24], src.AsSlice())
	copy(p[24:40], dst.AsSlice())
	copy(p[40:], l4)
	return p
}
