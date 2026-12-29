package tun

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

const (
	tcpFlagFIN = 0x01
	tcpFlagSYN = 0x02
	tcpFlagRST = 0x04
	tcpFlagACK = 0x10

	// RFC 1812 4.3.2.3, the most of the original an ICMPv4 error should quote
	icmpv4MaxQuote = 576 - 20 - 8
	// RFC 4443 2.4(c), an ICMPv6 error must fit the minimum IPv6 MTU
	icmpv6MaxQuote = 1280 - 40 - 8
)

// buildReject answers a blocked packet so the sender fails at once instead of waiting
// out a timeout: a TCP RST for TCP, and port unreachable for UDP. Returns nil when the
// packet must not be answered, like a RST.
func buildReject(orig *parsedPacket) ([]byte, error) {
	switch orig.Protocol {
	case 6:
		return buildTCPReset(orig)
	case 17:
		return buildPortUnreachable(orig)
	default:
		return nil, fmt.Errorf("reject: protocol %d", orig.Protocol)
	}
}

// l4Offset is where the TCP or UDP header starts, after any IPv6 extension headers.
func l4Offset(orig *parsedPacket) int {
	return orig.IPHeaderLen
}

func buildTCPReset(orig *parsedPacket) ([]byte, error) {
	raw := orig.Raw
	off := l4Offset(orig)
	if len(raw) < off+20 {
		return nil, fmt.Errorf("reject: short tcp packet")
	}
	tcp := raw[off:]
	flags := tcp[13]
	if flags&tcpFlagRST != 0 {
		return nil, nil
	}
	dataOff := int(tcp[12]>>4) * 4
	if dataOff < 20 || len(tcp) < dataOff {
		return nil, fmt.Errorf("reject: bad tcp header")
	}
	segLen := uint32(len(tcp) - dataOff)
	if flags&tcpFlagSYN != 0 {
		segLen++
	}
	if flags&tcpFlagFIN != 0 {
		segLen++
	}

	// RFC 9293 3.10.7.1
	var seq, ack uint32
	outFlags := byte(tcpFlagRST)
	if flags&tcpFlagACK != 0 {
		seq = binary.BigEndian.Uint32(tcp[8:12])
	} else {
		ack = binary.BigEndian.Uint32(tcp[4:8]) + segLen
		outFlags |= tcpFlagACK
	}

	seg := make([]byte, 20)
	binary.BigEndian.PutUint16(seg[0:2], orig.DstPort)
	binary.BigEndian.PutUint16(seg[2:4], orig.SrcPort)
	binary.BigEndian.PutUint32(seg[4:8], seq)
	binary.BigEndian.PutUint32(seg[8:12], ack)
	seg[12] = 5 << 4
	seg[13] = outFlags
	binary.BigEndian.PutUint16(seg[16:18], pseudoChecksum(orig.DstIP, orig.SrcIP, 6, seg))
	return wrapIP(orig, 6, seg), nil
}

func buildPortUnreachable(orig *parsedPacket) ([]byte, error) {
	if orig.IPVersion == 4 {
		quote := orig.Raw[:min(len(orig.Raw), icmpv4MaxQuote)]
		msg := make([]byte, 8+len(quote))
		msg[0] = 3 // destination unreachable
		msg[1] = 3 // port unreachable
		copy(msg[8:], quote)
		binary.BigEndian.PutUint16(msg[2:4], ipChecksum(padEven(msg)))
		return wrapIP(orig, 1, msg), nil
	}
	quote := orig.Raw[:min(len(orig.Raw), icmpv6MaxQuote)]
	msg := make([]byte, 8+len(quote))
	msg[0] = 1 // destination unreachable
	msg[1] = 4 // port unreachable
	copy(msg[8:], quote)
	binary.BigEndian.PutUint16(msg[2:4], pseudoChecksum(orig.DstIP, orig.SrcIP, 58, msg))
	return wrapIP(orig, 58, msg), nil
}

// wrapIP puts payload in an IP header from the original destination back to its source.
func wrapIP(orig *parsedPacket, proto uint8, payload []byte) []byte {
	if orig.IPVersion == 4 {
		out := make([]byte, 20+len(payload))
		out[0] = 0x45
		binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
		out[8] = 64
		out[9] = proto
		src, dst := orig.DstIP.As4(), orig.SrcIP.As4()
		copy(out[12:16], src[:])
		copy(out[16:20], dst[:])
		binary.BigEndian.PutUint16(out[10:12], ipChecksum(out[:20]))
		copy(out[20:], payload)
		return out
	}
	out := make([]byte, 40+len(payload))
	out[0] = 0x60
	binary.BigEndian.PutUint16(out[4:6], uint16(len(payload)))
	out[6] = proto
	out[7] = 64
	copy(out[8:24], orig.DstIP.AsSlice())
	copy(out[24:40], orig.SrcIP.AsSlice())
	copy(out[40:], payload)
	return out
}

// pseudoChecksum is the TCP, UDP or ICMPv6 checksum over the IPv4 or IPv6 pseudo-header.
func pseudoChecksum(src, dst netip.Addr, proto uint8, l4 []byte) uint16 {
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i : i+2]))
		}
		if len(b)%2 == 1 {
			sum += uint32(b[len(b)-1]) << 8
		}
	}
	add(src.AsSlice())
	add(dst.AsSlice())
	sum += uint32(proto)
	sum += uint32(len(l4))
	add(l4)
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func padEven(b []byte) []byte {
	if len(b)%2 == 0 {
		return b
	}
	return append(append([]byte(nil), b...), 0)
}
