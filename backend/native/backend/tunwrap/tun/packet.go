package tun

import (
	"encoding/binary"
	"fmt"
	"net/netip"
)

const (
	ipVersion4     = 4
	ipHeaderMinLen = 20
	ipv6HeaderLen  = 40
	udpHeaderLen   = 8
	// More would be unusual; a packet with more is passed on unparsed
	maxIPv6ExtHeaders = 8
)

// parsedPacket holds the bits we need for DNS hijacking
type parsedPacket struct {
	Raw          []byte
	IPVersion    int
	IPHeaderLen  int // up to the TCP or UDP header, IPv6 extension headers included
	SrcIP        netip.Addr
	DstIP        netip.Addr
	Protocol     uint8 // 17 = UDP
	TotalLen     int
	SrcPort      uint16
	DstPort      uint16
	UDPHeaderOff int
	PayloadOff   int
	Payload      []byte
}

// dnsCandidate reports whether packet is TCP or UDP to port 53 or 853, the only packets the
// wrapper acts on, reading the header in place. Its checks are parseIPPacket's, so anything it
// turns away would have failed to parse or been passed anyway. Runs on every packet, so it must
// not allocate.
func dnsCandidate(packet []byte) bool {
	var proto uint8
	var portOff int
	switch {
	case len(packet) < ipHeaderMinLen:
		return false
	case packet[0]>>4 == 4:
		ihl := int(packet[0]&0x0f) * 4
		if ihl < ipHeaderMinLen || len(packet) < ihl+4 || ipv4LaterFragment(packet) {
			return false
		}
		proto, portOff = packet[9], ihl+2
	case packet[0]>>4 == 6:
		if len(packet) < ipv6HeaderLen+4 {
			return false
		}
		next, l4, _, ok := ipv6Transport(packet)
		if !ok {
			return false
		}
		proto, portOff = next, l4+2
	default:
		return false
	}
	if proto != 6 && proto != 17 {
		return false
	}
	port := binary.BigEndian.Uint16(packet[portOff : portOff+2])
	return port == 53 || port == dotPort
}

func parseIPPacket(packet []byte) (*parsedPacket, error) {
	if len(packet) < 20 {
		return nil, fmt.Errorf("packet too short")
	}
	switch packet[0] >> 4 {
	case 4:
		return parseIPv4(packet) // UDP or TCP
	case 6:
		return parseIPv6(packet)
	default:
		return nil, fmt.Errorf("unsupported IP version")
	}
}

// ipv4LaterFragment reports whether an IPv4 packet is a fragment after the first. It holds no
// TCP or UDP header: the bytes where the ports would be are another packet's payload.
func ipv4LaterFragment(packet []byte) bool {
	return binary.BigEndian.Uint16(packet[6:8])&0x1fff != 0
}

// ipv6Transport finds the TCP or UDP header after an IPv6 packet's extension headers: its
// protocol, its offset, and whether the packet is the first fragment of several. ok is false for
// anything else, a fragment after the first included, as it holds no ports. Doesn't allocate.
func ipv6Transport(packet []byte) (proto uint8, l4 int, firstFragment bool, ok bool) {
	next, off := packet[6], ipv6HeaderLen
	for range maxIPv6ExtHeaders {
		switch next {
		case 6, 17:
			return next, off, firstFragment, len(packet) >= off+4
		case 0, 43, 60, 135, 139, 140: // hop-by-hop, routing, destination options, mobility, HIP, shim6
			if len(packet) < off+2 {
				return 0, 0, false, false
			}
			next, off = packet[off], off+(int(packet[off+1])+1)*8
		case 51: // authentication header, counted in 4-byte units
			if len(packet) < off+2 {
				return 0, 0, false, false
			}
			next, off = packet[off], off+(int(packet[off+1])+2)*4
		case 44: // fragment
			if len(packet) < off+8 || binary.BigEndian.Uint16(packet[off+2:off+4])>>3 != 0 {
				return 0, 0, false, false
			}
			firstFragment = packet[off+3]&1 == 1 // more fragments follow
			next, off = packet[off], off+8
		default:
			return 0, 0, false, false
		}
	}
	return 0, 0, false, false
}

func parseIPv4(packet []byte) (*parsedPacket, error) {
	if len(packet) < ipHeaderMinLen+4 { // ports at least
		return nil, fmt.Errorf("packet too short")
	}
	ihl := int(packet[0]&0x0f) * 4
	if ihl < ipHeaderMinLen || len(packet) < ihl+4 {
		return nil, fmt.Errorf("invalid IPv4 header length")
	}
	if ipv4LaterFragment(packet) {
		return nil, fmt.Errorf("later fragment")
	}
	protocol := packet[9]
	if protocol != 6 && protocol != 17 {
		return nil, fmt.Errorf("not TCP/UDP")
	}
	totalLen := min(int(binary.BigEndian.Uint16(packet[2:4])), len(packet))
	srcIP, _ := netip.AddrFromSlice(packet[12:16])
	dstIP, _ := netip.AddrFromSlice(packet[16:20])
	l4 := ihl
	srcPort := binary.BigEndian.Uint16(packet[l4 : l4+2])
	dstPort := binary.BigEndian.Uint16(packet[l4+2 : l4+4])

	p := &parsedPacket{
		Raw:         packet[:totalLen],
		IPVersion:   4,
		IPHeaderLen: ihl,
		SrcIP:       srcIP,
		DstIP:       dstIP,
		Protocol:    protocol,
		TotalLen:    totalLen,
		SrcPort:     srcPort,
		DstPort:     dstPort,
	}
	if protocol == 17 && totalLen >= ihl+udpHeaderLen {
		p.UDPHeaderOff = ihl
		p.PayloadOff = ihl + udpHeaderLen
		p.Payload = packet[p.PayloadOff:totalLen]
	}
	return p, nil
}

func parseIPv6(packet []byte) (*parsedPacket, error) {
	if len(packet) < ipv6HeaderLen+4 {
		return nil, fmt.Errorf("ipv6 packet too short")
	}
	next, l4, firstFragment, ok := ipv6Transport(packet)
	if !ok {
		return nil, fmt.Errorf("not TCP/UDP")
	}
	srcIP := netip.AddrFrom16([16]byte(packet[8:24]))
	dstIP := netip.AddrFrom16([16]byte(packet[24:40]))
	srcPort := binary.BigEndian.Uint16(packet[l4 : l4+2])
	dstPort := binary.BigEndian.Uint16(packet[l4+2 : l4+4])

	p := &parsedPacket{
		Raw:         packet,
		IPVersion:   6,
		IPHeaderLen: l4,
		SrcIP:       srcIP,
		DstIP:       dstIP,
		Protocol:    next,
		SrcPort:     srcPort,
		DstPort:     dstPort,
	}
	// A UDP header cut short has no length to read: no payload, as in parseIPv4
	if next == 17 && len(packet) >= l4+udpHeaderLen {
		udpLen := int(binary.BigEndian.Uint16(packet[l4+4 : l4+6]))
		switch {
		case udpLen >= udpHeaderLen && l4+udpLen <= len(packet):
			p.TotalLen = l4 + udpLen
		case firstFragment:
			// The rest is in later fragments: the payload is what this one holds, as in parseIPv4
			p.TotalLen = len(packet)
		default:
			return p, nil
		}
		p.UDPHeaderOff = l4
		p.PayloadOff = l4 + udpHeaderLen
		p.Payload = packet[p.PayloadOff:p.TotalLen]
		p.Raw = packet[:p.TotalLen]
	}
	return p, nil
}

func isDNSQueryToFake(p *parsedPacket, v4, v6 netip.Addr) bool {
	if p.DstPort != 53 || (p.Protocol != 6 && p.Protocol != 17) {
		return false
	}
	if v4.IsValid() && p.DstIP == v4 {
		return true
	}
	if v6.IsValid() && p.DstIP == v6 {
		return true
	}
	return false
}

// buildDNSResponse constructs a reply packet (IPv4 or IPv6) with the DNS response
func buildDNSResponse(orig *parsedPacket, dnsPayload []byte, mtu int) ([]byte, error) {
	switch orig.IPVersion {
	case 4:
		return buildIPv4DNSResponse(orig, dnsPayload, mtu)
	case 6:
		return buildIPv6DNSResponse(orig, dnsPayload, mtu)
	default:
		return nil, fmt.Errorf("unsupported IP version %d", orig.IPVersion)
	}
}

func buildIPv4DNSResponse(orig *parsedPacket, dnsPayload []byte, mtu int) ([]byte, error) {
	const ihl = 20
	udpLen := 8 + len(dnsPayload)
	totalLen := ihl + udpLen

	if mtu > 0 && totalLen > mtu {
		return nil, fmt.Errorf("dns payload %d exceeds mtu %d", totalLen, mtu)
	}

	out := make([]byte, totalLen)

	out[0] = 0x45
	out[1] = 0
	binary.BigEndian.PutUint16(out[2:4], uint16(totalLen))
	if len(orig.Raw) >= 6 {
		copy(out[4:6], orig.Raw[4:6])
	}
	out[8] = 64
	out[9] = 17

	src4 := orig.DstIP.As4()
	dst4 := orig.SrcIP.As4()
	copy(out[12:16], src4[:])
	copy(out[16:20], dst4[:])

	udpOff := ihl
	binary.BigEndian.PutUint16(out[udpOff:udpOff+2], orig.DstPort)
	binary.BigEndian.PutUint16(out[udpOff+2:udpOff+4], orig.SrcPort)
	binary.BigEndian.PutUint16(out[udpOff+4:udpOff+6], uint16(udpLen))
	out[udpOff+6] = 0
	out[udpOff+7] = 0
	copy(out[udpOff+8:], dnsPayload)

	binary.BigEndian.PutUint16(out[10:12], ipChecksum(out[:20]))
	return out, nil
}

func buildIPv6DNSResponse(orig *parsedPacket, dnsPayload []byte, mtu int) ([]byte, error) {
	udpLen := 8 + len(dnsPayload)
	totalLen := 40 + udpLen

	if mtu > 0 && totalLen > mtu {
		return nil, fmt.Errorf("dns payload %d exceeds mtu %d", totalLen, mtu)
	}

	out := make([]byte, totalLen)

	// IPv6 header
	out[0] = 0x60
	binary.BigEndian.PutUint16(out[4:6], uint16(udpLen))
	out[6] = 17
	out[7] = 64

	// swap addresses
	copy(out[8:24], orig.DstIP.AsSlice())
	copy(out[24:40], orig.SrcIP.AsSlice())

	// UDP header
	udpOff := 40
	binary.BigEndian.PutUint16(out[udpOff:udpOff+2], orig.DstPort)
	binary.BigEndian.PutUint16(out[udpOff+2:udpOff+4], orig.SrcPort)
	binary.BigEndian.PutUint16(out[udpOff+4:udpOff+6], uint16(udpLen))
	binary.BigEndian.PutUint16(out[udpOff+6:udpOff+8], 0)
	copy(out[udpOff+8:], dnsPayload)

	csum := ipv6UDPChecksum(
		orig.DstIP, orig.SrcIP,
		uint32(udpLen), 17,
		out[udpOff:],
	)
	binary.BigEndian.PutUint16(out[udpOff+6:udpOff+8], csum)

	return out, nil
}

// ipv6UDPChecksum computes the checksum for an IPv6 UDP packet.
func ipv6UDPChecksum(src, dst netip.Addr, upperLayerLen uint32, nextHeader uint8, udpAndPayload []byte) uint16 {
	var sum uint32

	srcBytes := src.AsSlice()
	dstBytes := dst.AsSlice()

	for i := 0; i < 16; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(srcBytes[i : i+2]))
		sum += uint32(binary.BigEndian.Uint16(dstBytes[i : i+2]))
	}

	sum += upperLayerLen
	sum += uint32(nextHeader)

	for i := 0; i+1 < len(udpAndPayload); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(udpAndPayload[i : i+2]))
	}
	if len(udpAndPayload)%2 == 1 {
		sum += uint32(udpAndPayload[len(udpAndPayload)-1]) << 8
	}

	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func ipChecksum(header []byte) uint16 {
	var sum uint32
	for i := 0; i < len(header); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(header[i : i+2]))
	}
	for sum > 0xffff {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
