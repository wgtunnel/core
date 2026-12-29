package splitengine

import (
	"net/netip"
	"strconv"
	"testing"
)

func itoa(i int) string { return strconv.Itoa(i) }

func TestParseFlow(t *testing.T) {
	v4 := func(proto byte, frag uint16) []byte {
		p := make([]byte, 28)
		p[0] = 0x45
		p[6], p[7] = byte(frag>>8), byte(frag)
		p[9] = proto
		copy(p[12:16], []byte{10, 66, 0, 2})
		copy(p[16:20], []byte{1, 1, 1, 1})
		p[20], p[21] = 0xc3, 0x50 // 50000
		p[22], p[23] = 0x01, 0xbb // 443
		return p
	}
	v6 := make([]byte, 48)
	v6[0] = 0x60
	v6[6] = protoUDP
	src, dst := netip.MustParseAddr("fd00::2").As16(), netip.MustParseAddr("2606:4700::1111").As16()
	copy(v6[8:24], src[:])
	copy(v6[24:40], dst[:])
	v6[40], v6[41], v6[42], v6[43] = 0x13, 0x88, 0x00, 0x35 // 5000 → 53

	tests := []struct {
		name string
		pkt  []byte
		want Flow
		ok   bool
	}{
		{"tcp4", v4(protoTCP, 0), Flow{protoTCP, netip.MustParseAddrPort("10.66.0.2:50000"), netip.MustParseAddrPort("1.1.1.1:443")}, true},
		{"udp4 first fragment", v4(protoUDP, 0x2000), Flow{protoUDP, netip.MustParseAddrPort("10.66.0.2:50000"), netip.MustParseAddrPort("1.1.1.1:443")}, true},
		{"later fragment", v4(protoUDP, 0x0010), Flow{}, false},
		{"icmp", v4(1, 0), Flow{}, false},
		{"udp6", v6, Flow{protoUDP, netip.MustParseAddrPort("[fd00::2]:5000"), netip.MustParseAddrPort("[2606:4700::1111]:53")}, true},
		{"short", []byte{0x45, 0}, Flow{}, false},
		{"empty", nil, Flow{}, false},
	}
	for _, tt := range tests {
		got, ok := parseFlow(tt.pkt)
		if ok != tt.ok || got != tt.want {
			t.Errorf("%s: %v %v, want %v %v", tt.name, got, ok, tt.want, tt.ok)
		}
	}
}

func TestParsePacketIPv6Extensions(t *testing.T) {
	base := func(next byte, ext ...[]byte) []byte {
		p := make([]byte, 40)
		p[0] = 0x60
		p[6] = next
		src, dst := netip.MustParseAddr("fd00::2").As16(), netip.MustParseAddr("2606:4700::1111").As16()
		copy(p[8:24], src[:])
		copy(p[24:40], dst[:])
		for _, e := range ext {
			p = append(p, e...)
		}
		return append(p, 0x13, 0x88, 0x00, 0x35, 0, 8, 0, 0) // UDP 5000 → 53
	}
	hop := []byte{ip6Fragment, 0, 0, 0, 0, 0, 0, 0}
	fragFirst := []byte{protoUDP, 0, 0x00, 0x01, 0, 0, 0, 42} // offset 0, more
	fragLater := []byte{protoUDP, 0, 0x00, 0x08, 0, 0, 0, 42} // offset 1
	want := Flow{protoUDP, netip.MustParseAddrPort("[fd00::2]:5000"), netip.MustParseAddrPort("[2606:4700::1111]:53")}

	info, kind := parsePacket(base(ip6HopByHop, hop, fragFirst))
	if kind != kindFlow || info.flow != want || !info.isFrag || info.frag.id != 42 || info.frag.proto != protoUDP {
		t.Errorf("hop-by-hop + first fragment: %+v %v", info, kind)
	}
	later := base(ip6Fragment, fragLater)
	info2, kind := parsePacket(later)
	if kind != kindFragment || info2.frag != info.frag {
		t.Errorf("later fragment: %+v %v, want key %+v", info2, kind, info.frag)
	}
	if _, kind := parsePacket(base(ip6HopByHop, hop)[:44]); kind != kindOther {
		t.Errorf("truncated extension: %v", kind)
	}
	if _, kind := parsePacket(base(58)); kind != kindOther {
		t.Errorf("ICMPv6: %v", kind)
	}
}
