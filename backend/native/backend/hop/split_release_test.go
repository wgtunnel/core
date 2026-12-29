package hop

import (
	"net/netip"
	"testing"
)

// A packet the app split engine held goes where Read would have sent it: into the entry when the
// entry's routes win, from the entry's address, and to WireGuard otherwise.
func TestReleaseRoutesLikeRead(t *testing.T) {
	entry := netip.MustParsePrefix("192.168.50.0/24")
	s := &SplitTUN{
		outer:  &outerTUN{inject: make(chan []byte, 4)},
		routes: buildRoutes([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, []netip.Prefix{entry}),
		entry4: netip.MustParseAddr("10.9.0.2"),
	}
	var toDevice [][]byte
	send := s.Release(func(p []byte) { toDevice = append(toDevice, p) })

	udp := func(dst string) []byte {
		p := make([]byte, 28)
		p[0], p[3], p[8], p[9] = 0x45, 28, 64, 17
		copy(p[12:16], netip.MustParseAddr("10.66.0.2").AsSlice())
		copy(p[16:20], netip.MustParseAddr(dst).AsSlice())
		p[20], p[21], p[23], p[25] = 0x9c, 0x40, 53, 8
		return p
	}
	send(udp("203.0.113.5"))
	send(udp("192.168.50.10"))
	if len(toDevice) != 1 || netip.AddrFrom4([4]byte(toDevice[0][16:20])) != netip.MustParseAddr("203.0.113.5") {
		t.Fatalf("to WireGuard: %d packets", len(toDevice))
	}
	select {
	case p := <-s.outer.inject:
		if src := netip.AddrFrom4([4]byte(p[12:16])); src != s.entry4 {
			t.Fatalf("into the entry from %v, want %v", src, s.entry4)
		}
	default:
		t.Fatal("nothing went into the entry")
	}
}
