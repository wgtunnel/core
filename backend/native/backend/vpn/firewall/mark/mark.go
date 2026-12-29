package mark

const (
	// LinuxFwmarkMaskNum Used to isolate bits 16-23 which are the safe range for custom marks
	LinuxFwmarkMaskNum = 0xff0000
	// LinuxBypassMarkNum WGT mark num
	LinuxBypassMarkNum = 0x100000
	// LinuxBootstrapMarkNum is specifically for the DNS Resolver
	LinuxBootstrapMarkNum = 0x200000
	// LinuxAppBypassMarkNum marks the sockets the split tunneling engine sends bypassed apps'
	// connections through. The kill switch drops it; a full tunnel alone lets it out.
	LinuxAppBypassMarkNum = 0x400000
)

var (
	// LinuxBootstrapMarkBytes is the Little Endian representation for nftables
	// 0x200000 -> [00, 00, 20, 00]
	LinuxBootstrapMarkBytes = []byte{0x00, 0x00, 0x20, 0x00}
)

// DarwinBootstrapTOS is the DSCP codepoint
const DarwinBootstrapTOS = 0x28

// DarwinAppBypassTOS marks the sockets the split tunneling engine sends bypassed apps'
// connections through, for pf: the kill switch drops it, a full tunnel alone passes it.
const DarwinAppBypassTOS = 0x30

// PortRange is an inclusive range of local ports.
type PortRange struct{ First, Last uint16 }

// macOS pf never matches tos on IPv6 (a rule on IPV6_TCLASS passes nothing), so the daemon's
// IPv6 sockets are told apart by local port instead. It binds them in these ranges, which sit
// below the ephemeral range (49152 up) the kernel picks from.
var (
	// DarwinBootstrapPorts6 is the IPv6 counterpart of DarwinBootstrapTOS.
	DarwinBootstrapPorts6 = PortRange{40448, 40959}
	// DarwinAppBypassPorts6 is the IPv6 counterpart of DarwinAppBypassTOS.
	DarwinAppBypassPorts6 = PortRange{40960, 49151}
)
