//go:build darwin

package hop

import (
	"bufio"
	"strconv"
	"strings"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/wgtunnel/backend/log"
	"github.com/wgtunnel/backend/vpn/firewall/osfirewall/firewallmgr"
)

type proxyPortPermitter interface {
	SetProxyPort(handle int32, port uint16) error
}

// PermitProxyPort passes the kill switch for the UDP port dev's WireGuard socket
// is bound to. A proxy tunnel has no router to permit its peers, and a port also
// covers hostname endpoints and roaming.
func PermitProxyPort(handle int32, dev *device.Device) {
	port := listenPort(dev)
	if port == 0 {
		log.Error(tag, "permit proxy port: no listen port for handle %d", handle)
		return
	}
	setProxyPort(handle, port)
}

func ReleaseProxyPort(handle int32) { setProxyPort(handle, 0) }

func setProxyPort(handle int32, port uint16) {
	fw, err := firewallmgr.Get()
	if err != nil {
		log.Debug(tag, "proxy port: firewall: %v", err)
		return
	}
	p, ok := fw.(proxyPortPermitter)
	if !ok {
		return
	}
	if err := p.SetProxyPort(handle, port); err != nil {
		log.Error(tag, "proxy port %d for handle %d: %v", port, handle, err)
	}
}

func listenPort(dev *device.Device) uint16 {
	if dev == nil {
		return 0
	}
	conf, err := dev.IpcGet()
	if err != nil {
		return 0
	}
	sc := bufio.NewScanner(strings.NewReader(conf))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "listen_port="); ok {
			port, _ := strconv.ParseUint(v, 10, 16)
			return uint16(port)
		}
	}
	return 0
}
