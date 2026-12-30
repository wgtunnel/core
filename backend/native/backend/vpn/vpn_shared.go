package vpn

/*
#include "vpn_jni.h"
*/
import "C"

import (
	"net"
	"net/netip"
	"runtime/debug"
	"slices"
	"strings"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun"
	wireproxyawg "github.com/artem-russkikh/wireproxy-awg"
	"github.com/wgtunnel/backend/bind"
	"github.com/wgtunnel/backend/bootstrap/bypass"
	"github.com/wgtunnel/backend/constants"
	hand "github.com/wgtunnel/backend/handle"
	"github.com/wgtunnel/backend/hop"
	"github.com/wgtunnel/backend/ipc"
	"github.com/wgtunnel/backend/log"
	"github.com/wgtunnel/backend/peerhealth"
	"github.com/wgtunnel/backend/roaming"
	"github.com/wgtunnel/backend/statusnotify"
	"github.com/wgtunnel/backend/tunwrap"
	"github.com/wgtunnel/backend/util"
)

const tag = "VpnBackend"

type TunnelHandle struct {
	device *device.Device
	uapi   net.Listener
}

var (
	tunnelHandles = make(map[int32]TunnelHandle)
	tunnelMu      sync.RWMutex
)

// startVpnDevice assumes tun is already created and tunHandle was already allocated.
// On failure the handle is left reserved and the caller must release it.
// On success ownership transfers to the tunnel map and stopVpn releases it.
func startVpnDevice(
	tunHandle int32,
	interfaceName string,
	baseTun tun.Device,
	settings string,
	dnsConfigJSON string,
	uapiPath string,
	outerConfig string,
) int32 {
	if tunHandle < 0 || !hand.IsReserved(tunHandle) {
		log.Error(tag, "startVpnDevice: invalid/unreserved handle %d", tunHandle)
		return -1
	}

	conf, err := wireproxyawg.ParseConfigString(settings)
	if err != nil {
		log.Error(tag, "Invalid config file: %v", err)
		baseTun.Close()
		return -1
	}
	var routes []netip.Prefix
	if conf.Device != nil {
		for _, peer := range conf.Device.Peers {
			routes = append(routes, peer.AllowedIPs...)
		}
	}

	outer, innerBind, err := hop.StartOuterIfSet(outerConfig, true)
	if err != nil {
		log.Error(tag, "outer hop: %v", err)
		baseTun.Close()
		return -1
	}
	outerAttached := false
	defer func() {
		if outer != nil && !outerAttached {
			outer.Close()
		}
	}()
	hop.AdjustInnerMTU(conf.Device, outer)
	log.Debug(tag, "mode=vpn %s", util.ConfigSummary(conf, settings, outer != nil))

	// With an entry hop the device also routes the entry's AllowedIPs, see hop.NewSplitTUN.
	deviceRoutes := routes
	if outer != nil {
		deviceRoutes = append(slices.Clone(routes), outer.Routes...)
	}
	wrapped, err := tunwrap.MaybeWrapTUN(baseTun, dnsConfigJSON, deviceRoutes)
	if err != nil {
		// MaybeWrapTUN should close rawTUN on failure
		log.Error(tag, "DNS wrap: %v", err)
		return -1
	}
	// Per-app split tunneling decides each flow before WireGuard or the entry hop sees it
	wrapped = wrapAppSplit(wrapped, conf.Device.DNS)
	tun := hop.NewSplitTUN(wrapped, outer, routes)

	// Peers report on their own, the tunnel is unhealthy when a peer in use is failing.
	// Reports are serialized per tunnel, and skipped when Kotlin already applied this status.
	health := peerhealth.New("VpnTun/"+interfaceName, func(code device.StatusCode) {
		statusnotify.Report(tunHandle, int32(code))
	})

	tunDevice := device.NewDevice(
		tun,
		innerBind,
		log.WithTag("VpnTun/"+interfaceName).DeviceLogger(),
		health.OnStatus,
	)

	roaming.ApplyRoaming(tunDevice)
	releaseHeld(wrapped, tun, tunDevice)

	ipcRequest, err := wireproxyawg.CreateIPCRequest(conf.Device, false)
	if err != nil {
		log.Error(tag, "CreateIPCRequest: %v", err)
		tunDevice.Close()
		return -1
	}

	if err := tunDevice.IpcSet(ipcRequest.IpcRequest); err != nil {
		log.Error(tag, "IpcSet: %v", err)
		tunDevice.Close()
		return -1
	}

	tunName, _ := tun.Name()
	if tunName != "" {
		bypass.SetTunnelInterfaceIndexFromName(tunName)
	}

	var uapi net.Listener
	uapi, err = ipc.SetupIPC(tunName, uapiPath)
	if err != nil {
		log.Error(tag, "SetupIPC: %v", err)
	} else if uapi != nil {
		go func() {
			for {
				connection, err := uapi.Accept()
				if err != nil {
					return
				}
				go tunDevice.IpcHandle(connection)
			}
		}()
	}

	if err := tunDevice.Up(); err != nil {
		log.Error(tag, "Unable to bring up device: %v", err)
		if uapi != nil {
			uapi.Close()
		}
		tunDevice.Close()
		return -1
	}

	log.Debug(tag, "Tunnel started successfully for handle %d", tunHandle)
	util.KickHandshakes(tunDevice, conf.Device.Peers, tag)
	// Without a hop this device owns OS sockets, with one it sends through the outer netstack
	role := util.RoleDirect
	if outer != nil {
		role = util.RoleInner
	}
	util.RegisterDevice(tunDevice, role)
	tunnelMu.Lock()
	tunnelHandles[tunHandle] = TunnelHandle{device: tunDevice, uapi: uapi}
	tunnelMu.Unlock()
	hop.Attach(tunHandle, outer, tunDevice)
	outerAttached = true
	return 0
}

//export updateVpnTunnelPeers
func updateVpnTunnelPeers(handle int32, settings string) int32 {
	tunnelMu.RLock()
	tunHandle, ok := tunnelHandles[handle]
	tunnelMu.RUnlock()
	if !ok {
		log.Error(tag, "Tunnel is not up")
		return -1
	}

	conf, err := wireproxyawg.ParseConfigString(settings)
	if err != nil {
		log.Error(tag, "Invalid config file: %v", err)
		return -1
	}

	ipcRequest, err := wireproxyawg.CreatePeerIPCRequest(conf.Device)
	if err != nil {
		log.Error(tag, "CreateIPCRequest: %v", err)
		return -1
	}

	if err := tunHandle.device.IpcSet(ipcRequest.IpcRequest); err != nil {
		log.Error(tag, "IpcSet: %v", err)
		return -1
	}
	// A new endpoint needs a new handshake. Some servers drop data from an address the
	// session didn't start on, so a keepalive there waits for the 2 minute rekey.
	util.ForceHandshakes(tunHandle.device, tag)

	log.Debug(tag, "Configuration updated successfully with handle %d", handle)
	return 0
}

//export stopVpn
func stopVpn(handle int32) {
	tunnelMu.Lock()
	tunHandle, ok := tunnelHandles[handle]
	if !ok {
		tunnelMu.Unlock()
		log.Error(tag, "Tunnel is not up")
		return
	}
	delete(tunnelHandles, handle)
	tunnelMu.Unlock()

	if tunHandle.uapi != nil {
		tunHandle.uapi.Close()
	}
	// Router/DNS cleanup needs the TUN iface to still exist.
	OnTunnelStopped(handle)
	if tunHandle.device != nil {
		util.UnregisterDevice(tunHandle.device)
		tunHandle.device.Close()
	}
	hop.CloseAttached(handle)
	bypass.SetTunnelInterfaceIndex(0)
	statusnotify.Clear(handle)
	hand.ReleaseHandle(handle)
	// Terminal stop: one-shot notify (Kotlin acks Down when applied).
	statusnotify.NotifyOnce(handle, int32(constants.StatusStop))
}

//export getVpnConfig
func getVpnConfig(handle int32) *C.char {
	tunnelMu.RLock()
	tunHandle, ok := tunnelHandles[handle]
	tunnelMu.RUnlock()
	if !ok {
		return nil
	}
	settings, err := tunHandle.device.IpcGet()
	if err != nil {
		return nil
	}
	return C.CString(settings)
}

//export getOuterConfig
func getOuterConfig(handle int32) *C.char {
	settings, ok := hop.AttachedConfig(handle)
	if !ok {
		return nil
	}
	return C.CString(settings)
}

//export updateOuterPeers
func updateOuterPeers(handle int32, settings string) int32 {
	if err := hop.UpdateAttachedPeers(handle, settings); err != nil {
		log.Error(tag, "entry hop peer update: %v", err)
		return -1
	}
	log.Debug(tag, "Entry hop peers updated for handle %d", handle)
	return 0
}

//export version
func version() *C.char {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return C.CString("unknown")
	}
	for _, dep := range info.Deps {
		if dep.Path == "github.com/amnezia-vpn/amneziawg-go" ||
			strings.HasPrefix(dep.Path, "github.com/amnezia-vpn/amneziawg-go/") {
			parts := strings.Split(dep.Version, "-")
			if len(parts) == 3 && len(parts[2]) == 12 {
				return C.CString(parts[2][:7])
			}
			return C.CString(dep.Version)
		}
	}
	return C.CString("unknown")
}

//export setPacketTtl
func setPacketTtl(ttl int32) {
	bind.SetPacketTTL(int(ttl))
	log.Debug(tag, "Packet TTL set to %d", bind.PacketTTL())
}

// releaseHeld lets the app split engine decide new flows off the TUN read path: the packets it
// holds meanwhile go to WireGuard as if read, through the hop split when there is one.
func releaseHeld(engine, top tun.Device, dev *device.Device) {
	r, ok := engine.(interface{ SetRelease(func([]byte)) })
	if !ok {
		return
	}
	send := dev.ReleaseOutboundPacket
	if s, ok := top.(*hop.SplitTUN); ok {
		send = s.Release(send)
	}
	r.SetRelease(send)
}
