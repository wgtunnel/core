package proxy

/*
#include "vpn_jni.h"
*/
import "C"
import (
	"context"
	"net"
	"sync"

	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	wireproxyawg "github.com/artem-russkikh/wireproxy-awg"
	"github.com/wgtunnel/backend/bind"
	"github.com/wgtunnel/backend/constants"
	handlepkg "github.com/wgtunnel/backend/handle"
	"github.com/wgtunnel/backend/hop"
	"github.com/wgtunnel/backend/ipc"
	"github.com/wgtunnel/backend/log"
	"github.com/wgtunnel/backend/peerhealth"
	"github.com/wgtunnel/backend/roaming"
	"github.com/wgtunnel/backend/statusnotify"
	"github.com/wgtunnel/backend/tunwrap"
	"github.com/wgtunnel/backend/util"
)

const tag = "ProxyBackend"

var (
	cancelFuncs          map[int32]context.CancelFunc
	virtualTunnelHandles map[int32]*wireproxyawg.VirtualTun
	proxyListeners       map[int32]*hop.ProxyListeners
	tunnelMu             sync.RWMutex
)

func init() {
	virtualTunnelHandles = make(map[int32]*wireproxyawg.VirtualTun)
	cancelFuncs = make(map[int32]context.CancelFunc)
	proxyListeners = make(map[int32]*hop.ProxyListeners)
}

// startProxy uses an already allocated handle so Kotlin can map status before start.
// On failure the handle stays reserved — the caller must release it.
// On success ownership transfers to the tunnel map and turnProxyTunnelOff releases it.
//
//export startProxy
func startProxy(handle int32, ifName string, config string, uapiPath string, bypass int32, dnsConfig string, outerConfig string) int32 {
	if handle < 0 || !handlepkg.IsReserved(handle) {
		log.Error(tag, "startProxy: invalid/unreserved handle %d", handle)
		return -1
	}

	conf, err := wireproxyawg.ParseConfigString(config)
	if err != nil {
		log.Error(tag, "Invalid config file: %v", err)
		return -1
	}

	outer, innerBind, err := hop.StartOuterIfSet(outerConfig, bypass == 1)
	if err != nil {
		log.Error(tag, "outer hop: %v", err)
		return -1
	}
	outerAttached := false
	defer func() {
		if outer != nil && !outerAttached {
			outer.Close()
		}
	}()
	hop.AdjustInnerMTU(conf.Device, outer)
	log.Debug(tag, "mode=proxy %s", util.ConfigSummary(conf, config, outer != nil))

	setting, err := wireproxyawg.CreateIPCRequest(conf.Device, false)
	if err != nil {
		log.Error(tag, "Create IPC request failed")
		return -1
	}

	tun, tnet, err := netstack.CreateNetTUN(
		setting.DeviceAddr,
		setting.DNS,
		setting.MTU,
	)
	if err != nil {
		log.Error(tag, "Create TUN failed")
		return -1
	}

	deviceTUN, err := tunwrap.MaybeWrapTUNDial(tun, dnsConfig, tnet.DialContext)
	if err != nil {
		log.Error(tag, "DNS wrap: %v", err)
		_ = tun.Close()
		return -1
	}

	tunName, err := tun.Name()
	if err != nil {
		log.Error(tag, "Failed to get TUN name: %v", err)
		_ = deviceTUN.Close()
		return -1
	}

	// Peers report on their own, the tunnel is unhealthy when a peer in use is failing.
	// Reports are serialized per tunnel, and skipped when Kotlin already applied this status.
	health := peerhealth.New("ProxyTun/"+ifName, func(code device.StatusCode) {
		statusnotify.Report(handle, int32(code))
	})

	tunDevice := device.NewDevice(
		deviceTUN,
		innerBind,
		log.WithTag("ProxyTun/"+ifName).DeviceLogger(),
		health.OnStatus,
	)

	roaming.ApplyRoaming(tunDevice)

	if err = tunDevice.IpcSet(setting.IpcRequest); err != nil {
		log.Error(tag, "Ipc setting failed")
		tunDevice.Close()
		return -1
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

	if err = tunDevice.Up(); err != nil {
		log.Error(tag, "Failed to bring up device")

		if uapi != nil {
			uapi.Close()
		}
		tunDevice.Close()
		return -1
	}
	util.KickHandshakes(tunDevice, conf.Device.Peers, tag)
	// Without a hop this device owns OS sockets, with one it sends through the outer netstack
	role := util.RoleDirect
	if outer != nil {
		role = util.RoleInner
	}
	util.RegisterDevice(tunDevice, role)
	if outer != nil {
		hop.PermitProxyPort(handle, outer.Dev)
	} else {
		hop.PermitProxyPort(handle, tunDevice)
	}

	listeners := hop.TrackProxyListeners(handle)
	virtualTun := &wireproxyawg.VirtualTun{
		Tnet:           tnet,
		Dev:            tunDevice,
		Logger:         log.WithTag("Proxy").DeviceLogger(),
		Uapi:           uapi,
		Conf:           conf.Device,
		PingRecord:     make(map[string]uint64),
		PingRecordLock: new(sync.Mutex),
		// Replies to proxy clients on the network must not go into the kill switch interface
		UDPRelayControl: bind.RelayControl(bypass == 1),
		// Local devices can reach listeners on a network address while the kill switch is on
		ListenerHook: listeners.Report,
	}

	tunnelCtx, tunnelCancel := context.WithCancel(context.Background())

	// Bind every proxy first, so a port in use fails the start instead of leaving it half up
	serves := make([]func() error, 0, len(conf.Routines))
	for _, spawner := range conf.Routines {
		serve, err := spawner.Listen(tunnelCtx, virtualTun)
		if err != nil {
			log.Error(tag, "Proxy listen failed: %v", err)
			tunnelCancel()
			listeners.Release()
			hop.ReleaseProxyPort(handle)
			util.UnregisterDevice(tunDevice)
			if uapi != nil {
				uapi.Close()
			}
			tunDevice.Close()
			return -1
		}
		serves = append(serves, serve)
	}

	tunnelMu.Lock()
	virtualTunnelHandles[handle] = virtualTun
	cancelFuncs[handle] = tunnelCancel
	proxyListeners[handle] = listeners
	tunnelMu.Unlock()

	for _, serve := range serves {
		go func() {
			if err := serve(); err != nil {
				log.Error(tag, "Proxy failed: %v", err)
			}
		}()
	}

	log.Debug(tag, "Started proxy tunnel for handle %d", handle)
	hop.Attach(handle, outer, tunDevice)
	outerAttached = true
	return 0
}

//export updateProxyTunnelPeers
func updateProxyTunnelPeers(tunnelHandle int32, settings string) int32 {
	tunnelMu.RLock()
	virtualTun, ok := virtualTunnelHandles[tunnelHandle]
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

	err = virtualTun.Dev.IpcSet(ipcRequest.IpcRequest)
	if err != nil {
		log.Error(tag, "IpcSet: %v", err)
		return -1
	}
	// A new endpoint needs a new handshake. Some servers drop data from an address the
	// session didn't start on, so a keepalive there waits for the 2 minute rekey.
	util.ForceHandshakes(virtualTun.Dev, tag)

	log.Debug(tag, "Configuration updated successfully")
	return 0
}

//export getProxyConfig
func getProxyConfig(tunnelHandle int32) *C.char {
	tunnelMu.RLock()
	handle, ok := virtualTunnelHandles[tunnelHandle]
	tunnelMu.RUnlock()
	if !ok {
		log.Error(tag, "Tunnel is not up")
		return nil
	}
	settings, err := handle.Dev.IpcGet()
	if err != nil {
		log.Error(tag, "Failed to get device config: %v", err)
		return nil
	}
	return C.CString(settings)
}

//export turnProxyTunnelOff
func turnProxyTunnelOff(virtualTunnelHandle int32) {

	tunnelMu.Lock()

	virtualTun, ok := virtualTunnelHandles[virtualTunnelHandle]
	if !ok {
		tunnelMu.Unlock()

		log.Error(
			tag,
			"Tunnel handle %d not found",
			virtualTunnelHandle,
		)
		return
	}

	cancel := cancelFuncs[virtualTunnelHandle]
	listeners := proxyListeners[virtualTunnelHandle]

	delete(virtualTunnelHandles, virtualTunnelHandle)
	delete(cancelFuncs, virtualTunnelHandle)
	delete(proxyListeners, virtualTunnelHandle)

	tunnelMu.Unlock()

	log.Debug(
		tag,
		"Tearing down tunnel %d",
		virtualTunnelHandle,
	)

	if cancel != nil {
		cancel()
	}

	if virtualTun.Uapi != nil {
		virtualTun.Uapi.Close()
	}

	if virtualTun.Dev != nil {
		util.UnregisterDevice(virtualTun.Dev)
		virtualTun.Dev.Close()
	}
	hop.CloseAttached(virtualTunnelHandle)
	hop.ReleaseProxyPort(virtualTunnelHandle)
	if listeners != nil {
		listeners.Release()
	}

	statusnotify.Clear(virtualTunnelHandle)
	handlepkg.ReleaseHandle(virtualTunnelHandle)

	statusnotify.NotifyOnce(virtualTunnelHandle, int32(constants.StatusStop))

	log.Debug(
		tag,
		"Tunnel handle %d fully closed",
		virtualTunnelHandle,
	)
}
