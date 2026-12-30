package hop

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	wireproxyawg "github.com/artem-russkikh/wireproxy-awg"
	"github.com/wgtunnel/backend/bind"
	"github.com/wgtunnel/backend/log"
	"github.com/wgtunnel/backend/peerhealth"
	"github.com/wgtunnel/backend/roaming"
	"github.com/wgtunnel/backend/util"
)

const (
	tag         = "OuterHop"
	defaultMTU  = 1280
	wgOverhead  = 80
	minInnerMTU = 576
)

// Outer is a netstack-only WireGuard device that carries an inner Device's UDP, and the device
// traffic that NewSplitTUN routes to the entry alone.
type Outer struct {
	Dev   *device.Device
	Tnet  *netstack.Net
	MTU   int
	Addrs []netip.Addr
	// Routes are the entry peers' AllowedIPs.
	Routes []netip.Prefix
	tun    *outerTUN
	// The exit device carried by this hop, set by Attach
	inner *device.Device
}

var (
	attachMu sync.Mutex
	byHandle = map[int32]*Outer{}
)

// Start brings up a physical-bind Device on a gVisor TUN. bypass is passed to
// bind.NewBind so the outer sockets use the protected path.
func Start(config string, bypass bool) (*Outer, error) {
	config = strings.Clone(config)
	conf, err := wireproxyawg.ParseConfigString(config)
	if err != nil {
		return nil, err
	}
	setting, err := wireproxyawg.CreateIPCRequest(conf.Device, false)
	if err != nil {
		return nil, err
	}
	mtu := setting.MTU
	if mtu <= 0 {
		mtu = defaultMTU
	}
	nsTun, tnet, err := netstack.CreateNetTUN(setting.DeviceAddr, setting.DNS, mtu)
	if err != nil {
		return nil, err
	}
	tun := newOuterTUN(nsTun)
	var routes []netip.Prefix
	for _, peer := range conf.Device.Peers {
		routes = append(routes, peer.AllowedIPs...)
	}

	// The entry hop's health is only logged, the inner tunnel's status covers the path
	dev := device.NewDevice(
		tun,
		bind.NewBind(bypass),
		log.WithTag(tag).DeviceLogger(),
		peerhealth.New(tag, nil).OnStatus,
	)
	roaming.ApplyRoaming(dev)
	if err := dev.IpcSet(setting.IpcRequest); err != nil {
		dev.Close()
		return nil, err
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}
	util.RegisterDevice(dev, util.RoleOuter)
	log.Debug(tag, "outer device up mtu=%d bypass=%v", mtu, bypass)
	return &Outer{Dev: dev, Tnet: tnet, MTU: mtu, Addrs: setting.DeviceAddr, Routes: routes, tun: tun}, nil
}

func (o *Outer) Close() {
	if o == nil || o.Dev == nil {
		return
	}
	util.UnregisterDevice(o.Dev)
	o.Dev.Close()
	o.Dev = nil
}

// StartOuterIfSet starts an outer hop when outerConfig is not empty and returns
// the bind the inner Device should use. The caller must Attach on success or
// Close the Outer on failure.
func StartOuterIfSet(outerConfig string, bypass bool) (*Outer, conn.Bind, error) {
	if strings.TrimSpace(outerConfig) == "" {
		return nil, bind.NewBind(bypass), nil
	}
	o, err := Start(outerConfig, bypass)
	if err != nil {
		return nil, nil, err
	}
	return o, bind.NewNetstackBind(o.Tnet, o.Addrs), nil
}

// AdjustInnerMTU gives an inner hop with no MTU one that fits in the outer tunnel.
// The client sizes both hops (MultihopMtu), including an inner MTU deliberately
// larger than the outer to keep IPv6 working, so a set MTU is left alone. No-op
// when there is no outer hop.
func AdjustInnerMTU(inner *wireproxyawg.DeviceConfig, outer *Outer) {
	if inner == nil || outer == nil {
		return
	}
	maxInner := outer.MTU - wgOverhead
	if maxInner < minInnerMTU {
		maxInner = minInnerMTU
	}
	if inner.MTU <= 0 {
		log.Debug(tag, "inner MTU %d -> %d (outer %d)", inner.MTU, maxInner, outer.MTU)
		inner.MTU = maxInner
	}
}

func Attach(handle int32, o *Outer, inner *device.Device) {
	if o == nil {
		return
	}
	o.inner = inner
	attachMu.Lock()
	defer attachMu.Unlock()
	if old, ok := byHandle[handle]; ok {
		old.Close()
	}
	byHandle[handle] = o
}

func CloseAttached(handle int32) {
	attachMu.Lock()
	o := byHandle[handle]
	delete(byHandle, handle)
	attachMu.Unlock()
	if o != nil {
		o.Close()
	}
}

func attached(handle int32) *Outer {
	attachMu.Lock()
	defer attachMu.Unlock()
	return byHandle[handle]
}

// AttachedConfig returns the entry device's UAPI config for a tunnel handle.
func AttachedConfig(handle int32) (string, bool) {
	o := attached(handle)
	if o == nil || o.Dev == nil {
		return "", false
	}
	settings, err := o.Dev.IpcGet()
	if err != nil {
		return "", false
	}
	return settings, true
}

// UpdateAttachedPeers updates the entry device's peers in place, like the exit's peer update.
func UpdateAttachedPeers(handle int32, config string) error {
	o := attached(handle)
	if o == nil || o.Dev == nil {
		return fmt.Errorf("no entry hop for handle %d", handle)
	}
	conf, err := wireproxyawg.ParseConfigString(strings.Clone(config))
	if err != nil {
		return err
	}
	req, err := wireproxyawg.CreatePeerIPCRequest(conf.Device)
	if err != nil {
		return err
	}
	before := lastHandshake(o.Dev)
	if err := o.Dev.IpcSet(req.IpcRequest); err != nil {
		return err
	}
	util.ForceHandshakes(o.Dev, tag)
	// The exit's packets now leave the entry from a new address, which servers such as WARP drop
	// for a session started on the old one. Its handshake waits for the entry's, as one sent on
	// the entry's old session is lost.
	if inner := o.inner; inner != nil {
		go func() {
			deadline := time.Now().Add(entryHandshakeWait)
			for time.Now().Before(deadline) && lastHandshake(o.Dev) <= before {
				time.Sleep(50 * time.Millisecond)
			}
			util.ForceHandshakes(inner, tag)
		}()
	}
	return nil
}

const entryHandshakeWait = 5 * time.Second

// lastHandshake is the newest completed handshake on dev, in UAPI's unix seconds and nanoseconds.
func lastHandshake(dev *device.Device) int64 {
	uapi, err := dev.IpcGet()
	if err != nil {
		return 0
	}
	var newest, sec int64
	for _, line := range strings.Split(uapi, "\n") {
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		switch key {
		case "last_handshake_time_sec":
			sec, _ = strconv.ParseInt(value, 10, 64)
		case "last_handshake_time_nsec":
			nsec, _ := strconv.ParseInt(value, 10, 64)
			if t := sec*1_000_000_000 + nsec; t > newest {
				newest = t
			}
		}
	}
	return newest
}
