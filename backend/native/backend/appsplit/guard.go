package appsplit

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"

	"github.com/wgtunnel/backend/log"
	"github.com/wgtunnel/backend/splitengine"
)

// The relay guard is a second check on bypassed connections, at the socket rather than the flow:
// a relay can't be dialed while the kill switch is on, unless to an allowed local network, and
// turning the kill switch on closes every open relay that isn't. It doesn't rely on the engine's
// flow table, so a verdict the engine got wrong still can't send a byte out. On Windows, where
// WFP permits the whole daemon, it is the only thing behind the engine.

var errKillSwitch = errors.New("app split: the kill switch holds bypassed apps to the local network")

var (
	relayMu sync.Mutex
	relays  = map[*guardedConn]struct{}{}
	// killSwitchNow is the kill switch state the guard checks, swapped in tests
	killSwitchNow = currentKillSwitch
)

// guardedConn is an open relay socket, known to the guard until it closes.
type guardedConn struct {
	net.Conn
	dst  netip.Addr
	once sync.Once
}

func (c *guardedConn) Close() error {
	c.once.Do(func() {
		relayMu.Lock()
		delete(relays, c)
		relayMu.Unlock()
	})
	return c.Conn.Close()
}

// kill closes the relay with a reset: whatever the app wrote that the OS hasn't sent yet is
// dropped rather than sent after the kill switch went on. On Windows nothing else would stop it:
// WFP authorizes a connection when it opens, not each packet after.
func (c *guardedConn) kill() {
	if l, ok := c.Conn.(interface{ SetLinger(int) error }); ok {
		_ = l.SetLinger(0)
	}
	_ = c.Close()
}

// CloseWrite half-closes a TCP relay, as the engine does when the app finishes sending.
func (c *guardedConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

func allowedNow(dst netip.Addr) bool {
	on, lan := killSwitchNow()
	return !on || inPrefixes(dst, lan)
}

// guardDial wraps the platform's relay dialer with the guard.
func guardDial(dial splitengine.DialFunc) splitengine.DialFunc {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		ap, err := netip.ParseAddrPort(address)
		if err != nil {
			// The engine dials addresses, never names: anything else is refused
			return nil, err
		}
		dst := ap.Addr().Unmap()
		if !allowedNow(dst) {
			return nil, errKillSwitch
		}
		c, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		g := &guardedConn{Conn: c, dst: dst}
		relayMu.Lock()
		relays[g] = struct{}{}
		relayMu.Unlock()
		// The kill switch may have gone on while dialing, after closeForbidden ran
		if !allowedNow(dst) {
			g.kill()
			return nil, errKillSwitch
		}
		return g, nil
	}
}

// closeForbidden closes every relay the kill switch doesn't allow, reporting how many.
func closeForbidden() int {
	on, lan := killSwitchNow()
	if !on {
		return 0
	}
	relayMu.Lock()
	var cut []*guardedConn
	for c := range relays {
		if !inPrefixes(c.dst, lan) {
			cut = append(cut, c)
		}
	}
	relayMu.Unlock()
	for _, c := range cut {
		c.kill()
	}
	if len(cut) > 0 {
		log.Debug(tag, "kill switch closed %d relay sockets", len(cut))
	}
	return len(cut)
}
