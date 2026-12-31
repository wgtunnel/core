// Package ping measures the round trip to a host with ICMP echo requests.
package ping

import (
	"context"
	"net/netip"
	"time"

	"github.com/wgtunnel/backend/log"
)

const (
	tag         = "Ping"
	payloadSize = 32
)

// Ping sends count echo requests to addr, interval apart, each waiting up to timeout for its
// reply. It returns the round trip of each answered request. A request without a reply is lost,
// not an error; an error means no request could be sent at all.
func Ping(ctx context.Context, addr netip.Addr, count int, interval, timeout time.Duration) ([]time.Duration, error) {
	addr = addr.Unmap()
	p, err := newPinger(addr)
	if err != nil {
		log.Error(tag, "open %s: %v", log.RedactIP(addr), err)
		return nil, err
	}
	defer p.close()

	rtts := make([]time.Duration, 0, count)
	for seq := 0; seq < count; seq++ {
		if seq > 0 {
			select {
			case <-ctx.Done():
				return rtts, nil
			case <-time.After(interval):
			}
		}
		rtt, err := p.echo(uint16(seq), timeout)
		if err != nil {
			log.Debug(tag, "echo %d to %s lost: %v", seq, log.RedactIP(addr), err)
			continue
		}
		rtts = append(rtts, rtt)
	}
	return rtts, nil
}
