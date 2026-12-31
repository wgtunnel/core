package ping

/*
#include <stdlib.h>
*/
import "C"
import (
	"context"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

const (
	interval    = 300 * time.Millisecond
	echoTimeout = 2 * time.Second
)

// PingSync pings an IP address and answers the round trip of each reply in milliseconds, comma
// separated and empty when none came back, or "ERR|reason" when no request could be sent.
//
//export PingSync
func PingSync(host string, count int32) *C.char {
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return C.CString("ERR|not an IP address")
	}
	n := int(count)
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(n)*(interval+echoTimeout))
	defer cancel()
	rtts, err := Ping(ctx, addr, n, interval, echoTimeout)
	if err != nil {
		return C.CString("ERR|" + err.Error())
	}
	ms := make([]string, len(rtts))
	for i, rtt := range rtts {
		ms[i] = strconv.FormatFloat(float64(rtt.Microseconds())/1000, 'f', 3, 64)
	}
	return C.CString(strings.Join(ms, ","))
}
