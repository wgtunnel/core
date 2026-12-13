package handle

/*
#include <stdlib.h>
*/
import "C"

import "github.com/wgtunnel/backend/dns/status"

// getTunnelDnsStatus returns the tunnel's DNS status as JSON for the caller
// to free, or NULL when the tunnel has no DNS engine.
//
//export getTunnelDnsStatus
func getTunnelDnsStatus(handle int32) *C.char {
	s := status.JSON(handle)
	if s == "" {
		return nil
	}
	return C.CString(s)
}
