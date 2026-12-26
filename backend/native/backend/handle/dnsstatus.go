package handle

/*
#include <stdint.h>
#include <stdlib.h>

void notifyDnsStatus(int32_t handle, char *json);
*/
import "C"

import (
	"unsafe"

	"github.com/wgtunnel/backend/dns/status"
)

func init() {
	status.SetNotifier(func(handle int32, json string) {
		s := C.CString(json)
		defer C.free(unsafe.Pointer(s))
		C.notifyDnsStatus(C.int32_t(handle), s)
	})
}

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
