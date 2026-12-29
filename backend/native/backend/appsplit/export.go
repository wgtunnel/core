//go:build !android

package appsplit

/*
#include <stdlib.h>
*/
import "C"

import (
	"encoding/json"

	"github.com/wgtunnel/backend/log"
)

// setAppSplit applies the host-wide rules JSON, n bytes of UTF-8, or clears them when it's empty.
//
//export setAppSplit
func setAppSplit(rulesJSON *C.char, n C.int) C.int {
	r, err := Parse(C.GoStringN(rulesJSON, n))
	if err != nil {
		log.Error(tag, "%v", err)
		return -1
	}
	if err := apply(r); err != nil {
		log.Error(tag, "%v", err)
		return -1
	}
	if r == nil {
		log.Debug(tag, "rules cleared")
	} else {
		log.Debug(tag, "rules applied: mode=%q apps=%d block=%d", r.Mode, len(r.Apps), len(r.Block))
	}
	return 0
}

// getAppSplitSupport returns whether this host can enforce rules, as JSON. The caller frees it.
//
//export getAppSplitSupport
func getAppSplitSupport() *C.char {
	b, _ := json.Marshal(support())
	return C.CString(string(b))
}
