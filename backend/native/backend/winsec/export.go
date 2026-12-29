// Copyright (c) 2026 Zane Schepke / WG Tunnel

//go:build cgo && !android

package winsec

/*
#include <stdlib.h>
*/
import "C"

import (
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/wgtunnel/backend/log"
)

// FileOwnerSid returns the owner SID of path, or NULL if it can't be read.
// The caller frees the result.
//
//export FileOwnerSid
func FileOwnerSid(path *C.char, n C.int) *C.char {
	sid, err := OwnerSID(C.GoStringN(path, n))
	if err != nil {
		log.Debug("WinSec", "owner sid: %v", err)
		return nil
	}
	return C.CString(sid)
}

// ProtectSecret DPAPI-encrypts base64 input for the calling account and returns base64,
// or NULL on failure. The caller frees the result.
//
//export ProtectSecret
func ProtectSecret(b64 string) *C.char {
	return transformB64(b64, Protect, "protect")
}

// UnprotectSecret reverses ProtectSecret, or returns NULL on failure. The caller frees the
// result.
//
//export UnprotectSecret
func UnprotectSecret(b64 string) *C.char {
	return transformB64(b64, Unprotect, "unprotect")
}

func transformB64(b64 string, fn func([]byte) ([]byte, error), op string) *C.char {
	in, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		log.Error("WinSec", "%s: bad input: %v", op, err)
		return nil
	}
	out, err := fn(in)
	if err != nil {
		log.Error("WinSec", "%s: %v", op, err)
		return nil
	}
	return C.CString(base64.StdEncoding.EncodeToString(out))
}

// RunAsAdminWait starts path with args through a UAC prompt and waits for it. Returns the
// exit code, -2 when the user cancels the prompt, or -1 on any other failure.
//
//export RunAsAdminWait
func RunAsAdminWait(path, args string) C.int {
	code, err := RunAsAdmin(path, args, 2*time.Minute)
	switch {
	case errors.Is(err, ErrElevationCancelled):
		return -2
	case err != nil:
		log.Error("WinSec", "run as admin: %v", err)
		return -1
	}
	return C.int(code)
}

// The functions below take and return UTF-8 bytes rather than JNI strings: JNI's modified UTF-8
// encodes characters outside the BMP differently, which would garble such a path or name.

// CurrentUserSid returns the SID of the account this process runs as, or NULL. The caller
// frees the result.
//
//export CurrentUserSid
func CurrentUserSid() *C.char {
	sid, err := CurrentUserSID()
	if err != nil {
		log.Debug("WinSec", "current user sid: %v", err)
		return nil
	}
	return C.CString(sid)
}

// FileDacl returns path's DACL formatted by FormatDACL, or NULL if it can't be read. The
// caller frees the result.
//
//export FileDacl
func FileDacl(path *C.char, n C.int) *C.char {
	entries, err := FileDACL(C.GoStringN(path, n))
	if err != nil {
		log.Debug("WinSec", "read dacl: %v", err)
		return nil
	}
	return C.CString(FormatDACL(entries))
}

// SetFileDacl applies sddl to path (see SetFileDACL). Returns NULL on success, or the error,
// which the caller frees.
//
//export SetFileDacl
func SetFileDacl(path *C.char, pathLen C.int, sddl *C.char, sddlLen C.int, replace C.int) *C.char {
	if err := SetFileDACL(C.GoStringN(path, pathLen), C.GoStringN(sddl, sddlLen), replace != 0); err != nil {
		return C.CString(err.Error())
	}
	return nil
}

// WindowsBootId returns the kernel's boot counter, or -1 if it can't be read.
//
//export WindowsBootId
func WindowsBootId() C.longlong {
	id, err := BootID()
	if err != nil {
		log.Debug("WinSec", "boot id: %v", err)
		return -1
	}
	return C.longlong(id)
}

// WindowsProfiles returns the registered profiles as "<subkey>\t<path>" lines, or NULL. The
// caller frees the result.
//
//export WindowsProfiles
func WindowsProfiles() *C.char {
	profiles, err := ProfileList()
	if err != nil {
		log.Debug("WinSec", "profile list: %v", err)
		return nil
	}
	keys := make([]string, 0, len(profiles))
	for k := range profiles {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var b strings.Builder
	for _, k := range keys {
		fmt.Fprintf(&b, "%s\t%s\n", k, profiles[k])
	}
	return C.CString(b.String())
}
