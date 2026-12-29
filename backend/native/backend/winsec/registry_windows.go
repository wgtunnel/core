// Copyright (c) 2026 Zane Schepke / WG Tunnel

//go:build windows

package winsec

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

const (
	profileListKey = `SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList`
	prefetchKey    = `SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters`
)

// BootID reads the boot counter the kernel increments on every start.
func BootID() (uint64, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, prefetchKey, registry.QUERY_VALUE)
	if err != nil {
		return 0, err
	}
	defer k.Close()
	v, _, err := k.GetIntegerValue("BootId")
	return v, err
}

// ProfileList maps each registered profile's subkey name (a SID, or "<sid>.bak" for a
// broken one; the caller filters) to its expanded ProfileImagePath.
func ProfileList() (map[string]string, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, profileListKey,
		registry.ENUMERATE_SUB_KEYS|registry.QUERY_VALUE)
	if err != nil {
		return nil, err
	}
	defer k.Close()
	names, err := k.ReadSubKeyNames(-1)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(names))
	for _, name := range names {
		sub, err := registry.OpenKey(k, name, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		path, _, err := sub.GetStringValue("ProfileImagePath")
		sub.Close()
		if err != nil || path == "" {
			continue
		}
		if strings.Contains(path, "%") {
			if expanded, err := registry.ExpandString(path); err == nil {
				path = expanded
			}
		}
		out[name] = path
	}
	return out, nil
}
