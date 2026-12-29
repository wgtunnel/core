// Copyright (c) 2026 Zane Schepke / WG Tunnel

//go:build !windows

package winsec

import "errors"

// CurrentUserSID is only implemented on Windows.
func CurrentUserSID() (string, error) { return "", errors.ErrUnsupported }

// FileDACL is only implemented on Windows.
func FileDACL(string) ([]ACE, error) { return nil, errors.ErrUnsupported }

// SetFileDACL is only implemented on Windows.
func SetFileDACL(string, string, bool) error { return errors.ErrUnsupported }

// BootID is only implemented on Windows.
func BootID() (uint64, error) { return 0, errors.ErrUnsupported }

// ProfileList is only implemented on Windows.
func ProfileList() (map[string]string, error) { return nil, errors.ErrUnsupported }
