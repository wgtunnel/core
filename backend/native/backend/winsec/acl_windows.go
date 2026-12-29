// Copyright (c) 2026 Zane Schepke / WG Tunnel

//go:build windows

package winsec

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// CurrentUserSID returns the SID of the account this process runs as, from its token. It's
// the user's own SID even when elevated, unlike the owner of the files it creates.
func CurrentUserSID() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return user.User.Sid.String(), nil
}

// openForDACL opens path itself, never what it points to: a socket or link is a reparse
// point, and following one would change its target's ACL.
func openForDACL(path string, access uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return windows.InvalidHandle, err
	}
	return windows.CreateFile(
		p,
		access,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT,
		0,
	)
}

// FileDACL lists path's DACL in order.
func FileDACL(path string) ([]ACE, error) {
	h, err := openForDACL(path, windows.READ_CONTROL)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return nil, err
	}
	return aces(dacl)
}

func aces(acl *windows.ACL) ([]ACE, error) {
	if acl == nil {
		// No DACL grants everyone everything: said so, rather than as no entries, which would
		// read as an empty DACL that grants nobody anything
		return []ACE{{Allow: true, SID: "S-1-1-0", Mask: windows.GENERIC_ALL}}, nil
	}
	out := make([]ACE, 0, acl.AceCount)
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return nil, fmt.Errorf("ace %d: %w", i, err)
		}
		// Allowed and denied ACEs share this layout. Object and callback ACEs don't, and
		// files carry none, so they're listed without a SID.
		e := ACE{
			Flags:     ace.Header.AceFlags,
			Inherited: ace.Header.AceFlags&windows.INHERITED_ACE != 0,
			Mask:      uint32(ace.Mask),
		}
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			e.Allow = true
			e.SID = (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		case windows.ACCESS_DENIED_ACE_TYPE:
			e.SID = (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
		}
		out = append(out, e)
	}
	return out, nil
}

// SetFileDACL applies the ACEs of sddl ("D:(A;OICI;FA;;;SY)...") to path.
//   - replace: they become path's whole DACL, protected from inheriting its parent's
//     (icacls /inheritance:r with /grant:r on a fresh file).
//   - otherwise: each is granted on top of the current DACL, inheritance kept (icacls
//     /grant).
//
// Only allow ACEs are supported.
func SetFileDACL(path, sddl string, replace bool) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("parse %q: %w", sddl, err)
	}
	want, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("dacl of %q: %w", sddl, err)
	}
	h, err := openForDACL(path, windows.READ_CONTROL|windows.WRITE_DAC)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(h)

	if replace {
		return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT,
			windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
			nil, nil, want, nil)
	}

	cur, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	curDACL, _, err := cur.DACL()
	if err != nil {
		return err
	}
	var entries []windows.EXPLICIT_ACCESS
	for i := uint32(0); i < uint32(want.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(want, i, &ace); err != nil {
			return fmt.Errorf("ace %d: %w", i, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			return fmt.Errorf("only allow entries can be granted: %q", sddl)
		}
		entries = append(entries, windows.EXPLICIT_ACCESS{
			AccessPermissions: ace.Mask,
			AccessMode:        windows.GRANT_ACCESS,
			Inheritance:       uint32(ace.Header.AceFlags &^ windows.INHERITED_ACE),
			Trustee: windows.TRUSTEE{
				TrusteeForm:  windows.TRUSTEE_IS_SID,
				TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
				TrusteeValue: windows.TrusteeValueFromSID((*windows.SID)(unsafe.Pointer(&ace.SidStart))),
			},
		})
	}
	merged, err := windows.ACLFromEntries(entries, curDACL)
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION, nil, nil, merged, nil)
}
