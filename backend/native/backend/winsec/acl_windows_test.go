// Copyright (c) 2026 Zane Schepke / WG Tunnel

//go:build windows

package winsec

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

const (
	sidSystem = "S-1-5-18"
	sidAdmins = "S-1-5-32-544"
	sidUsers  = "S-1-5-32-545"
)

// The IPC key, the daemon's folders and the socket live under names like these.
var names = []string{"plain", "Пользователь", "ünïcödé", "emoji-🔑", "space name"}

func mustDACL(t *testing.T, path string) []ACE {
	t.Helper()
	entries, err := FileDACL(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return entries
}

func find(entries []ACE, sid string, inherited bool) *ACE {
	for i := range entries {
		if entries[i].SID == sid && entries[i].Inherited == inherited && entries[i].Allow {
			return &entries[i]
		}
	}
	return nil
}

func TestCurrentUserSID(t *testing.T) {
	sid, err := CurrentUserSID()
	if err != nil || !regexp.MustCompile(`^S-1-5-21-\d+-\d+-\d+-\d+$`).MatchString(sid) {
		t.Fatalf("sid %q err %v", sid, err)
	}
	out, err := exec.Command("whoami", "/user", "/fo", "csv", "/nh").Output()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), sid) {
		t.Fatalf("whoami %q lacks %s", out, sid)
	}
}

// The IPC key: exactly SYSTEM and Administrators read, the user full control, nothing
// inherited, on files named in any script.
func TestOwnerOnlyReplace(t *testing.T) {
	user, _ := CurrentUserSID()
	dir := t.TempDir()
	for _, n := range names {
		p := filepath.Join(dir, n, "ipc.key")
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("k"), 0o600); err != nil {
			t.Fatal(err)
		}
		if len(mustDACL(t, p)) == 0 {
			t.Fatalf("%s: no entries before", n)
		}
		sddl := "D:(A;;FR;;;SY)(A;;FR;;;BA)(A;;FA;;;" + user + ")"
		if err := SetFileDACL(p, sddl, true); err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		got := mustDACL(t, p)
		if len(got) != 3 {
			t.Fatalf("%s: want 3 entries, got %+v", n, got)
		}
		for _, e := range got {
			if e.Inherited {
				t.Fatalf("%s: inherited entry left %+v", n, e)
			}
		}
		if e := find(got, user, false); e == nil || e.Mask != 0x1f01ff {
			t.Fatalf("%s: user entry %+v", n, e)
		}
		if e := find(got, sidSystem, false); e == nil || e.Mask != 0x120089 {
			t.Fatalf("%s: system entry %+v", n, e)
		}
		if b, err := os.ReadFile(p); err != nil || string(b) != "k" {
			t.Fatalf("%s: unreadable after: %v", n, err)
		}
	}
}

// The runtime folder: grants on top of what it inherits.
func TestGrantMerge(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Папка")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	before := mustDACL(t, dir)
	sddl := "D:(A;OICI;0x1200a9;;;BU)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	if err := SetFileDACL(dir, sddl, false); err != nil {
		t.Fatal(err)
	}
	after := mustDACL(t, dir)
	if e := find(after, sidUsers, false); e == nil || e.Mask&0x1200a9 != 0x1200a9 ||
		e.Flags&(windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE) == 0 {
		t.Fatalf("users grant %+v in %+v", e, after)
	}
	inherited := 0
	for _, e := range after {
		if e.Inherited {
			inherited++
		}
	}
	if inherited == 0 {
		t.Fatalf("inheritance dropped: before %+v after %+v", before, after)
	}
	// Twice is the same as once, as on every daemon start.
	if err := SetFileDACL(dir, sddl, false); err != nil {
		t.Fatal(err)
	}
	if again := mustDACL(t, dir); len(again) != len(after) {
		t.Fatalf("second grant changed the list: %+v vs %+v", after, again)
	}
}

// The daemon's data folder: replacing it must reach the files already inside.
func TestReplacePropagatesToChildren(t *testing.T) {
	// The daemon does this as SYSTEM. Unelevated, the test would lock itself out of the folder.
	if !windows.GetCurrentProcessToken().IsElevated() {
		t.Skip("needs an elevated token")
	}
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(dir, "settings.json")
	if err := os.WriteFile(child, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	user, _ := CurrentUserSID()
	if find(mustDACL(t, child), user, true) == nil {
		t.Skipf("temp folder grants the user nothing to inherit: %+v", mustDACL(t, child))
	}
	if err := SetFileDACL(dir, "D:(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", true); err != nil {
		t.Fatal(err)
	}
	got := mustDACL(t, child)
	if find(got, user, true) != nil {
		t.Fatalf("child kept the user's inherited entry: %+v", got)
	}
	if find(got, sidSystem, true) == nil || find(got, sidAdmins, true) == nil {
		t.Fatalf("child didn't inherit the new entries: %+v", got)
	}
}

// The daemon's socket: an AF_UNIX socket file is a reparse point, opened as itself.
func TestSocketFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "сокет")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "daemon.sock")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	if err := SetFileDACL(sock, "D:(A;;0x1301bf;;;BU)(A;;FA;;;SY)(A;;FA;;;BA)", false); err != nil {
		t.Fatal(err)
	}
	got := mustDACL(t, sock)
	if e := find(got, sidUsers, false); e == nil || e.Mask&0x1301bf != 0x1301bf {
		t.Fatalf("socket users entry %+v in %+v", e, got)
	}
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("dial after ACL: %v", err)
	}
	c.Close()
}

func TestMissingPath(t *testing.T) {
	if _, err := FileDACL(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Fatal("no error for a missing file")
	}
	if err := SetFileDACL(filepath.Join(t.TempDir(), "nope"), "D:(A;;FA;;;SY)", true); err == nil {
		t.Fatal("no error for a missing file")
	}
}

// Formatted as reg printed it, so a session saved by an older daemon still matches.
func TestBootIDMatchesReg(t *testing.T) {
	id, err := BootID()
	if err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("reg", "query", `HKLM\`+prefetchKey, "/v", "BootId").Output()
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`BootId\s+REG_DWORD\s+(0x[0-9a-fA-F]+)`).FindStringSubmatch(string(out))
	if m == nil {
		t.Fatalf("reg output %q", out)
	}
	if ours := "0x" + strconv.FormatUint(id, 16); ours != m[1] {
		t.Fatalf("ours %s, reg %s", ours, m[1])
	}
}

func TestProfileListHasCurrentUser(t *testing.T) {
	profiles, err := ProfileList()
	if err != nil {
		t.Fatal(err)
	}
	user, _ := CurrentUserSID()
	home, _ := os.UserHomeDir()
	if !strings.EqualFold(profiles[user], home) {
		t.Fatalf("profile of %s is %q, home %q (all: %v)", user, profiles[user], home, profiles)
	}
	for k, v := range profiles {
		if strings.Contains(v, "%") {
			t.Fatalf("%s not expanded: %q", k, v)
		}
	}
}

// An elevated GUI creates the key (owned by Administrators), a later non-elevated one must still
// read and restrict it. Run in two processes with WINSEC_XTOK=create, then check.
func TestCrossToken(t *testing.T) {
	step := os.Getenv("WINSEC_XTOK")
	if step == "" {
		t.Skip("set WINSEC_XTOK")
	}
	p := filepath.Join(os.Getenv("WINSEC_XTOK_DIR"), "ipc.key")
	user, _ := CurrentUserSID()
	elevated := windows.GetCurrentProcessToken().IsElevated()
	owner, _ := OwnerSID(p)
	t.Logf("step %s user %s elevated %v owner before %q", step, user, elevated, owner)
	sddl := "D:(A;;FR;;;SY)(A;;FR;;;BA)(A;;FA;;;" + user + ")"
	switch step {
	case "create":
		_ = os.MkdirAll(filepath.Dir(p), 0o700)
		if err := os.WriteFile(p, []byte("secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := SetFileDACL(p, sddl, true); err != nil {
			t.Fatal(err)
		}
	case "check":
		if b, err := os.ReadFile(p); err != nil || string(b) != "secret" {
			t.Fatalf("read: %v", err)
		}
		if err := SetFileDACL(p, sddl, true); err != nil {
			t.Fatalf("restrict again: %v", err)
		}
		if err := os.WriteFile(p, []byte("secret2"), 0o600); err != nil {
			t.Fatalf("rewrite: %v", err)
		}
	}
	owner, _ = OwnerSID(p)
	t.Logf("owner after %q dacl %s", owner, FormatDACL(mustDACL(t, p)))
}
