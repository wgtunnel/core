package splitengine

import (
	"os"
	"os/exec"
	"testing"
	"time"
)

// A PID reused since the parent snapshot was taken isn't given the parent of the process that
// had it before: the snapshot is taken again when the process is newer than it.
func TestParentPIDOfReusedPID(t *testing.T) {
	before := time.Now().UnixNano()
	cmd := exec.Command("cmd", "/c", "ping -n 5 127.0.0.1 >nul")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	child := cmd.Process.Pid

	// The snapshot from before the child started, with its PID still naming another process
	parents.Lock()
	parents.at = before
	parents.ppid = map[uint32]uint32{uint32(child): 4}
	parents.Unlock()
	if got := ParentPID(child); got != os.Getpid() {
		t.Fatalf("parent of the reused PID %d: %d, want this process %d", child, got, os.Getpid())
	}

	// A process older than the snapshot keeps its entry: no new snapshot for it
	parents.Lock()
	parents.ppid = map[uint32]uint32{uint32(child): uint32(os.Getpid())}
	parents.at = time.Now().UnixNano()
	parents.Unlock()
	if got := ParentPID(child); got != os.Getpid() {
		t.Fatalf("parent of %d: %d, want %d", child, got, os.Getpid())
	}
}
