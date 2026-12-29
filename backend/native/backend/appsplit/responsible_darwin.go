//go:build darwin && cgo

package appsplit

/*
#include <sys/types.h>

// Private but long-standing libSystem call: the app a process works for, which for an XPC
// service or helper the system started on an app's behalf is that app. Weak, so a macOS
// without it loads the library and skips the check.
extern pid_t responsibility_get_pid_responsible_for_pid(pid_t) __attribute__((weak_import));

static pid_t responsible_pid(pid_t pid) {
	if (responsibility_get_pid_responsible_for_pid == NULL) {
		return 0;
	}
	return responsibility_get_pid_responsible_for_pid(pid);
}
*/
import "C"

// responsiblePID is the app responsible for pid: pid itself for an ordinary app, 0 if unknown.
func responsiblePID(pid int) int { return int(C.responsible_pid(C.pid_t(pid))) }
