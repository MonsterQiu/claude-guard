package platform

import (
	"time"

	"golang.org/x/sys/unix"
)

// processStart returns when process pid started, and whether there is one. The time is zero if
// it cannot be told.
func processStart(pid int) (time.Time, bool) {
	const zombie = 5 // SZOMB
	p, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil || int(p.Proc.P_pid) != pid || p.Proc.P_stat == zombie {
		return time.Time{}, false
	}
	return time.Unix(p.Proc.P_starttime.Unix()), true
}
