package platform

import (
	"errors"
	"time"

	"golang.org/x/sys/windows"
)

// processStart returns when process pid started, and whether there is one. The time is zero if
// it cannot be told (such as ERROR_ACCESS_DENIED for an elevated/SYSTEM process); callers that
// check process identity across PID reuse must not treat a zero start time as a match.
func processStart(pid int) (time.Time, bool) {
	const stillActive = 259 // STILL_ACTIVE
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return time.Time{}, errors.Is(err, windows.ERROR_ACCESS_DENIED) // there, but not ours to ask
	}
	defer windows.CloseHandle(h)
	var code uint32
	if windows.GetExitCodeProcess(h, &code) == nil && code != stillActive {
		return time.Time{}, false // ended, and only kept by someone's open handle
	}
	var created, exited, kernel, user windows.Filetime
	if windows.GetProcessTimes(h, &created, &exited, &kernel, &user) != nil {
		return time.Time{}, true
	}
	if created.HighDateTime == 0 && created.LowDateTime == 0 {
		return time.Time{}, true
	}
	return time.Unix(0, created.Nanoseconds()), true
}
