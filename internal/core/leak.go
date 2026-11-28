package core

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"
)

// LeakCheck is the outcome of the direct-connection drill.
type LeakCheck int

const (
	// LeakUnverified means the drill could not tell whether a direct
	// connection would be blocked (no kernel-level test on this platform,
	// no network, a timeout…). It must never be reported as a pass.
	LeakUnverified LeakCheck = iota
	// LeakBlocked means the kernel refused a direct connection.
	LeakBlocked
	// LeakOpen means a direct connection got through: a real leak.
	LeakOpen
)

// Exit codes of the in-sandbox probe (`claude-guard __leakprobe`).
const (
	LeakProbeConnected  = 0
	LeakProbeDenied     = 10
	LeakProbeOtherError = 20
)

// leakProbeTarget is a well-known anycast address that is not Anthropic's.
const leakProbeTarget = "1.1.1.1:443"

// RunLeakProbe dials leakProbeTarget directly, bypassing any proxy, and
// reports through its exit code whether the kernel denied the connection.
// It runs inside the same sandbox as the protected claude CLI.
func RunLeakProbe() int {
	conn, err := net.DialTimeout("tcp4", leakProbeTarget, 2500*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return LeakProbeConnected
	}
	fmt.Fprintln(os.Stderr, err)
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		return LeakProbeDenied
	}
	return LeakProbeOtherError
}
