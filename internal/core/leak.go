package core

import (
	"errors"
	"fmt"
	"net"
	"os"
	"syscall"
	"time"
)

// LeakCheck is the multi-state outcome of a direct-connection drill or kernel filter check.
type LeakCheck int

const (
	// LeakUnverified means the drill could not tell whether a direct
	// connection would be blocked (no kernel-level test on this platform,
	// no network, a timeout…). It must never be reported as a pass.
	LeakUnverified LeakCheck = iota
	// LeakBlocked means the kernel refused a direct connection (EPERM / EACCES).
	LeakBlocked
	// LeakOpen means a direct connection got through: a real leak.
	LeakOpen
	// LeakEnforcedByKernel means OS kernel-level isolation (e.g. Windows WFP daemon)
	// is confirmed active via kernel handle/event even when in-process traffic
	// drilling cannot directly hit per-executable filters.
	LeakEnforcedByKernel
)

// Exit codes of the in-sandbox probe (`furci __leakprobe [-6]`).
const (
	LeakProbeConnected  = 0
	LeakProbeDenied     = 10
	LeakProbeNoRoute    = 15
	LeakProbeOtherError = 20
)

const (
	leakProbeTargetV4 = "1.1.1.1:443"
	leakProbeTargetV6 = "[2606:4700:4700::1111]:443"
)

// RunLeakProbe dials a well-known non-Anthropic IPv4 target directly, bypassing any proxy,
// and reports through its exit code whether the kernel denied the connection.
func RunLeakProbe() int {
	return runLeakProbeNet("tcp4", leakProbeTargetV4)
}

// RunLeakProbeV6 dials a well-known non-Anthropic IPv6 target directly inside the sandbox.
func RunLeakProbeV6() int {
	return runLeakProbeNet("tcp6", leakProbeTargetV6)
}

func runLeakProbeNet(network, target string) int {
	conn, err := net.DialTimeout(network, target, 2500*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return LeakProbeConnected
	}
	fmt.Fprintln(os.Stderr, err)
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) {
		return LeakProbeDenied
	}
	if errors.Is(err, syscall.EADDRNOTAVAIL) || errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) {
		return LeakProbeNoRoute
	}
	return LeakProbeOtherError
}
