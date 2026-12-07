//go:build darwin

package core

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
)

// macOS P2 #11: selectDarwinRIBInterface prefers unscoped default routes (RTF_IFSCOPE == 0)
// with routable IP, falls back to scoped default routes with routable IP, skips non-physical
// interfaces and interfaces without routable IPs, and supports AF_INET6 default routes (::/0).
func TestV151_DarwinRIBSelectionScopedUnscopedAndIPv6(t *testing.T) {
	ifaces := map[int]*net.Interface{
		1: {Index: 1, Name: "utun3", Flags: net.FlagUp},
		2: {Index: 2, Name: "en0", Flags: net.FlagUp},
		3: {Index: 3, Name: "en5", Flags: net.FlagUp},
	}
	routable := map[int]bool{1: true, 2: true, 3: true}
	lookup := func(idx int) (*net.Interface, error) {
		if iface, ok := ifaces[idx]; ok {
			return iface, nil
		}
		return nil, os.ErrNotExist
	}
	hasIP := func(iface *net.Interface) bool {
		return routable[iface.Index]
	}

	v4Default := func(idx, flags int) *route.RouteMessage {
		return &route.RouteMessage{
			Index: idx,
			Flags: flags,
			Addrs: []route.Addr{
				syscall.RTAX_DST:     &route.Inet4Addr{IP: [4]byte{0, 0, 0, 0}},
				syscall.RTAX_NETMASK: &route.Inet4Addr{IP: [4]byte{0, 0, 0, 0}},
			},
		}
	}

	// 1. Scoped en5 appears before unscoped en0 -> unscoped en0 MUST win!
	msgs := []route.Message{
		v4Default(1, syscall.RTF_UP|syscall.RTF_GATEWAY),                  // utun3 (skipped)
		v4Default(3, syscall.RTF_UP|syscall.RTF_GATEWAY|darwinRTFIfScope), // en5 scoped
		v4Default(2, syscall.RTF_UP|syscall.RTF_GATEWAY),                  // en0 unscoped
	}
	name, idx, ok := selectDarwinRIBInterface(msgs, isDarwinDefaultV4Route, lookup, hasIP)
	if !ok || name != "en0" || idx != 2 {
		t.Fatalf("unscoped vs scoped = (%q, %d, %v), want (en0, 2, true)", name, idx, ok)
	}

	// 2. Unscoped en0 has NO routable IP -> must fall back to scoped en5 with routable IP!
	routable[2] = false
	name, idx, ok = selectDarwinRIBInterface(msgs, isDarwinDefaultV4Route, lookup, hasIP)
	if !ok || name != "en5" || idx != 3 {
		t.Fatalf("disconnected unscoped fallback = (%q, %d, %v), want (en5, 3, true)", name, idx, ok)
	}

	// 3. IPv6 default route (::/0) vs split route (::/1) on IPv6-only (NAT64/DNS64) networks.
	routable[2] = true
	v6Split := &route.RouteMessage{
		Index: 3,
		Flags: syscall.RTF_UP | syscall.RTF_GATEWAY,
		Addrs: []route.Addr{
			syscall.RTAX_DST:     &route.Inet6Addr{IP: [16]byte{}},
			syscall.RTAX_NETMASK: &route.Inet6Addr{IP: [16]byte{0x80}}, // ::/1 split route
		},
	}
	v6Default := &route.RouteMessage{
		Index: 2,
		Flags: syscall.RTF_UP | syscall.RTF_GATEWAY,
		Addrs: []route.Addr{
			syscall.RTAX_DST:     &route.Inet6Addr{IP: [16]byte{}},
			syscall.RTAX_NETMASK: &route.Inet6Addr{IP: [16]byte{}}, // ::/0 default route
		},
	}
	if isDarwinDefaultV6Route(v6Split) {
		t.Fatal("isDarwinDefaultV6Route must reject ::/1 split route")
	}
	if !isDarwinDefaultV6Route(v6Default) {
		t.Fatal("isDarwinDefaultV6Route must accept ::/0 default route")
	}
	name, idx, ok = selectDarwinRIBInterface([]route.Message{v6Split, v6Default}, isDarwinDefaultV6Route, lookup, hasIP)
	if !ok || name != "en0" || idx != 2 {
		t.Fatalf("IPv6 RIB selection = (%q, %d, %v), want (en0, 2, true)", name, idx, ok)
	}
}

// macOS P0 #1: Bundle swap helper runs in its own session (Setsid) and survives SIGTERM + SIGHUP
// sent during LaunchAgent teardown, still completing the atomic .app swap and relaunch.
func TestV151_BundleSwapHelperDetachedAndSurvivesSIGTERM(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "Furci.app")
	work := filepath.Join(dir, ".Furci.app.update-term")
	newApp := filepath.Join(work, "unpacked", "Furci.app")
	writeVersionFile(t, target, "1.5.0")
	writeVersionFile(t, newApp, "1.5.1")

	opened := filepath.Join(t.TempDir(), "opened")
	opener := filepath.Join(t.TempDir(), "opener.sh")
	if err := os.WriteFile(opener, []byte("#!/bin/sh\nprintf '%s' \"$1\" > '"+opened+"'\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	app := exec.Command("sleep", "0.4")
	if err := app.Start(); err != nil {
		t.Fatal(err)
	}
	if err := startBundleSwapHelper(app.Process.Pid, target, newApp, work, opener); err != nil {
		_ = app.Process.Kill()
		_ = app.Wait()
		t.Fatal(err)
	}
	if !RequestUpdateRelaunch() {
		t.Fatal("RequestUpdateRelaunch returned false")
	}

	pendingBundleSwap.Lock()
	helper := pendingBundleSwap.helper
	pendingBundleSwap.helper, pendingBundleSwap.work = nil, ""
	pendingBundleSwap.Unlock()

	// Verify Setsid put helper into its own session (sid == helper.Pid != our sid).
	helperSid, err := unix.Getsid(helper.Pid)
	if err != nil {
		t.Fatalf("Getsid(%d): %v", helper.Pid, err)
	}
	if helperSid != helper.Pid {
		t.Fatalf("swap helper sid = %d, want its own pid %d (Setsid: true)", helperSid, helper.Pid)
	}

	// Give /bin/sh a moment to execute `trap '' HUP TERM`, then send BOTH SIGHUP and SIGTERM!
	time.Sleep(100 * time.Millisecond)
	_ = helper.Signal(syscall.SIGHUP)
	_ = helper.Signal(syscall.SIGTERM)

	_ = app.Wait()

	done := make(chan struct{})
	go func() { _, _ = helper.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		_ = helper.Kill()
		t.Fatal("swap helper did not finish after SIGTERM/SIGHUP")
	}

	if got, _ := os.ReadFile(filepath.Join(target, "Contents", "v")); string(got) != "1.5.1" {
		t.Fatalf("bundle version = %q after SIGTERM/SIGHUP swap, want 1.5.1", got)
	}
	if got, _ := os.ReadFile(opened); string(got) != target {
		t.Fatalf("relaunch opener got %q, want %q", got, target)
	}
}
