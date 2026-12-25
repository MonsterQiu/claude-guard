//go:build darwin

package platform

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"furci/internal/core"
)

func TestV166DarwinSeatbeltProfileEnforcement(t *testing.T) {
	// Include spaces and special SBPL characters in FURCI_HOME and run via real
	// `/usr/bin/sandbox-exec -f <temp.sb>` to verify kernel enforcement end-to-end.
	furciHome := filepath.Join(t.TempDir(), `furci "sec" home`)
	t.Setenv("FURCI_HOME", furciHome)
	t.Setenv("FURCI_SKIP_RC", "1")

	listenLoopback := func() (int, func()) {
		t.Helper()
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("net.Listen loopback: %v", err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				_ = c.Close()
			}
		}()
		return ln.Addr().(*net.TCPAddr).Port, func() { _ = ln.Close() }
	}

	proxyPort, closeProxy := listenLoopback()
	defer closeProxy()
	blockedSysPort, closeBlocked := listenLoopback()
	defer closeBlocked()
	randomDevPort, closeDev := listenLoopback()
	defer closeDev()

	sbPath, err := writeMacSandboxProfile(proxyPort, []int{blockedSysPort, proxyPort})
	if err != nil {
		t.Fatalf("writeMacSandboxProfile: %v", err)
	}
	t.Cleanup(func() { _ = os.Remove(sbPath) })

	// Check tightened permissions on FURCI_HOME (0700) and claude.sb (0600).
	if st, err := os.Stat(furciHome); err != nil {
		t.Fatalf("stat FURCI_HOME: %v", err)
	} else if st.Mode().Perm() != 0o700 {
		t.Fatalf("FURCI_HOME perm = %o, want 0700", st.Mode().Perm())
	}
	if st, err := os.Stat(sbPath); err != nil {
		t.Fatalf("stat claude.sb: %v", err)
	} else if st.Mode().Perm() != 0o600 {
		t.Fatalf("claude.sb perm = %o, want 0600", st.Mode().Perm())
	}

	sbBytes, err := os.ReadFile(sbPath)
	if err != nil {
		t.Fatalf("read claude.sb: %v", err)
	}
	sbContent := string(sbBytes)
	if !strings.Contains(sbContent, `(deny mach-lookup (global-name "com.apple.nsurlsessiond"))`) {
		t.Fatalf("profile missing nsurlsessiond mach-lookup deny:\n%s", sbContent)
	}
	if !strings.Contains(sbContent, fmt.Sprintf(`(deny network-outbound (remote ip "localhost:%d"))`, blockedSysPort)) {
		t.Fatalf("profile missing blocked system proxy port %d:\n%s", blockedSysPort, sbContent)
	}
	if strings.Contains(sbContent, fmt.Sprintf(`(deny network-outbound (remote ip "localhost:%d"))`, proxyPort)) {
		t.Fatalf("profile must NOT deny proxyPort %d:\n%s", proxyPort, sbContent)
	}

	canonHome, err := filepath.EvalSymlinks(furciHome)
	if err != nil {
		t.Fatalf("EvalSymlinks(FURCI_HOME): %v", err)
	}

	// Build a tiny helper binary in an external temp dir to probe file writes and TCP dials
	// inside real `/usr/bin/sandbox-exec -f <sbPath>` without depending on python3/nc.
	probeDir := t.TempDir()
	probeSrc := filepath.Join(probeDir, "probe.go")
	probeBin := filepath.Join(probeDir, "probe")
	const probeCode = `package main

import (
	"fmt"
	"net"
	"os"
	"time"
)

func main() {
	if len(os.Args) < 3 {
		os.Exit(2)
	}
	switch os.Args[1] {
	case "write":
		if err := os.WriteFile(os.Args[2], []byte("tampered"), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "dial":
		c, err := net.DialTimeout("tcp", os.Args[2], 2*time.Second)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		_ = c.Close()
	default:
		os.Exit(2)
	}
}
`
	if err := os.WriteFile(probeSrc, []byte(probeCode), 0o600); err != nil {
		t.Fatal(err)
	}
	buildCmd := exec.Command("go", "build", "-o", probeBin, probeSrc)
	buildCmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := buildCmd.CombinedOutput(); err != nil {
		t.Fatalf("go build probe failed: %v\n%s", err, string(out))
	}

	runProbe := func(args ...string) (error, string) {
		cmd := exec.Command("/usr/bin/sandbox-exec", append([]string{"-f", sbPath, probeBin}, args...)...)
		out, err := cmd.CombinedOutput()
		return err, strings.TrimSpace(string(out))
	}

	// (a) Writing inside FURCI_HOME (both raw path and EvalSymlinks canonical path, plus claude.sb) is denied.
	for _, target := range []string{
		filepath.Join(furciHome, "tamper.txt"),
		filepath.Join(canonHome, "tamper-canon.txt"),
		sbPath,
	} {
		if err, out := runProbe("write", target); err == nil {
			t.Fatalf("expected sandbox-exec to deny write to %q, but it succeeded", target)
		} else if !strings.Contains(strings.ToLower(out), "operation not permitted") {
			t.Fatalf("expected EPERM writing %q, got err=%v out=%q", target, err, out)
		}
	}

	// Writing outside FURCI_HOME remains permitted.
	outsideFile := filepath.Join(probeDir, "allowed.txt")
	if err, out := runProbe("write", outsideFile); err != nil {
		t.Fatalf("expected write outside FURCI_HOME to succeed, got err=%v out=%q", err, out)
	}

	// (b) Connecting to 127.0.0.1:<blockedSysPort> is denied by Seatbelt (EPERM).
	if err, out := runProbe("dial", fmt.Sprintf("127.0.0.1:%d", blockedSysPort)); err == nil {
		t.Fatalf("expected sandbox-exec to deny dial to blocked local proxy port %d, but it succeeded", blockedSysPort)
	} else if !strings.Contains(strings.ToLower(out), "operation not permitted") {
		t.Fatalf("expected EPERM dialing blockedSysPort %d, got err=%v out=%q", blockedSysPort, err, out)
	}

	// (c) Connecting to 127.0.0.1:<proxyPort> and 127.0.0.1:<randomDevPort> succeeds.
	if err, out := runProbe("dial", fmt.Sprintf("127.0.0.1:%d", proxyPort)); err != nil {
		t.Fatalf("expected dial to proxyPort %d to succeed, got err=%v out=%q", proxyPort, err, out)
	}
	if err, out := runProbe("dial", fmt.Sprintf("127.0.0.1:%d", randomDevPort)); err != nil {
		t.Fatalf("expected dial to randomDevPort %d to succeed, got err=%v out=%q", randomDevPort, err, out)
	}

	// (d) Direct public IP dial remains denied by Seatbelt.
	if err, out := runProbe("dial", "1.1.1.1:443"); err == nil {
		t.Fatal("expected sandbox-exec to deny direct public IP 1.1.1.1:443")
	} else if !strings.Contains(strings.ToLower(out), "operation not permitted") {
		t.Fatalf("expected EPERM dialing 1.1.1.1:443, got err=%v out=%q", err, out)
	}
}

func TestV166DarwinDirectoryPermissionsAndAtomicShims(t *testing.T) {
	furciHome := filepath.Join(t.TempDir(), "furci-perms")
	t.Setenv("FURCI_HOME", furciHome)
	t.Setenv("FURCI_SKIP_RC", "1")

	fakeSelf := filepath.Join(t.TempDir(), "furci-fake")
	if err := os.WriteFile(fakeSelf, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	d := &darwinAdapter{}
	if err := d.InstallCLIShim(fakeSelf); err != nil {
		t.Fatalf("InstallCLIShim: %v", err)
	}
	noteSession(terminalSession)

	for _, dir := range []string{core.HomeDir(), core.BinDir(), SandboxBinDir(), sessionsDir()} {
		st, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat %s: %v", dir, err)
		}
		if st.Mode().Perm() != 0o700 {
			t.Fatalf("%s perm = %o, want 0700", dir, st.Mode().Perm())
		}
	}

	// Ensure no leftover temp files remain in bin or sandbox-bin after atomic shim writes.
	for _, dir := range []string{core.BinDir(), SandboxBinDir()} {
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir(%s): %v", dir, err)
		}
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".tmp") {
				t.Fatalf("unexpected leftover temp file in %s: %s", dir, e.Name())
			}
		}
	}
}
