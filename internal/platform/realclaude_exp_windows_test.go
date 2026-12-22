//go:build realclaude

package platform

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// What does Claude do if its updates cannot be fetched directly?
func TestExpUpdaterBlocked(t *testing.T) {
	realMachine(t)
	rec := startRecorder(t)
	c := startFurci(t, rec, "")
	w := c.adapter.(*windowsAdapter)
	w.DisableKernelFirewall()
	stub := filepath.Join(os.Getenv("LOCALAPPDATA"), "AnthropicClaude", "Update.exe")
	if _, err := os.Stat(stub); err == nil {
		realRun(t, "netsh", "advfirewall", "firewall", "add", "rule", "name=exp-updater", "dir=out", "action=block", "program="+stub)
	} else {
		addrs, err := net.LookupHost("downloads.claude.ai")
		t.Logf("downloads.claude.ai is %v, %v", addrs, err)
		for _, a := range addrs {
			realRun(t, "netsh", "advfirewall", "firewall", "add", "rule", "name=exp-updater", "dir=out", "action=block", `program=%SystemRoot%\System32\svchost.exe`, "remoteip="+a)
		}
	}
	defer realRun(t, "netsh", "advfirewall", "firewall", "delete", "rule", "name=exp-updater")
	t.Cleanup(func() { w.TerminateClaudeDesktop() })
	start := time.Now()
	stop := watchMachine(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	outcome, err := c.OpenClaudeDesktopInteractive(ctx, true)
	t.Logf("opened Claude: %+v, %v", outcome, err)
	time.Sleep(60 * time.Second)
	screenshot(t, "updater-blocked-1")
	time.Sleep(150 * time.Second)
	screenshot(t, "updater-blocked-2")
	writeTables(t, "updater-blocked", start, stop(), rec, isClaudeProgram)
}

// What does the launcher beside the versions' folders start while a new version is still incomplete?
func TestExpStub(t *testing.T) {
	realMachine(t)
	w := &windowsAdapter{}
	base := filepath.Join(os.Getenv("LOCALAPPDATA"), "AnthropicClaude")
	stub := filepath.Join(base, "Claude.exe")
	if _, err := os.Stat(stub); err != nil {
		t.Skip("no launcher")
	}
	w.TerminateClaudeDesktop()
	broken := filepath.Join(base, "app-99.0.0")
	defer os.RemoveAll(broken)
	try := func(what string) {
		cmd := exec.Command(stub, "--proxy-server=http://127.0.0.1:9")
		err := cmd.Start()
		go cmd.Wait()
		time.Sleep(6 * time.Second)
		table, _ := readClaudeProcessTable()
		t.Logf("%s: %v, now running:\n%.600s", what, err, table)
		screenshot(t, "stub-"+what)
		w.TerminateClaudeDesktop()
		time.Sleep(time.Second)
	}
	try("as-installed")
	if err := os.MkdirAll(broken, 0o755); err != nil {
		t.Fatal(err)
	}
	try("newer-folder-empty")
	if err := os.WriteFile(filepath.Join(broken, "claude.exe"), []byte("MZ and not much else"), 0o755); err != nil {
		t.Fatal(err)
	}
	try("newer-program-broken")
}
