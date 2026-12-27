//go:build windows

package platform

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// Windows puts up no filter for a program that is not there. One such path, of a Claude that has updated
// itself, must not keep the others without.
func TestV169_FiltersWithoutTheClaudeThatIsGone(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		skipHere(t, "the filters take an administrator")
	}
	dir := t.TempDir()
	claude := copyTestProgram(t, filepath.Join(dir, `app-1.1.0\claude.exe`))
	paths := []string{filepath.Join(dir, `app-1.0.0\claude.exe`), claude}

	if engine, ok := openDynamicWFP(paths); ok {
		procFwpmEngineClose0.Call(engine)
		t.Error("filters for a program that is not there: presentWFPPaths is of no use any more")
	}
	present := presentWFPPaths(paths, claudeExeExists)
	if len(present) != 1 || present[0] != claude {
		t.Fatalf("present: %q", present)
	}
	engine, ok := openDynamicWFP(present)
	if !ok {
		t.Fatal("no filters")
	}
	procFwpmEngineClose0.Call(engine)
}

// After an update, Furci is another version than the helper that the logon task runs. That one goes on.
func TestV169_StagedHelperHoldsTheFiltersForANewerFurci(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		skipHere(t, "the filters take an administrator")
	}
	dir := t.TempDir()
	t.Setenv("ProgramData", dir)
	t.Setenv("FURCI_HOME", filepath.Join(dir, "home"))
	if err := os.MkdirAll(os.Getenv("FURCI_HOME"), 0o755); err != nil {
		t.Fatal(err)
	}
	claude := copyTestProgram(t, filepath.Join(dir, "claude.exe"))
	if err := SaveWFPDesiredState(WFPDesiredState{Enabled: true, ClaudePaths: []string{claude}, BinaryVersion: "99.0.0"}); err != nil {
		t.Fatal(err)
	}
	start := func(exe string) (*exec.Cmd, <-chan error) {
		t.Helper()
		cmd := exec.Command(copyTestProgram(t, exe))
		cmd.Env = append(os.Environ(), "FURCI_TEST_ROLE=daemon")
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		ended := make(chan error, 1)
		go func() { ended <- cmd.Wait() }()
		return cmd, ended
	}

	// One that runs from elsewhere makes way.
	other, ended := start(filepath.Join(dir, "Furci.exe"))
	select {
	case err := <-ended:
		if err != nil {
			t.Errorf("the other helper: %v", err)
		}
	case <-time.After(30 * time.Second):
		_ = other.Process.Kill()
		<-ended
		t.Error("the helper of another version goes on")
	}
	if isWFPDaemonActive() {
		t.Fatal("something else holds filters here")
	}

	staged, ended := start(stagedWFPHelperExePath())
	defer func() {
		_ = staged.Process.Kill()
		select { // or its program could not be removed
		case <-ended:
		case <-time.After(10 * time.Second):
		}
	}()
	for deadline := time.Now().Add(30 * time.Second); !waitForWFPDaemonActive(250 * time.Millisecond); {
		select {
		case err := <-ended:
			ended = nil
			var code *exec.ExitError
			errors.As(err, &code)
			t.Fatalf("the logon task's helper ended: %v (%v)", err, code)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the logon task's helper holds no filters")
		}
	}
	time.Sleep(4 * time.Second) // it looks at the state every 1.5 s
	if !isWFPDaemonActive() {
		t.Error("the logon task's helper has let go of the filters")
	}
}

// Claude Desktop has updated itself while Furci runs. The list for the helper loses the version that is
// gone, and nothing else about it changes.
func TestV169_ListForTheHelperFollowsAnUpdate(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("FURCI_HOME", filepath.Join(dir, "home"))
	t.Setenv("PATH", dir)
	for _, name := range []string{"LOCALAPPDATA", "APPDATA", "USERPROFILE", "ProgramFiles"} {
		t.Setenv(name, filepath.Join(dir, name))
	}
	if err := os.MkdirAll(os.Getenv("FURCI_HOME"), 0o755); err != nil {
		t.Fatal(err)
	}
	gone, claude := filepath.Join(dir, `app-1.0.0\claude.exe`), copyTestProgram(t, filepath.Join(dir, `app-1.1.0\claude.exe`))
	w := &windowsAdapter{}
	for _, enabled := range []bool{true, false} {
		if err := SaveWFPDesiredState(WFPDesiredState{Enabled: enabled, ClaudePaths: []string{gone, claude}}); err != nil {
			t.Fatal(err)
		}
		before, _ := LoadWFPDesiredState()
		w.RefreshKernelFirewallPaths()
		st, ok := LoadWFPDesiredState()
		if !ok || st.Enabled != enabled || st.BinaryVersion != "" || st.UninstallTask {
			t.Fatalf("enabled %v: the list became %+v, %v", enabled, st, ok)
		}
		has := func(p string) bool {
			return slices.ContainsFunc(st.ClaudePaths, func(q string) bool { return strings.EqualFold(p, q) })
		}
		if enabled && (has(gone) || !has(claude)) {
			t.Errorf("after the update: %q", st.ClaudePaths)
		}
		if !enabled && !slices.Equal(st.ClaudePaths, before.ClaudePaths) {
			t.Errorf("with protection off, the list was changed: %q", st.ClaudePaths)
		}
	}
}
