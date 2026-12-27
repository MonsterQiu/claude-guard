//go:build windows

package platform

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"furci/internal/core"
)

var _ autoStartSwitch = (*windowsAdapter)(nil)

// TestMain lets a test run this program again, under another name, to play the part that
// FURCI_TEST_ROLE says.
func TestMain(m *testing.M) {
	if role := os.Getenv("FURCI_TEST_ROLE"); role != "" {
		os.Exit(playRole(role))
	}
	os.Exit(m.Run())
}

func playRole(role string) int {
	switch role {
	case "desktop":
		return playClaudeDesktop(os.Getenv("FURCI_TEST_DIR"))
	case "dial":
		conn, err := net.DialTimeout("tcp", os.Getenv("FURCI_TEST_ADDR"), 3*time.Second)
		if err != nil {
			fmt.Println(err)
			return 3
		}
		conn.Close()
		return 0
	case "daemon": // the helper that holds the filters
		return RunWFPDaemon(nil)
	case "shim": // Furci's, in a terminal
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(), "FURCI_TEST_ROLE=claude")
		return runInPlace(cmd)
	case "claude": // takes a moment to end after Ctrl+C
		interrupt := make(chan os.Signal, 1)
		signal.Notify(interrupt, os.Interrupt)
		fmt.Println("ready")
		select {
		case <-interrupt:
			time.Sleep(500 * time.Millisecond)
			return 7
		case <-time.After(15 * time.Second):
			return 98
		}
	}
	return 99
}

// playClaudeDesktop notes in dir where it answers as long as it is not suspended: in "main", or in
// "profile" with a data directory of its own. If there is one already, it ends at once, as Claude
// does after it had that one show its window.
func playClaudeDesktop(dir string) int {
	name := "main"
	if slices.ContainsFunc(os.Args, func(arg string) bool { return strings.HasPrefix(arg, "--user-data-dir=") }) {
		name = "profile"
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 1
	}
	if err := os.Mkdir(filepath.Join(dir, name+".lock"), 0o700); err != nil {
		_ = os.WriteFile(filepath.Join(dir, name+"-again"), nil, 0o600)
		return 0
	}
	if err := core.WriteFileAtomic(filepath.Join(dir, name), []byte(ln.Addr().String()), 0o600); err != nil {
		return 1
	}
	time.AfterFunc(40*time.Second, func() { os.Exit(98) }) // should the test not get to end it
	for {
		conn, err := ln.Accept()
		if err != nil {
			return 1
		}
		_, _ = io.WriteString(conn, "here\n")
		conn.Close()
	}
}

// skipHere skips a test that this machine cannot run. On CI that would go unnoticed, so it fails.
func skipHere(t *testing.T, why string) {
	t.Helper()
	if os.Getenv("GITHUB_ACTIONS") == "true" {
		t.Fatal("could not be tested: " + why)
	}
	t.Skip(why)
}

// copyTestProgram puts this program at path, for a test to run it under that name.
func copyTestProgram(t *testing.T, path string) string {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(self)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func waitForFile(t *testing.T, path string) string {
	t.Helper()
	for range 200 {
		if data, err := os.ReadFile(path); err == nil {
			return string(data)
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("%s did not appear", path)
	return ""
}

// Reviews 8 and 9: opening Claude while it was closed to the tray did nothing, and freezing it waited
// for a query in PowerShell, which may take seconds.
func TestV153Win_ClaudeDesktop(t *testing.T) {
	dir := t.TempDir()
	app := copyTestProgram(t, filepath.Join(dir, "AnthropicClaude", "app-1.0.0", "Claude.exe"))
	t.Setenv("FURCI_HOME", filepath.Join(dir, "home"))
	t.Setenv("FURCI_SKIP_RC", "1")
	t.Setenv("FURCI_TEST_ROLE", "desktop")
	t.Setenv("FURCI_TEST_DIR", dir)

	w := &windowsAdapter{}
	t.Cleanup(func() {
		w.ThawClaudeDesktop()
		w.TerminateClaudeDesktop()
	})
	const port, url = 17890, "http://127.0.0.1:17890"
	answers := func(addr string) bool {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			return false
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		line, _ := bufio.NewReader(conn).ReadString('\n')
		return line == "here\n"
	}

	// Claude opened from the Start menu.
	bare := exec.Command(app)
	if err := bare.Start(); err != nil {
		t.Fatal(err)
	}
	go bare.Wait()
	waitForFile(t, filepath.Join(dir, "main"))
	if _, complete := readClaudeProcessTable(); !complete {
		t.Error("the command line of Claude could not be read directly")
	}
	if !w.IsClaudeDesktopUnprotected() {
		t.Error("Claude opened without protection was not noticed")
	}
	if !w.TerminateMainClaudeDesktop(app, port, url) {
		t.Fatal("Claude opened without protection was not ended")
	}
	for _, name := range []string{"main", "main.lock"} {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}

	// Claude opened by Furci, and a profile beside it.
	if err := w.LaunchClaudeDesktopSafe(app, port, url, "", false); err != nil {
		t.Fatal(err)
	}
	main := waitForFile(t, filepath.Join(dir, "main"))
	profile := exec.Command(app, "--user-data-dir="+filepath.Join(dir, "a profile"), "--proxy-server=http://127.0.0.1:17891")
	if err := profile.Start(); err != nil {
		t.Fatal(err)
	}
	go profile.Wait()
	isolated := waitForFile(t, filepath.Join(dir, "profile"))
	if w.IsClaudeDesktopUnprotected() {
		t.Error("Claude opened by Furci counts as unprotected")
	}
	if st := w.InspectClaudeDesktop(app, port, url); !st.MainRunning || !st.SameProxy || !st.IsolatedRunning || st.Unprotected || len(st.MainPIDs) != 1 {
		t.Errorf("Claude and a profile are running, but Furci sees %+v", st)
	}

	started := time.Now()
	froze := w.FreezeClaudeDesktop()
	t.Logf("froze Claude in %v", time.Since(started))
	if !froze || answers(main) {
		t.Errorf("Claude was not frozen (said it was: %v)", froze)
	}
	if !answers(isolated) {
		t.Error("the profile was frozen too, though it goes online on its own")
	}
	if !w.ThawClaudeDesktop() || !answers(main) {
		t.Error("Claude was not thawed")
	}

	if err := w.LaunchClaudeDesktopSafe(app, port, url, "", false); err != nil {
		t.Fatal(err)
	}
	waitForFile(t, filepath.Join(dir, "main-again"))
	if !answers(main) {
		t.Error("Claude was ended instead of shown")
	}
}

// Review 12: Ctrl+C ended Furci's shim, whatever Claude made of it, and left Claude running behind
// the prompt.
func TestV153Win_CtrlCIsUpToClaude(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	shim := exec.CommandContext(ctx, os.Args[0])
	shim.Env = append(os.Environ(), "FURCI_TEST_ROLE=shim")
	// Ctrl+C reaches all of a console, this test included, but Ctrl+Break can be sent to one group.
	shim.SysProcAttr = &syscall.SysProcAttr{CreationFlags: windows.CREATE_NEW_PROCESS_GROUP}
	out, err := shim.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := shim.Start(); err != nil {
		t.Fatal(err)
	}
	if line, err := bufio.NewReader(out).ReadString('\n'); strings.TrimSpace(line) != "ready" {
		t.Fatalf("Claude did not start: %q, %v", line, err)
	}
	if err := windows.GenerateConsoleCtrlEvent(windows.CTRL_BREAK_EVENT, uint32(shim.Process.Pid)); err != nil {
		skipHere(t, "there is no console to interrupt anything on: "+err.Error())
	}
	_ = shim.Wait()
	if code := shim.ProcessState.ExitCode(); code != 7 {
		t.Fatalf("the shim ended with %#x, want 7 from Claude", code)
	}
}

// Review 10: the kernel filters named what npm and others put in the PATH, a script or a launcher,
// instead of the program behind it that goes online. This mounts them for real.
func TestV153Win_KernelFiltersCoverClaude(t *testing.T) {
	if !windows.GetCurrentProcessToken().IsElevated() {
		skipHere(t, "the kernel filters need administrator rights")
	}
	dir := t.TempDir()
	t.Setenv("USERPROFILE", dir)
	t.Setenv("APPDATA", filepath.Join(dir, "Roaming"))
	t.Setenv("LOCALAPPDATA", filepath.Join(dir, "Local"))
	t.Setenv("FURCI_HOME", filepath.Join(dir, ".furci"))
	t.Setenv("FURCI_SKIP_RC", "1")
	t.Setenv("FURCI_TEST_IDE_ROOT", filepath.Join(dir, "Roaming"))
	write := func(path, text string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	other := copyTestProgram(t, filepath.Join(dir, "other.exe"))
	npm := copyTestProgram(t, filepath.Join(dir, `Roaming\npm\node_modules\@anthropic-ai\claude-code\bin\claude.exe`))
	write(filepath.Join(dir, `Roaming\npm\claude.cmd`), "@ECHO off\r\nGOTO start\r\n:find_dp0\r\nSET dp0=%~dp0\r\nEXIT /b\r\n:start\r\nSETLOCAL\r\nCALL :find_dp0\r\n"+
		`"%dp0%\node_modules\@anthropic-ai\claude-code\bin\claude.exe"   %*`+"\r\n")

	updater := copyTestProgram(t, filepath.Join(dir, `Local\AnthropicClaude\Update.exe`))
	copyTestProgram(t, filepath.Join(dir, `scoop\apps\claude-code\1.0.0\claude.exe`))
	copyTestProgram(t, filepath.Join(dir, `scoop\shims\claude.exe`))
	current := filepath.Join(dir, `scoop\apps\claude-code\current`)
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", current, filepath.Join(dir, `scoop\apps\claude-code\1.0.0`)).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v, %s", err, out)
	}
	scoop := filepath.Join(current, "claude.exe")
	write(filepath.Join(dir, `scoop\shims\claude.shim`), "path = \""+scoop+"\"\r\n")

	w := &windowsAdapter{}
	editor := copyTestProgram(t, filepath.Join(dir, `.vscode\extensions\anthropic.claude-code-2.1.0-win32-x64\resources\native-binary\claude.exe`))
	unprotected := copyTestProgram(t, filepath.Join(dir, `.cursor\extensions\anthropic.claude-code-2.1.0-win32-x64\resources\native-binary\claude.exe`))
	write(filepath.Join(dir, `Roaming\Code\User\settings.json`), "{}")
	if got := SyncIDEWrapperSettings(true, w.IDEWrapperPath()); len(got) != 1 {
		t.Fatalf("editors protected: %q, want VS Code", got)
	}

	// An address of this machine that is not a loopback one counts as outside.
	listen := func(host string) string {
		t.Helper()
		ln, err := net.Listen("tcp", net.JoinHostPort(host, "0"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { ln.Close() })
		return ln.Addr().String()
	}
	loopback, outside := listen("127.0.0.1"), ""
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ip, ok := a.(*net.IPNet); ok && ip.IP.To4() != nil && ip.IP.IsGlobalUnicast() {
			outside = listen(ip.IP.String())
			break
		}
	}
	if outside == "" {
		skipHere(t, "this machine has no address but the loopback one")
	}
	expect := func(name, program, addr string, want bool) {
		t.Helper()
		cmd := exec.Command(program)
		cmd.Env = append(os.Environ(), "FURCI_TEST_ROLE=dial", "FURCI_TEST_ADDR="+addr)
		out, err := cmd.CombinedOutput()
		if got := err == nil; got != want {
			t.Errorf("%s: connected to %s: %v, want %v (%s)", name, addr, got, want, strings.TrimSpace(string(out)))
		}
	}
	expect("npm's Claude without the filters", npm, outside, true)

	for _, tc := range []struct{ name, path, program string }{
		{"npm", filepath.Join(dir, `Roaming\npm`), npm},
		{"scoop", filepath.Join(dir, `scoop\shims`), scoop},
	} {
		t.Setenv("PATH", tc.path)
		if got := w.FindRealClaudeCLI(core.BinDir()); !strings.EqualFold(got, tc.program) {
			t.Errorf("%s: found %q, want %q", tc.name, got, tc.program)
			continue
		}
		paths := w.discoverClaudePaths()
		t.Logf("%s: the filters name %q", tc.name, paths)
		engine, ok := openDynamicWFP(paths)
		if !ok {
			t.Fatalf("%s: the filters could not be mounted", tc.name)
		}
		expect(tc.name, tc.program, outside, false)
		expect(tc.name, tc.program, loopback, true)
		expect("Claude Desktop's updater", updater, outside, false)
		expect("the editor's", editor, outside, false)
		expect("an editor's that is not protected", unprotected, outside, true)
		expect("another program", other, outside, true)
		procFwpmEngineClose0.Call(engine)
		expect(tc.name+" after the filters", tc.program, outside, true)
	}
}
