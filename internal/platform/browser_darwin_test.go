//go:build darwin

package platform

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// usedBefore readies a browser on one of GitHub's computers as if the user had opened it before. macOS
// asks about an app from the internet on its first start, and takes a long look at it.
func usedBefore(t *testing.T, b Browser) {
	t.Helper()
	if out, err := exec.Command("xattr", "-dr", "com.apple.quarantine", b.Path).CombinedOutput(); err != nil {
		t.Logf("xattr: %v, %s", err, out)
	}
	real := newPlatformAdapter().(browserAdapter)
	dir := t.TempDir()
	started := time.Now()
	open := exec.CommandContext(t.Context(), "/usr/bin/open", "-n", "-a", b.Path, "--args", "--user-data-dir="+dir, "--no-first-run", "about:blank")
	if err := open.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = open.Wait() }()
	pid := 0
	for ; pid == 0; pid, _ = real.RunningBrowser(dir) {
		if time.Since(started) > 3*time.Minute {
			t.Fatalf("%s does not start", b.Name)
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Logf("%s started for the first time in %v", b.Name, time.Since(started).Round(time.Second))
	real.QuitBrowser(pid, true)
}

// While macOS asks whether to open an app, the open command waits. Furci must not wait with it for ever.
func TestStartBrowserWhileMacOSAsks(t *testing.T) {
	was := browserStartTime
	browserStartTime = 50 * time.Millisecond
	answer := make(chan struct{})
	t.Cleanup(func() { browserStartTime = was; close(answer) })
	d := &darwinAdapter{openCmdFn: func([]string) ([]byte, error) { <-answer; return nil, nil }}
	if err := d.StartBrowser(Browser{Name: "Chrome", Path: "/Applications/Google Chrome.app"}, nil, "", false); err == nil || !strings.Contains(err.Error(), "点「打开」") {
		t.Errorf("StartBrowser: %v", err)
	}
	var gotArgs []string
	d.openCmdFn = func(args []string) ([]byte, error) {
		gotArgs = append([]string(nil), args...)
		return []byte("it is damaged\n"), errors.New("exit status 1")
	}
	if err := d.StartBrowser(Browser{Name: "Chrome", Path: "/Applications/Google Chrome.app"}, []string{"https://claude.ai"}, "America/New_York", true); err == nil || err.Error() != "exit status 1 (it is damaged)" {
		t.Errorf("StartBrowser: %v", err)
	}
	joined := strings.Join(gotArgs, " ")
	for _, want := range []string{"--env TZ=America/New_York", "--env LANG=en_US.UTF-8", "--env LC_TIME=en_US.UTF-8"} {
		if !strings.Contains(joined, want) {
			t.Errorf("StartBrowser(localeAlign=true) open args = %q, missing %q", joined, want)
		}
	}
}

func TestProxyByPolicy(t *testing.T) {
	was := managedPreferences
	managedPreferences = t.TempDir()
	defer func() { managedPreferences = was }()
	t.Setenv("USER", "someone")
	ofUser := filepath.Join(managedPreferences, "someone")
	if err := os.Mkdir(ofUser, 0o755); err != nil {
		t.Fatal(err)
	}
	k := knownBrowser{bundleID: "com.example.Browser"}
	for _, tt := range []struct {
		dir, key string
		want     bool
	}{{managedPreferences, "HomepageLocation", false}, {managedPreferences, "ProxyMode", true}, {ofUser, "ProxySettings", true}} {
		file := filepath.Join(tt.dir, k.bundleID+".plist")
		if err := os.WriteFile(file, []byte("bplist00\xd1\x01\x02Z"+tt.key+"Vdirect"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := proxyByPolicy(k); got != tt.want {
			t.Errorf("with %s in %s: %v", tt.key, tt.dir, got)
		}
		_ = os.Remove(file)
	}
	if proxyByPolicy(k) {
		t.Error("a browser without policies has its proxy set by one")
	}
}
