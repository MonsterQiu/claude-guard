//go:build realclaude

package platform

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func expSh(t *testing.T, script string, args ...string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "sh", append([]string{"-c", script, "sh"}, args...)...).CombinedOutput()
	if err != nil {
		t.Logf("%.60q: %v", script, err)
	}
	return strings.TrimSpace(string(out))
}

// How does the desktop app open the browser? Its page is asked to through its developer tools.
func TestExpBrowserDarwin(t *testing.T) {
	realMachine(t)
	rec := startRecorder(t)
	c := startFurci(t, rec, "")
	d := c.adapter.(*darwinAdapter)
	t.Cleanup(func() { d.TerminateClaudeDesktop() })
	home, _ := os.UserHomeDir()
	_ = os.WriteFile(filepath.Join(home, "Library", "Application Support", "Claude", "developer_settings.json"), []byte(`{"allowDevTools": true}`), 0o644)
	expSh(t, `launchctl setenv CLAUDE_DEV_TOOLS detach`)
	defer expSh(t, `launchctl unsetenv CLAUDE_DEV_TOOLS`)
	start := time.Now()
	stop := watchMachine(t)
	_, err := c.OpenClaudeDesktopInteractive(t.Context(), true)
	t.Logf("opened: %v", err)
	time.Sleep(15 * time.Second)
	t.Logf("developer tools: %s", expSh(t, `osascript -e 'on run argv
tell application "System Events" to tell process "Claude"
	set frontmost to true
	perform action "AXRaise" of (first window whose name contains "Developer Tools")
	delay 1
	key code 50 using control down
	delay 2
	keystroke (item 1 of argv)
	delay 1
	key code 36
	delay 5
	keystroke (item 2 of argv)
	delay 1
	key code 36
end tell
end run' "$1" "$2" 2>&1`,
		`[...document.querySelectorAll('button,a')].find(b=>/Get started/.test(b.textContent)).click()`,
		`[...document.querySelectorAll('button,a')].find(b=>/Continue with Google/.test(b.textContent)).click()`))
	time.Sleep(4 * time.Second)
	screenshot(t, "exp-browser-1")
	time.Sleep(6 * time.Second)
	screenshot(t, "exp-browser-2")
	t.Logf("Safari shows %s", queryRe.ReplaceAllString(expSh(t, `osascript -e 'tell application "Safari" to get URL of every document' 2>&1`), "$1?…"))
	l := stop()
	for _, p := range l.procs {
		if p.at.After(l.procs[0].at.Add(2*time.Second)) && (strings.HasSuffix(p.path, "/Safari") || filepath.Base(p.path) == "open") {
			t.Logf("%d from %d: %s | %s", p.pid, p.parent, p.path, queryRe.ReplaceAllString(p.args, "$1?…"))
			if strings.HasSuffix(p.path, "/Safari") {
				expSh(t, `kill "$1"`, strconv.Itoa(p.pid))
			}
		}
	}
	judge(t, start, l, rec, false)
}

// Does the updater keep quiet if the environment or a policy says so?
func TestExpUpdatesDarwin(t *testing.T) {
	realMachine(t)
	for _, how := range []struct{ name, on, off string }{
		{"environment", `launchctl setenv DISABLE_UPDATES 1; launchctl setenv DISABLE_AUTOUPDATER 1`, `launchctl unsetenv DISABLE_UPDATES; launchctl unsetenv DISABLE_AUTOUPDATER`},
		{"policy", `sudo -n mkdir -p "/Library/Managed Preferences" && sudo -n defaults write "/Library/Managed Preferences/com.anthropic.claudefordesktop" disableAutoUpdates -bool true && sudo -n chmod 644 "/Library/Managed Preferences/com.anthropic.claudefordesktop.plist"; ls -l "/Library/Managed Preferences"`, `sudo -n rm "/Library/Managed Preferences/com.anthropic.claudefordesktop.plist"`},
	} {
		t.Run(how.name, func(t *testing.T) {
			rec := startRecorder(t)
			c := startFurci(t, rec, "")
			t.Cleanup(func() { c.adapter.(*darwinAdapter).TerminateClaudeDesktop() })
			t.Log(expSh(t, how.on))
			defer expSh(t, how.off)
			start := time.Now()
			stop := watchMachine(t)
			_, err := c.OpenClaudeDesktopInteractive(t.Context(), true)
			t.Logf("opened: %v", err)
			time.Sleep(65 * time.Second)
			screenshot(t, "exp-updates-"+how.name)
			judge(t, start, stop(), rec, false)
			t.Logf("the app says:\n%s", expSh(t, `grep -iE "\[updater\]|managed|polic" ~/Library/Logs/Claude/main.log | tail -8 | cut -c1-220`))
		})
	}
}
