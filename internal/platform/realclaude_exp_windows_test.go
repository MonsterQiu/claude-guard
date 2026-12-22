//go:build realclaude

package platform

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// Does the updater keep quiet if the environment or a policy says so?
func TestExpUpdatesWindows(t *testing.T) {
	realMachine(t)
	const key = `HKLM\SOFTWARE\Policies\Claude`
	for _, how := range []string{"environment", "policy"} {
		t.Run(how, func(t *testing.T) {
			rec := startRecorder(t)
			c := startFurci(t, rec, "")
			useFilters(t, c, false)
			t.Cleanup(func() { c.adapter.(*windowsAdapter).TerminateClaudeDesktop() })
			if how == "policy" {
				realRun(t, "reg", "add", key, "/v", "disableAutoUpdates", "/t", "REG_DWORD", "/d", "1", "/f")
				defer func() { _ = exec.Command("reg", "delete", key, "/f").Run() }()
			} else {
				t.Setenv("DISABLE_UPDATES", "1")
				t.Setenv("DISABLE_AUTOUPDATER", "1")
			}
			start := time.Now()
			stop := watchMachine(t)
			ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
			defer cancel()
			_, err := c.OpenClaudeDesktopInteractive(ctx, true)
			t.Logf("opened: %v", err)
			time.Sleep(60 * time.Second)
			screenshot(t, "exp-updates-"+how)
			judge(t, start, stop(), rec, false)
			t.Logf("the app says:\n%s", powershell(t, `Select-String -Path '`+filepath.Join(os.Getenv("LOCALAPPDATA"), "Claude", "logs", "main.log")+`' -Pattern '\[updater\]|managed|polic' | ForEach-Object { $_.Line.Substring(0, [Math]::Min(220, $_.Line.Length)) } | Select-Object -Last 8`))
		})
	}
}
