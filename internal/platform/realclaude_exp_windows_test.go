//go:build realclaude

package platform

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// With the kernel filters on, does the updater get through by way of the system's proxy?
func TestExpSystemProxyWindows(t *testing.T) {
	realMachine(t)
	rec, system := startRecorder(t), startRecorder(t)
	c := startFurci(t, rec, "")
	useFilters(t, c, true)
	t.Cleanup(func() { c.adapter.(*windowsAdapter).TerminateClaudeDesktop() })
	const key = `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	realRun(t, "reg", "add", key, "/v", "ProxyServer", "/d", fmt.Sprintf("127.0.0.1:%d", system.port), "/f")
	realRun(t, "reg", "add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "1", "/f")
	defer realRun(t, "reg", "add", key, "/v", "ProxyEnable", "/t", "REG_DWORD", "/d", "0", "/f")
	start := time.Now()
	stop := watchMachine(t)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	_, err := c.OpenClaudeDesktopInteractive(ctx, true)
	t.Logf("opened: %v", err)
	time.Sleep(75 * time.Second)
	judge(t, start, stop(), rec, true)
	t.Logf("through the system's proxy: %v", system.take())
}
