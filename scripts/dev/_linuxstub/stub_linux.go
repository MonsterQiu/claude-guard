// Dev-only stand-in for the platform adapter, so the UI can be tested and its
// previews rendered on Linux, which Furci does not support. It is never
// built into the app: scripts/dev/linux.sh overlays it for its own runs, and the
// "_" directory keeps it out of ./... patterns.

//go:build linux

package platform

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"furci/internal/core"
)

type linuxStub struct{}

func newPlatformAdapter() Adapter { return linuxStub{} }

func LaunchIsolatedClaudeDesktop(appPath, userDataDir, proxyURL, effectiveTZ string, localeAlign bool) error {
	return nil
}
func execPassthrough(realClaude string, args []string) int { return 0 }
func openAsUsual(link string) int                          { return 0 }

func processStart(pid int) (time.Time, bool) {
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return time.Time{}, false
	}
	// After the name, which may hold spaces and is in parentheses: the state first, and the start
	// time, in hundredths of a second since boot, as the 20th.
	fields := strings.Fields(string(stat[strings.LastIndexByte(string(stat), ')')+1:]))
	boot, _ := os.ReadFile("/proc/stat")
	_, after, _ := strings.Cut(string(boot), "\nbtime ")
	line, _, _ := strings.Cut(after, "\n")
	btime, err := strconv.ParseInt(line, 10, 64)
	if len(fields) < 20 || fields[0] == "Z" || err != nil {
		return time.Time{}, false
	}
	ticks, _ := strconv.ParseInt(fields[19], 10, 64)
	return time.Unix(btime, 0).Add(time.Duration(ticks) * 10 * time.Millisecond), true
}

func (linuxStub) DetectSystemProxyPort() int              { return 0 }
func (linuxStub) DetectSystemProxies() []OSProxyCandidate { return nil }
func (linuxStub) DetectLocalProxyAppName(int) string      { return "" }
func (linuxStub) IsKernelWFPActive() bool                 { return false }
func (linuxStub) DetectTunInterface() (string, bool)      { return "", false }
func (linuxStub) KernelLockMode() string                  { return "" }
func (linuxStub) FindRealClaudeCLI(string) string         { return "" }
func (linuxStub) FindClaudeDesktopApp() string            { return "" }
func (linuxStub) IsClaudeDesktopRunning() bool            { return false }
func (linuxStub) IsClaudeDesktopUnprotected() bool        { return false }
func (linuxStub) InspectClaudeDesktop(string, int, string) ClaudeDesktopRunState {
	return ClaudeDesktopRunState{}
}
func (linuxStub) TerminateClaudeDesktop() bool                                         { return false }
func (linuxStub) IDEWrapperPath() string                                               { return "" }
func (linuxStub) InstallCLIShim(string) error                                          { return nil }
func (linuxStub) UninstallCLIShim() error                                              { return nil }
func (linuxStub) SetAutoStart(bool, string) error                                      { return nil }
func (linuxStub) IsAutoStartEnabled() bool                                             { return false }
func (linuxStub) EnableKernelFirewall([]string, int) bool                              { return false }
func (linuxStub) DisableKernelFirewall()                                               {}
func (linuxStub) FreezeClaudeDesktop() bool                                            { return false }
func (linuxStub) ThawClaudeDesktop() bool                                              { return false }
func (linuxStub) ExecProtectedClaudeCLI(string, []string, int, string, bool, bool) int { return 0 }
func (linuxStub) LaunchClaudeDesktopSafe(string, int, string, string, bool) error      { return nil }
func (linuxStub) RestartClaudeDesktopSafe(string, int, string, string, bool) error     { return nil }
func (linuxStub) WatchNetworkChanges(context.Context, chan<- struct{})                 {}
func (linuxStub) TestDirectLeakBlocked(context.Context, int) (core.LeakCheck, string) {
	return core.LeakCheck(0), ""
}
func (linuxStub) TestIPv6LeakBlocked(context.Context) (core.LeakCheck, string) {
	return core.LeakCheck(0), ""
}
func (linuxStub) ElevationAvailable() bool                     { return false }
func (linuxStub) StartElevatedFirewall(string, []string) error { return nil }
func (linuxStub) IsKernelAutoTaskInstalled() bool              { return false }
func (linuxStub) SetKernelAutoTask(bool) error                 { return nil }

func RunWFPHolder([]string) int                    { return 1 }
func RunWFPDaemon([]string) int                    { return 1 }
func RunWFPDaemonIfRequested([]string) (int, bool) { return 0, false }
