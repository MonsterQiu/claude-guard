// Dev-only stand-in for the platform adapter, so the UI can be tested and its
// previews rendered on Linux, which Furci does not support. It is never
// built into the app: scripts/dev/linux.sh overlays it for its own runs, and the
// "_" directory keeps it out of ./... patterns.

//go:build linux

package platform

import (
	"context"

	"furci/internal/core"
)

type linuxStub struct{}

func newPlatformAdapter() Adapter { return linuxStub{} }

func LaunchIsolatedClaudeDesktop(appPath, userDataDir, proxyURL, effectiveTZ string, localeAlign bool) error {
	return nil
}
func execPassthrough(realClaude string, args []string) int { return 0 }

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
