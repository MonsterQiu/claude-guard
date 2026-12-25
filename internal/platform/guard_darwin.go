//go:build darwin

package platform

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"furci/internal/core"
)

func darwinSeatbeltProfilePath() string {
	return filepath.Join(core.HomeDir(), "claude.sb")
}

func escapeSBPLString(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

func buildMacSandboxProfile(proxyPort int, blockedLocalPorts []int) string {
	var sb strings.Builder
	sb.WriteString("(version 1)\n")
	sb.WriteString("(allow default)\n")

	rawHome := filepath.Clean(core.HomeDir())
	canonHome := rawHome
	if resolved, err := filepath.EvalSymlinks(rawHome); err == nil && strings.TrimSpace(resolved) != "" {
		canonHome = filepath.Clean(resolved)
	}
	if canonHome != "" && canonHome != "." {
		fmt.Fprintf(&sb, "(deny file-write* (subpath \"%s\"))\n", escapeSBPLString(canonHome))
	}
	if rawHome != "" && rawHome != "." && rawHome != canonHome {
		fmt.Fprintf(&sb, "(deny file-write* (subpath \"%s\"))\n", escapeSBPLString(rawHome))
	}

	// Block background NSURLSession daemon lookup so sandboxed children cannot hand off requests out-of-band.
	sb.WriteString("(deny mach-lookup (global-name \"com.apple.nsurlsessiond\"))\n")

	// Deny all outbound network by default, then permit Unix sockets and loopback except
	// underlying system proxy ports (e.g. Shadowrocket/Clash :7890) so sandboxed children
	// cannot bypass Furci's loopback gateway while local dev servers/databases stay reachable.
	// Note: macOS Seatbelt evaluates rules last-match-wins, and `(deny network-outbound)` without
	// a remote-ip predicate allows subsequent port-specific `(deny network-outbound (remote ip "localhost:<sp>"))`
	// rules after `(allow network-outbound (remote ip "localhost:*"))` to deny only `<sp>`.
	sb.WriteString("(deny network-outbound)\n")
	sb.WriteString("(allow network-outbound (remote unix-socket))\n")
	sb.WriteString("(allow network-outbound (remote ip \"localhost:*\"))\n")
	sb.WriteString("(allow network-inbound (local ip \"localhost:*\"))\n")
	sb.WriteString("(allow network-bind (local ip \"localhost:*\"))\n")

	seen := make(map[int]bool)
	ports := make([]int, 0, len(blockedLocalPorts))
	for _, sp := range blockedLocalPorts {
		if sp <= 0 || sp > 65535 || sp == proxyPort || seen[sp] {
			continue
		}
		seen[sp] = true
		ports = append(ports, sp)
	}
	sort.Ints(ports)
	for _, sp := range ports {
		fmt.Fprintf(&sb, "(deny network-outbound (remote ip \"localhost:%d\"))\n", sp)
	}
	return sb.String()
}

func writeMacSandboxProfile(proxyPort int, blockedLocalPorts []int) (string, error) {
	home := core.HomeDir()
	if err := os.MkdirAll(home, 0o700); err != nil {
		return "", err
	}
	_ = os.Chmod(home, 0o700)
	profile := buildMacSandboxProfile(proxyPort, blockedLocalPorts)
	path := darwinSeatbeltProfilePath()
	if err := core.WriteFileAtomic(path, []byte(profile), 0o600); err != nil {
		return "", err
	}
	return path, nil
}

func (d *darwinAdapter) detectBlockedLocalProxyPorts(proxyPort int) []int {
	var ports []int
	seen := make(map[int]bool)
	add := func(p int) {
		if p <= 0 || p > 65535 || p == proxyPort || core.IsGuardRelayPort(p) || seen[p] {
			return
		}
		seen[p] = true
		ports = append(ports, p)
	}
	add(d.DetectSystemProxyPort())
	for _, cand := range d.DetectSystemProxies() {
		if cand.IsLoopback() {
			add(cand.Port)
		}
	}
	sort.Ints(ports)
	return ports
}

const darwinSeatbeltProfile = `(version 1)
(allow default)
(deny mach-lookup (global-name "com.apple.nsurlsessiond"))
(deny network-outbound)
(allow network-outbound (remote unix-socket))
(allow network-outbound (remote ip "localhost:*"))
(allow network-inbound (local ip "localhost:*"))
(allow network-bind (local ip "localhost:*"))
`

const (
	darwinLaunchAgentLabel  = "com.furci.desktop"
	darwinCanonicalAppExe   = "/Applications/Furci.app/Contents/MacOS/Furci"
	systemProxyPrefs        = "/Library/Preferences/SystemConfiguration/preferences.plist"
	darwinTunCacheTTL       = 2 * time.Second
	darwinRouteFlushDelay   = 80 * time.Millisecond
	darwinScutilPollBackoff = 3 * time.Second
)

var _ desktopGapAdapter = (*darwinAdapter)(nil)

type darwinAdapter struct {
	// The verdict of IsClaudeDesktopUnprotected for the main Claude
	// processes it last saw: their command lines cannot change, so ps runs
	// again only once Claude has restarted.
	mu         sync.Mutex
	unprotFor  string
	unprotIs   bool
	duetRunFor string
	duetRunIs  bool
	pac        pacAnswers
	// pidPattern overrides `/Claude\.app/Contents/` in tests so real SIGSTOP /
	// SIGCONT crash-recovery drills never touch a user's running Claude.app.
	pidPattern string
	// duetPIDPattern overrides `/Claude Duet.app/Contents/` in tests so real SIGSTOP /
	// SIGCONT drills never touch a user's running Claude Duet.app.
	duetPIDPattern string

	tunMu        sync.Mutex
	tunCheckedAt time.Time
	tunIface     string
	tunActive    bool

	// Optional test seams (nil/zero in production).
	psOutputFn       func() (string, error)
	duetAppPathFn    func() string
	openCmdFn        func(args []string) ([]byte, error)
	runningCheckFn   func() bool
	killPIDsFn       func(pids []int)
	launchWaitBudget time.Duration
}

func newPlatformAdapter() Adapter {
	return &darwinAdapter{}
}

func (d *darwinAdapter) KernelLockMode() string {
	return "macOS Seatbelt 内核级防直连（终端 claude）+ 路由断连急停"
}

// DetectSystemProxies parses all enabled HTTP, HTTPS, and SOCKS system proxy entries
// from `scutil --proxy`, preserving non-loopback corporate/LAN hosts and ordering
// HTTP/HTTPS before SOCKS5.
func (d *darwinAdapter) DetectSystemProxies() []OSProxyCandidate {
	out, err := exec.Command("/usr/sbin/scutil", "--proxy").Output()
	if err != nil {
		return nil
	}
	return parseDarwinScutilProxies(string(out))
}

// DesktopGapCovered implements desktopGapAdapter.
func (d *darwinAdapter) DesktopGapCovered() bool {
	if _, tun := d.DetectTunInterface(); tun {
		return true
	}
	out, _ := exec.Command("/usr/sbin/scutil", "--proxy").Output()
	return darwinProxiesCoverHTTPS(string(out))
}

func (d *darwinAdapter) DetectSystemProxyPort() int {
	return firstLoopbackProxyPort(d.DetectSystemProxies())
}

// DetectLocalProxyAppName identifies the running local proxy client via root-safe
// kern.proc.all sysctl (avoiding lsof, which cannot inspect root-owned helper daemons).
func (d *darwinAdapter) DetectLocalProxyAppName(port int) string {
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return ""
	}
	self := os.Getpid()
	names := make([]string, 0, len(procs))
	for i := range procs {
		p := &procs[i].Proc
		if int(p.P_pid) == self {
			continue
		}
		if comm := unix.ByteSliceToString(p.P_comm[:]); comm != "" {
			names = append(names, comm)
		}
	}
	return matchProxyAppNameFromProcessNames(names, port)
}

func (d *darwinAdapter) invalidateTunCache() {
	d.tunMu.Lock()
	d.tunCheckedAt = time.Time{}
	d.tunMu.Unlock()
}

func (d *darwinAdapter) DetectTunInterface() (string, bool) {
	d.tunMu.Lock()
	if !d.tunCheckedAt.IsZero() && time.Since(d.tunCheckedAt) < darwinTunCacheTTL {
		iface, active := d.tunIface, d.tunActive
		d.tunMu.Unlock()
		return iface, active
	}
	d.tunMu.Unlock()

	iface, active := detectDarwinTunInterfaceUncached()
	d.tunMu.Lock()
	d.tunIface = iface
	d.tunActive = active
	d.tunCheckedAt = time.Now()
	d.tunMu.Unlock()
	return iface, active
}

func detectDarwinTunInterfaceUncached() (string, bool) {
	out, err := exec.Command("/sbin/route", "-n", "get", "1.1.1.1").Output()
	if err != nil {
		return "", false
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "interface:") {
			iface := strings.TrimSpace(strings.TrimPrefix(line, "interface:"))
			if !strings.HasPrefix(iface, "utun") {
				return iface, false
			}
			if isDarwinNonProxyVPNIface(iface, interfaceIPs(iface)) {
				return iface, false
			}
			return iface, true
		}
	}
	return "", false
}

func interfaceIPs(ifaceName string) []net.IP {
	ifi, err := net.InterfaceByName(ifaceName)
	if err != nil {
		return nil
	}
	addrs, err := ifi.Addrs()
	if err != nil {
		return nil
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		switch v := a.(type) {
		case *net.IPNet:
			if v.IP != nil {
				ips = append(ips, v.IP)
			}
		case *net.IPAddr:
			if v.IP != nil {
				ips = append(ips, v.IP)
			}
		}
	}
	return ips
}

func parseSemverParts(versionDir string) ([3]int, bool) {
	v := strings.TrimPrefix(strings.TrimSpace(versionDir), "v")
	if v == "" {
		return [3]int{}, false
	}
	if cut, _, found := strings.Cut(v, "-"); found {
		v = cut
	}
	parts := strings.Split(v, ".")
	if len(parts) == 0 {
		return [3]int{}, false
	}
	var out [3]int
	for i := 0; i < len(parts) && i < 3; i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return [3]int{}, false
		}
		out[i] = n
	}
	return out, true
}

// sortedVersionedClaudePaths returns glob matches ordered newest version first (descending semver).
func sortedVersionedClaudePaths(globPattern string, versionSegmentFromEnd int) []string {
	matches, err := filepath.Glob(globPattern)
	if err != nil || len(matches) == 0 {
		return nil
	}
	extractVer := func(p string) string {
		cur := p
		for i := 0; i < versionSegmentFromEnd; i++ {
			cur = filepath.Dir(cur)
		}
		return filepath.Base(cur)
	}
	sort.Slice(matches, func(i, j int) bool {
		vi, oki := parseSemverParts(extractVer(matches[i]))
		vj, okj := parseSemverParts(extractVer(matches[j]))
		if oki && okj {
			for k := 0; k < 3; k++ {
				if vi[k] != vj[k] {
					return vi[k] > vj[k]
				}
			}
		} else if oki != okj {
			return oki
		}
		return matches[i] > matches[j]
	})
	return matches
}

func darwinClaudeCLICandidates(pathEnv, home, shimDir string) []string {
	shimReal, _ := filepath.EvalSymlinks(shimDir)
	var candidates []string
	for _, dir := range filepath.SplitList(pathEnv) {
		if dir == "" {
			continue
		}
		if r, err := filepath.EvalSymlinks(dir); err == nil && shimReal != "" && r == shimReal {
			continue
		}
		if shimDir != "" && filepath.Clean(dir) == filepath.Clean(shimDir) {
			continue
		}
		candidates = append(candidates, filepath.Join(dir, "claude"))
	}
	if home != "" {
		candidates = append(candidates, filepath.Join(home, ".local", "bin", "claude"))
	}
	candidates = append(candidates,
		"/opt/homebrew/bin/claude",
		"/usr/local/bin/claude",
	)
	if home != "" {
		candidates = append(candidates,
			filepath.Join(home, ".npm-global", "bin", "claude"),
			filepath.Join(home, ".bun", "bin", "claude"),
			filepath.Join(home, "Library", "pnpm", "claude"),
			filepath.Join(home, ".volta", "bin", "claude"),
			filepath.Join(home, ".asdf", "shims", "claude"),
			filepath.Join(home, ".local", "share", "mise", "shims", "claude"),
		)
		// ~/.nvm/versions/node/<ver>/bin/claude -> version dir is 2 parents above claude
		candidates = append(candidates, sortedVersionedClaudePaths(
			filepath.Join(home, ".nvm", "versions", "node", "*", "bin", "claude"), 2)...)
		// ~/.local/share/fnm/node-versions/<ver>/installation/bin/claude -> version dir is 3 parents above claude
		candidates = append(candidates, sortedVersionedClaudePaths(
			filepath.Join(home, ".local", "share", "fnm", "node-versions", "*", "installation", "bin", "claude"), 3)...)
	}
	return candidates
}

func (d *darwinAdapter) FindRealClaudeCLI(shimDir string) string {
	home, _ := os.UserHomeDir()
	candidates := darwinClaudeCLICandidates(os.Getenv("PATH"), home, shimDir)

	shimClaude := filepath.Join(shimDir, "claude")
	shimClaudeReal, _ := filepath.EvalSymlinks(shimClaude)

	for _, c := range candidates {
		info, err := os.Stat(c)
		if err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
			continue
		}
		realC, err := filepath.EvalSymlinks(c)
		if err == nil && shimClaudeReal != "" && realC == shimClaudeReal {
			continue
		}
		if filepath.Clean(c) == filepath.Clean(shimClaude) {
			continue
		}
		return c
	}
	return ""
}

func (d *darwinAdapter) FindClaudeDesktopApp() string {
	home, _ := os.UserHomeDir()
	for _, p := range []string{
		"/Applications/Claude.app",
		filepath.Join(home, "Applications", "Claude.app"),
	} {
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			return p
		}
	}
	return ""
}

func (d *darwinAdapter) FindClaudeDuetApp() string {
	if d.duetAppPathFn != nil {
		return d.duetAppPathFn()
	}
	candidates := []string{"/Applications/Claude Duet.app"}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, "Applications", "Claude Duet.app"))
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			return p
		}
	}
	return ""
}

func (d *darwinAdapter) duetCandidatePIDs() (pids []int, ok bool) {
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, false
	}
	self := os.Getpid()
	for i := range procs {
		p := &procs[i].Proc
		if int(p.P_pid) == self {
			continue
		}
		comm := unix.ByteSliceToString(p.P_comm[:])
		if comm == "Aibo" || strings.HasPrefix(comm, "Aibo") || strings.HasPrefix(comm, "Claude Duet") {
			pids = append(pids, int(p.P_pid))
		}
	}
	sort.Ints(pids)
	return pids, true
}

func (d *darwinAdapter) IsClaudeDuetRunning() bool {
	if d.psOutputFn != nil || d.duetPIDPattern != "" {
		return len(d.claudeDuetPIDs()) > 0
	}
	pids, ok := d.duetCandidatePIDs()
	if !ok {
		return len(d.claudeDuetPIDs()) > 0
	}
	if len(pids) == 0 {
		return false
	}
	key := fmt.Sprint(pids)
	d.mu.Lock()
	cached, hit := d.duetRunIs, d.duetRunFor == key
	d.mu.Unlock()
	if hit {
		return cached
	}
	matched, scanned := d.claudeDuetPIDsRaw()
	running := len(matched) > 0
	if scanned {
		d.mu.Lock()
		d.duetRunFor, d.duetRunIs = key, running
		d.mu.Unlock()
	}
	return running
}

// IsClaudeDesktopRunning queries kern.proc.all via sysctl instead of spawning pgrep,
// so 2-second watchdog checks cost zero subprocesses.
func (d *darwinAdapter) IsClaudeDesktopRunning() bool {
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return len(d.claudeDesktopPIDs()) > 0
	}
	self := os.Getpid()
	for i := range procs {
		p := &procs[i].Proc
		if int(p.P_pid) == self {
			continue
		}
		if comm := unix.ByteSliceToString(p.P_comm[:]); comm == "Claude" || strings.HasPrefix(comm, "Claude Helper") {
			return true
		}
	}
	return false
}

// claudeMainPIDs lists the main Claude.app processes, not their helpers, from
// the kernel's process table, without a subprocess; ok is false when the
// table cannot be read.
func (d *darwinAdapter) claudeMainPIDs() (pids []int, ok bool) {
	procs, err := unix.SysctlKinfoProcSlice("kern.proc.all")
	if err != nil {
		return nil, false
	}
	self := os.Getpid()
	for i := range procs {
		p := &procs[i].Proc
		if int(p.P_pid) != self && unix.ByteSliceToString(p.P_comm[:]) == "Claude" {
			pids = append(pids, int(p.P_pid))
		}
	}
	sort.Ints(pids)
	return pids, true
}

// IsClaudeDesktopUnprotected reports whether the main Claude.app browser process was launched
// directly (e.g. from Dock/Spotlight) without Furci's --proxy-server protection flag.
// The watchdog asks every 2 seconds while Claude runs; the answer is reused
// until the set of main Claude processes changes.
func (d *darwinAdapter) IsClaudeDesktopUnprotected() bool {
	pids, ok := d.claudeMainPIDs()
	if ok && len(pids) == 0 {
		return false
	}
	key := fmt.Sprint(pids)
	if ok {
		d.mu.Lock()
		cached, hit := d.unprotIs, d.unprotFor == key
		d.mu.Unlock()
		if hit {
			return cached
		}
	}
	unprotected, scanned := d.scanUnprotected()
	if ok && scanned {
		d.mu.Lock()
		d.unprotFor, d.unprotIs = key, unprotected
		d.mu.Unlock()
	}
	return unprotected
}

// scanUnprotected reads every Claude.app command line with ps (including ppid so protected
// Claude Desktop descendants such as ELECTRON_RUN_AS_NODE=1 workers are exempted);
// scanned is false when ps failed.
func (d *darwinAdapter) scanUnprotected() (unprotected, scanned bool) {
	var raw string
	if d.psOutputFn != nil {
		out, err := d.psOutputFn()
		if err != nil {
			return false, false
		}
		raw = out
	} else {
		out, err := exec.Command("/bin/ps", "-ax", "-o", "pid=,ppid=,command=").Output()
		if err != nil {
			return false, false
		}
		raw = string(out)
	}
	st := parseDarwinClaudeRunState(raw, os.Getpid(), []string{"/Claude.app/Contents/MacOS/Claude"}, 0, "")
	return st.Unprotected, true
}

func isDarwinClaudeAppExecutable(cmdStr string) bool {
	const marker = "/Claude.app/Contents/"
	if !strings.HasPrefix(cmdStr, "/") {
		return false
	}
	idx := strings.Index(cmdStr, marker)
	if idx < 0 {
		return false
	}
	prefix := cmdStr[:idx]
	if strings.HasSuffix(prefix, " ") || strings.HasSuffix(prefix, "\t") ||
		strings.Contains(prefix, " /") || strings.Contains(prefix, " -") ||
		strings.ContainsAny(prefix, `"'`+";|") {
		return false
	}
	after := cmdStr[idx+len(marker):]
	return strings.HasPrefix(after, "MacOS/") ||
		strings.HasPrefix(after, "Frameworks/") ||
		strings.HasPrefix(after, "Helpers/")
}

func parseDarwinClaudeDesktopPIDs(psOutput string, selfPID int, customPattern string) []int {
	var customRe *regexp.Regexp
	if customPattern != "" {
		var err error
		customRe, err = regexp.Compile(customPattern)
		if err != nil {
			return nil
		}
	}
	var pids []int
	for _, rawLine := range strings.Split(psOutput, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid <= 1 || pid == selfPID {
			continue
		}
		cmdStr := strings.TrimSpace(line[len(fields[0]):])
		if customRe != nil {
			if customRe.MatchString(cmdStr) {
				pids = append(pids, pid)
			}
			continue
		}
		if isDarwinClaudeAppExecutable(cmdStr) {
			pids = append(pids, pid)
		}
	}
	return pids
}

func (d *darwinAdapter) TerminateClaudeDesktop() bool {
	pids := d.claudeDesktopPIDs()
	if len(pids) == 0 {
		return false
	}
	exited := d.terminatePIDsAndWait(pids)
	if rem := d.claudeDesktopPIDs(); len(rem) > 0 {
		exited = d.terminatePIDsAndWait(rem) && len(d.claudeDesktopPIDs()) == 0
	}
	return exited
}

func (d *darwinAdapter) TerminateMainClaudeDesktop(appPath string, proxyPort int, proxyURL string) bool {
	if strings.TrimSpace(appPath) == "" {
		appPath = d.FindClaudeDesktopApp()
	}
	st := d.inspectClaudeDesktopState(appPath, proxyPort, proxyURL)
	targets := st.MainTreePIDs
	if len(targets) == 0 {
		targets = st.MainPIDs
	}
	if len(targets) == 0 {
		return false
	}
	exited := d.terminatePIDsAndWait(targets)
	post := d.inspectClaudeDesktopState(appPath, proxyPort, proxyURL)
	return exited && !post.MainRunning
}

func (d *darwinAdapter) claudeDesktopPIDs() []int {
	var raw string
	if d.psOutputFn != nil {
		out, err := d.psOutputFn()
		if err != nil {
			return nil
		}
		raw = out
	} else {
		out, err := exec.Command("/bin/ps", "-ax", "-o", "pid=,command=").Output()
		if err != nil {
			return nil
		}
		raw = string(out)
	}
	return parseDarwinClaudeDesktopPIDs(raw, os.Getpid(), d.pidPattern)
}

func (d *darwinAdapter) FreezeClaudeDesktop() bool {
	var pids []int
	if d.pidPattern != "" {
		pids = d.claudeDesktopPIDs()
	} else {
		st := d.inspectClaudeDesktopState(d.FindClaudeDesktopApp(), 0, "")
		bundlePIDs := d.claudeDesktopPIDs()
		if st.IsolatedRunning {
			// Preserve isolated (--user-data-dir) profile instances running on independent relays,
			// AND restrict SIGSTOP to /Claude.app/Contents/ bundle executables/helpers (matching
			// ThawClaudeDesktop) so external MCP servers / child tools are never stranded in SIGSTOP.
			bundleSet := make(map[int]bool, len(bundlePIDs))
			for _, pid := range bundlePIDs {
				bundleSet[pid] = true
			}
			tree := st.MainTreePIDs
			if len(tree) == 0 {
				tree = st.MainPIDs
			}
			for _, pid := range tree {
				if bundleSet[pid] {
					pids = append(pids, pid)
				}
			}
		} else {
			pids = bundlePIDs
		}
	}
	if len(pids) == 0 {
		return false
	}
	frozeAny := false
	for _, pid := range pids {
		if syscall.Kill(pid, syscall.SIGSTOP) == nil {
			frozeAny = true
		}
	}
	return frozeAny
}

func (d *darwinAdapter) ThawClaudeDesktop() bool {
	pids := d.claudeDesktopPIDs()
	thawedAny := false
	for _, pid := range pids {
		if syscall.Kill(pid, syscall.SIGCONT) == nil {
			thawedAny = true
		}
	}
	return thawedAny
}

func isDarwinClaudeDuetExecutable(cmdStr string) bool {
	const (
		mainMarker    = "/Claude Duet.app/Contents/MacOS/Aibo"
		helpersMarker = "/Claude Duet.app/Contents/Helpers/"
	)
	if isDarwinBundleExecutableMatch(cmdStr, mainMarker) {
		idx := strings.Index(cmdStr, mainMarker)
		after := cmdStr[idx+len(mainMarker):]
		return after == "" || after[0] == ' ' || after[0] == '\t'
	}
	if isDarwinBundleExecutableMatch(cmdStr, helpersMarker) {
		idx := strings.Index(cmdStr, helpersMarker)
		after := cmdStr[idx+len(helpersMarker):]
		return after != "" && after[0] != ' ' && after[0] != '\t'
	}
	return false
}

func parseDarwinClaudeDuetPIDs(psOutput string, selfPID int, overridePattern string) []int {
	var customRe *regexp.Regexp
	if overridePattern != "" {
		var err error
		customRe, err = regexp.Compile(overridePattern)
		if err != nil {
			return nil
		}
	}
	var pids []int
	for _, rawLine := range strings.Split(psOutput, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid <= 1 || pid == selfPID {
			continue
		}
		cmdStr := strings.TrimSpace(line[len(fields[0]):])
		if customRe != nil {
			if customRe.MatchString(cmdStr) {
				pids = append(pids, pid)
			}
			continue
		}
		if isDarwinClaudeDuetExecutable(cmdStr) {
			pids = append(pids, pid)
		}
	}
	return pids
}

func (d *darwinAdapter) claudeDuetPIDsRaw() ([]int, bool) {
	var raw string
	if d.psOutputFn != nil {
		out, err := d.psOutputFn()
		if err != nil {
			return nil, false
		}
		raw = out
	} else {
		out, err := exec.Command("/bin/ps", "-ax", "-o", "pid=,command=").Output()
		if err != nil {
			return nil, false
		}
		raw = string(out)
	}
	return parseDarwinClaudeDuetPIDs(raw, os.Getpid(), d.duetPIDPattern), true
}

func (d *darwinAdapter) claudeDuetPIDs() []int {
	pids, _ := d.claudeDuetPIDsRaw()
	return pids
}

func (d *darwinAdapter) FreezeClaudeDuet() bool {
	pids := d.claudeDuetPIDs()
	if len(pids) == 0 {
		return false
	}
	selfPID := os.Getpid()
	frozeAny := false
	for _, pid := range pids {
		if pid <= 1 || pid == selfPID {
			continue
		}
		if syscall.Kill(pid, syscall.SIGSTOP) == nil {
			frozeAny = true
		}
	}
	return frozeAny
}

func (d *darwinAdapter) ThawClaudeDuet() bool {
	pids := d.claudeDuetPIDs()
	if len(pids) == 0 {
		return false
	}
	selfPID := os.Getpid()
	thawedAny := false
	for _, pid := range pids {
		if pid <= 1 || pid == selfPID {
			continue
		}
		if syscall.Kill(pid, syscall.SIGCONT) == nil {
			thawedAny = true
		}
	}
	return thawedAny
}

func (d *darwinAdapter) EnableKernelFirewall(_ []string, _ int) bool {
	return true
}

func (d *darwinAdapter) DisableKernelFirewall() {}

// ElevationAvailable is false: the Seatbelt sandbox needs no administrator rights.
func (d *darwinAdapter) ElevationAvailable() bool { return false }

func (d *darwinAdapter) StartElevatedFirewall(string, []string) error {
	return errors.New("macOS 不需要管理员权限")
}

func (d *darwinAdapter) IsKernelAutoTaskInstalled() bool { return false }

func (d *darwinAdapter) SetKernelAutoTask(bool) error { return nil }

// IsKernelWFPActive reports false on macOS (macOS uses Seatbelt sandbox enforcement).
func (d *darwinAdapter) IsKernelWFPActive() bool { return false }

// RunWFPHolder is Windows' elevated filter helper; macOS has none.
func RunWFPHolder([]string) int { return 1 }

// RunWFPDaemon is Windows' logon WFP background helper; macOS has none.
func RunWFPDaemon([]string) int { return 1 }

// RunWFPDaemonIfRequested dispatches __wfp-daemon on Windows; no-op on macOS.
func RunWFPDaemonIfRequested([]string) (int, bool) { return 0, false }

func (d *darwinAdapter) IDEWrapperPath() string {
	return filepath.Join(core.BinDir(), "claude-ide-wrapper")
}

func shellSingleQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func (d *darwinAdapter) InstallCLIShim(selfExe string) error {
	homeDir := core.HomeDir()
	if err := os.MkdirAll(homeDir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(homeDir, 0o700)

	binDir := core.BinDir()
	if err := os.MkdirAll(binDir, 0o700); err != nil {
		return err
	}
	_ = os.Chmod(binDir, 0o700)

	coreBin := filepath.Join(binDir, "furci-core")
	if selfExe != "" {
		selfReal, _ := filepath.EvalSymlinks(selfExe)
		coreReal, _ := filepath.EvalSymlinks(coreBin)
		if selfReal != "" && selfReal != coreReal {
			if err := copyExecutable(selfReal, coreBin); err != nil {
				return err
			}
		}
	}

	shimPath := filepath.Join(binDir, "claude")
	shimScript := fmt.Sprintf("#!/bin/zsh\nexec %s __shim \"$@\"\n", shellSingleQuote(coreBin))
	if err := writeExecutableAtomically(binDir, shimPath, "claude", shimScript); err != nil {
		return err
	}

	ideWrapper := d.IDEWrapperPath()
	wrapScript := fmt.Sprintf("#!/bin/zsh\nexec %s __wrap \"$@\"\n", shellSingleQuote(coreBin))
	if err := writeExecutableAtomically(binDir, ideWrapper, "claude-ide-wrapper", wrapScript); err != nil {
		return err
	}

	if err := EnsureDarwinSandboxSSHShims(coreBin); err != nil {
		return err
	}

	if os.Getenv("FURCI_SKIP_RC") == "1" {
		return nil
	}

	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}

	for _, rc := range []string{filepath.Join(home, ".zshrc"), filepath.Join(home, ".bash_profile")} {
		if strings.HasSuffix(rc, ".bash_profile") {
			if _, err := os.Stat(rc); err != nil {
				continue
			}
		}
		mode := os.FileMode(0o644)
		if st, statErr := os.Stat(rc); statErr == nil {
			mode = st.Mode().Perm()
		}
		existing, _ := os.ReadFile(rc)
		if updated, changed := upsertFurciRCBlock(string(existing)); changed {
			_ = core.WriteFileAtomic(rc, []byte(updated), mode)
		}
	}
	return nil
}

const (
	furciRCStartMarker = "# >>> furci >>>"
	furciRCEndMarker   = "# <<< furci <<<"
	furciRCPathLine    = `export PATH="${FURCI_SANDBOX_BIN:+$FURCI_SANDBOX_BIN:}$HOME/.furci/bin:$PATH"`
)

// upsertFurciRCBlock appends the Furci PATH block when absent, or safely upgrades an
// existing bounded `# >>> furci >>>` .. `# <<< furci <<<` block that lacks FURCI_SANDBOX_BIN.
// Unclosed start markers are left untouched to avoid corrupting user shell rc files.
func upsertFurciRCBlock(content string) (string, bool) {
	if !strings.Contains(content, furciRCStartMarker) {
		block := fmt.Sprintf("\n%s\n%s\n%s\n", furciRCStartMarker, furciRCPathLine, furciRCEndMarker)
		return content + block, true
	}
	if !strings.Contains(content, furciRCEndMarker) {
		return content, false
	}
	lines := strings.Split(content, "\n")
	out := make([]string, 0, len(lines))
	changed := false
	for i := 0; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == furciRCStartMarker {
			endIdx := -1
			for j := i + 1; j < len(lines); j++ {
				tj := strings.TrimSpace(lines[j])
				if tj == furciRCEndMarker {
					endIdx = j
					break
				}
				if tj == furciRCStartMarker {
					break
				}
			}
			if endIdx >= 0 {
				blockBody := strings.Join(lines[i+1:endIdx], "\n")
				if strings.Contains(blockBody, "FURCI_SANDBOX_BIN") {
					out = append(out, lines[i:endIdx+1]...)
				} else {
					out = append(out, furciRCStartMarker, furciRCPathLine, furciRCEndMarker)
					changed = true
				}
				i = endIdx
				continue
			}
		}
		out = append(out, lines[i])
	}
	if !changed {
		return content, false
	}
	return strings.Join(out, "\n"), true
}

// stripFurciRCBlock removes only bounded `# >>> furci >>>` .. `# <<< furci <<<` blocks.
// If a start marker is unclosed (missing matching end marker), the file is left untouched
// so UninstallCLIShim can never truncate the rest of a user's shell rc file.
func stripFurciRCBlock(content string) (string, bool) {
	const startMarker = "# >>> furci >>>"
	const endMarker = "# <<< furci <<<"
	if !strings.Contains(content, startMarker) || !strings.Contains(content, endMarker) {
		return content, false
	}
	lines := strings.Split(content, "\n")
	kept := make([]string, 0, len(lines))
	changed := false
	for i := 0; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) == startMarker {
			endIdx := -1
			for j := i + 1; j < len(lines); j++ {
				tj := strings.TrimSpace(lines[j])
				if tj == endMarker {
					endIdx = j
					break
				}
				if tj == startMarker {
					break
				}
			}
			if endIdx >= 0 {
				changed = true
				i = endIdx
				continue
			}
		}
		kept = append(kept, lines[i])
	}
	if !changed {
		return content, false
	}
	return strings.Join(kept, "\n"), true
}

func (d *darwinAdapter) UninstallCLIShim() error {
	_ = os.RemoveAll(SandboxBinDir())
	if os.Getenv("FURCI_SKIP_RC") == "1" {
		return nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}

	for _, rc := range []string{
		filepath.Join(home, ".zshrc"),
		filepath.Join(home, ".zprofile"),
		filepath.Join(home, ".bash_profile"),
	} {
		mode := os.FileMode(0o644)
		if st, statErr := os.Stat(rc); statErr == nil {
			mode = st.Mode().Perm()
		}
		data, err := os.ReadFile(rc)
		if err != nil {
			continue
		}
		if updated, changed := stripFurciRCBlock(string(data)); changed {
			_ = core.WriteFileAtomic(rc, []byte(updated), mode)
		}
	}
	return nil
}

func launchAgentPlistPath() string {
	home, _ := os.UserHomeDir()
	if home == "" {
		return ""
	}
	return filepath.Join(home, "Library", "LaunchAgents", darwinLaunchAgentLabel+".plist")
}

func isEphemeralDarwinExePath(exePath string) bool {
	return strings.Contains(exePath, "/AppTranslocation/") || strings.HasPrefix(exePath, "/Volumes/")
}

func resolveDarwinAutoStartExe(selfExe, canonicalAppExe string) (string, error) {
	exe := strings.TrimSpace(selfExe)
	if exe == "" {
		return "", fmt.Errorf("无法定位 Furci 可执行文件路径")
	}
	if isEphemeralDarwinExePath(exe) {
		if canonicalAppExe != "" {
			if info, err := os.Stat(canonicalAppExe); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
				return canonicalAppExe, nil
			}
		}
		return "", fmt.Errorf("当前应用运行于临时只读路径 (%s)，请先将 Furci.app 移入「应用程序」文件夹后再开启开机自启", exe)
	}
	return exe, nil
}

func renderDarwinLaunchAgentPlist(label, exePath string) (string, error) {
	var escLabel, escExe bytes.Buffer
	if err := xml.EscapeText(&escLabel, []byte(label)); err != nil {
		return "", err
	}
	if err := xml.EscapeText(&escExe, []byte(exePath)); err != nil {
		return "", err
	}
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>%s</string>
  <key>ProgramArguments</key>
  <array>
    <string>%s</string>
    <string>--tray-only</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>AbandonProcessGroup</key>
  <true/>
  <key>ProcessType</key>
  <string>Interactive</string>
</dict>
</plist>
`, escLabel.String(), escExe.String()), nil
}

func (d *darwinAdapter) SetAutoStart(enable bool, selfExe string) error {
	if os.Getenv("FURCI_SKIP_RC") == "1" {
		return nil
	}
	plistPath := launchAgentPlistPath()
	if plistPath == "" {
		return nil
	}
	if !enable {
		_ = os.Remove(plistPath)
		return nil
	}
	if selfExe == "" {
		selfExe, _ = os.Executable()
	}
	exePath, err := resolveDarwinAutoStartExe(selfExe, darwinCanonicalAppExe)
	if err != nil {
		return err
	}
	plist, err := renderDarwinLaunchAgentPlist(darwinLaunchAgentLabel, exePath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(plistPath), 0o755); err != nil {
		return err
	}
	return core.WriteFileAtomic(plistPath, []byte(plist), 0o644)
}

func (d *darwinAdapter) IsAutoStartEnabled() bool {
	if os.Getenv("FURCI_SKIP_RC") == "1" {
		return core.LoadConfig().AutoStart
	}
	p := launchAgentPlistPath()
	if p == "" {
		return false
	}
	_, err := os.Stat(p)
	return err == nil
}

func (d *darwinAdapter) ExecProtectedClaudeCLI(realClaude string, args []string, proxyPort int, effectiveTZ string, localeAlign bool, keepAliveProcess bool) int {
	return d.ExecProtectedClaudeCLIWithProto(realClaude, args, proxyPort, resolveLoopbackCLIProto(proxyPort), effectiveTZ, localeAlign, keepAliveProcess)
}

func isStdinTTY() bool {
	_, err := unix.IoctlGetTermios(int(os.Stdin.Fd()), unix.TIOCGETA)
	return err == nil
}

func shouldForwardDarwinChildSignal(sig os.Signal, stdinIsTTY bool) bool {
	// Only suppress forwarding SIGINT when stdin is a real TTY, where the kernel TTY
	// driver already delivers SIGINT to the entire foreground process group.
	// In non-TTY / IDE piped stdio mode, forward SIGINT explicitly to the child.
	if sig == syscall.SIGINT && stdinIsTTY {
		return false
	}
	return true
}

func darwinWaitExitCode(err error) int {
	if err == nil {
		return 0
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal())
		}
		return exitErr.ExitCode()
	}
	return 1
}

func (d *darwinAdapter) ExecProtectedClaudeCLIWithProto(realClaude string, args []string, proxyPort int, proto core.ProxyProtocol, effectiveTZ string, localeAlign bool, keepAliveProcess bool) int {
	coreBin := filepath.Join(core.BinDir(), "furci-core")
	if info, err := os.Stat(coreBin); err != nil || info.IsDir() || info.Mode()&0o111 == 0 {
		if exe, exeErr := os.Executable(); exeErr == nil && exe != "" {
			coreBin = exe
		}
	}
	if coreBin != "" {
		_ = EnsureDarwinSandboxSSHShims(coreBin)
	}
	blockedLocalPorts := d.detectBlockedLocalProxyPorts(proxyPort)
	profilePath, profileErr := writeMacSandboxProfile(proxyPort, blockedLocalPorts)
	var sbFlag, sbVal string
	if profileErr == nil && profilePath != "" {
		sbFlag, sbVal = "-f", profilePath
	} else {
		sbFlag, sbVal = "-p", buildMacSandboxProfile(proxyPort, blockedLocalPorts)
	}
	env := buildProtectedEnvWithProto(proxyPort, proto, effectiveTZ, localeAlign)
	if !keepAliveProcess {
		sbArgs := append([]string{"sandbox-exec", sbFlag, sbVal, realClaude}, args...)
		if err := syscall.Exec("/usr/bin/sandbox-exec", sbArgs, env); err != nil {
			fmt.Fprintf(os.Stderr, "⛔ [Furci] 启动内核防直连沙盒失败: %v\n", err)
			return 1
		}
		return 0
	}

	// Register signal handling BEFORE cmd.Start() so early SIGINT/SIGTERM cannot race.
	sigCh := make(chan os.Signal, 4)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGWINCH)
	defer signal.Stop(sigCh)

	cmdArgs := append([]string{sbFlag, sbVal, realClaude}, args...)
	cmd := exec.Command("/usr/bin/sandbox-exec", cmdArgs...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = env
	if err := cmd.Start(); err != nil {
		fmt.Fprintf(os.Stderr, "⛔ [Furci] 启动内核防直连沙盒失败: %v\n", err)
		return 1
	}

	stdinTTY := isStdinTTY()
	done := make(chan struct{})
	var sigWG sync.WaitGroup
	sigWG.Add(1)
	go func() {
		defer sigWG.Done()
		for {
			select {
			case sig := <-sigCh:
				if !shouldForwardDarwinChildSignal(sig, stdinTTY) {
					continue
				}
				if cmd.Process != nil {
					_ = cmd.Process.Signal(sig)
				}
			case <-done:
				return
			}
		}
	}()

	err := cmd.Wait()
	signal.Stop(sigCh)
	close(done)
	sigWG.Wait()
	return darwinWaitExitCode(err)
}

func execPassthrough(realClaude string, args []string) int {
	argv := append([]string{realClaude}, args...)
	if err := syscall.Exec(realClaude, argv, os.Environ()); err != nil {
		return 1
	}
	return 0
}

func darwinBundleMatchSubstrings(appPath string) []string {
	clean := filepath.Clean(strings.TrimSpace(appPath))
	var subs []string
	addBundle := func(bundlePath string) {
		if bundlePath == "" || bundlePath == "." {
			return
		}
		base := filepath.Base(bundlePath)
		if base == "Claude.app" {
			subs = append(subs, bundlePath+"/Contents/MacOS/Claude")
			return
		}
		if exeName, ok := strings.CutSuffix(base, ".app"); ok && exeName != "" {
			subs = append(subs, bundlePath+"/Contents/MacOS/"+exeName)
			return
		}
		subs = append(subs, bundlePath+"/Contents/MacOS/")
	}
	if clean != "" && clean != "." {
		addBundle(clean)
		if realPath, err := filepath.EvalSymlinks(clean); err == nil && realPath != "" && realPath != clean {
			addBundle(filepath.Clean(realPath))
		}
	}
	if len(subs) == 0 || filepath.Base(clean) == "Claude.app" {
		subs = append(subs, "/Claude.app/Contents/MacOS/Claude")
	}
	return subs
}

func (d *darwinAdapter) inspectClaudeDesktopState(appPath string, proxyPort int, proxyURL string) ClaudeDesktopRunState {
	var raw string
	if d.psOutputFn != nil {
		out, err := d.psOutputFn()
		if err != nil {
			return ClaudeDesktopRunState{}
		}
		raw = out
	} else {
		out, err := exec.Command("/bin/ps", "-ax", "-o", "pid=,ppid=,command=").Output()
		if err != nil {
			return ClaudeDesktopRunState{}
		}
		raw = string(out)
	}
	return parseDarwinClaudeRunState(raw, os.Getpid(), darwinBundleMatchSubstrings(appPath), proxyPort, proxyURL)
}

func (d *darwinAdapter) InspectClaudeDesktop(appPath string, proxyPort int, proxyURL string) ClaudeDesktopRunState {
	return d.inspectClaudeDesktopState(appPath, proxyPort, proxyURL)
}

func (d *darwinAdapter) terminatePIDsAndWait(pids []int) bool {
	if len(pids) == 0 {
		return true
	}
	if d.killPIDsFn != nil {
		d.killPIDsFn(pids)
		d.mu.Lock()
		d.unprotFor = ""
		d.mu.Unlock()
		return true
	}
	selfPID := os.Getpid()
	alivePIDs := func(targets []int) []int {
		var alive []int
		for _, pid := range targets {
			if pid <= 1 || pid == selfPID {
				continue
			}
			err := syscall.Kill(pid, 0)
			if err == nil || errors.Is(err, syscall.EPERM) {
				alive = append(alive, pid)
			}
		}
		return alive
	}
	remaining := make([]int, 0, len(pids))
	for _, pid := range pids {
		if pid > 1 && pid != selfPID {
			_ = syscall.Kill(pid, syscall.SIGTERM)
			remaining = append(remaining, pid)
		}
	}
	termDeadline := time.Now().Add(2500 * time.Millisecond)
	for len(remaining) > 0 && time.Now().Before(termDeadline) {
		remaining = alivePIDs(remaining)
		if len(remaining) == 0 {
			break
		}
		time.Sleep(60 * time.Millisecond)
	}
	remaining = alivePIDs(remaining)
	if len(remaining) > 0 {
		for _, pid := range remaining {
			_ = syscall.Kill(pid, syscall.SIGKILL)
		}
		killDeadline := time.Now().Add(1000 * time.Millisecond)
		for len(remaining) > 0 && time.Now().Before(killDeadline) {
			remaining = alivePIDs(remaining)
			if len(remaining) == 0 {
				break
			}
			time.Sleep(50 * time.Millisecond)
		}
		remaining = alivePIDs(remaining)
	}
	d.mu.Lock()
	d.unprotFor = ""
	d.mu.Unlock()
	return len(remaining) == 0
}

func (d *darwinAdapter) runOpen(args []string) ([]byte, error) {
	if d.openCmdFn != nil {
		return d.openCmdFn(args)
	}
	return exec.Command("/usr/bin/open", args...).CombinedOutput()
}

func (d *darwinAdapter) LaunchClaudeDesktopSafe(appPath string, proxyPort int, proxyURL string, effectiveTZ string, localeAlign bool) error {
	return d.launchClaudeDesktop(appPath, proxyPort, proxyURL, effectiveTZ, localeAlign, false)
}

func (d *darwinAdapter) RestartClaudeDesktopSafe(appPath string, proxyPort int, proxyURL string, effectiveTZ string, localeAlign bool) error {
	return d.launchClaudeDesktop(appPath, proxyPort, proxyURL, effectiveTZ, localeAlign, true)
}

func (d *darwinAdapter) launchClaudeDesktop(appPath string, proxyPort int, proxyURL string, effectiveTZ string, localeAlign bool, forceRestart bool) error {
	appPath = strings.TrimSpace(appPath)
	if appPath == "" {
		return fmt.Errorf("未找到 Claude 桌面客户端路径")
	}

	state := d.inspectClaudeDesktopState(appPath, proxyPort, proxyURL)
	if state.MainRunning && state.SameProxy && !forceRestart {
		if out, err := d.runOpen([]string{"-a", appPath}); err != nil {
			if msg := strings.TrimSpace(string(out)); msg != "" {
				return fmt.Errorf("激活 Claude 窗口失败: %w (%s)", err, msg)
			}
			return fmt.Errorf("激活 Claude 窗口失败: %w", err)
		}
		return nil
	}

	if state.MainRunning && (!state.SameProxy || forceRestart) {
		targets := state.MainTreePIDs
		if len(targets) == 0 {
			targets = state.MainPIDs
		}
		d.terminatePIDsAndWait(targets)
		state = d.inspectClaudeDesktopState(appPath, proxyPort, proxyURL)
		if state.MainRunning {
			return fmt.Errorf("无法关闭旧版或未受保护的 Claude 桌面客户端进程，已取消启动以防真实 IP 暴露")
		}
	}

	openArgs := darwinOpenClaudeArgs(appPath, proxyURL, "", effectiveTZ, localeAlign, state.IsolatedRunning)
	if out, err := d.runOpen(openArgs); err != nil {
		if msg := strings.TrimSpace(string(out)); msg != "" {
			return fmt.Errorf("启动 Claude 失败: %w (%s)", err, msg)
		}
		return fmt.Errorf("启动 Claude 失败: %w", err)
	}

	isRunning := func() bool {
		return d.inspectClaudeDesktopState(appPath, proxyPort, proxyURL).MainRunning
	}
	if d.runningCheckFn != nil {
		isRunning = d.runningCheckFn
	}

	waitBudget := d.launchWaitBudget
	if waitBudget <= 0 {
		waitBudget = 2500 * time.Millisecond
	}
	pollStep := 80 * time.Millisecond
	settleTarget := 200 * time.Millisecond
	if waitBudget < 300*time.Millisecond {
		pollStep = max(waitBudget/10, 5*time.Millisecond)
		settleTarget = max(waitBudget/3, 15*time.Millisecond)
	}

	deadline := time.Now().Add(waitBudget)
	started := false
	for time.Now().Before(deadline) {
		if isRunning() {
			started = true
			break
		}
		time.Sleep(pollStep)
	}
	if !started && !isRunning() {
		return fmt.Errorf("Claude 桌面客户端未能启动，请检查系统安全设置或客户端是否完整")
	}

	time.Sleep(settleTarget)
	if !isRunning() {
		return fmt.Errorf("Claude 桌面客户端启动后立即退出，请检查客户端版本或系统安全设置")
	}
	return nil
}

func (d *darwinAdapter) WatchNetworkChanges(ctx context.Context, ch chan<- struct{}) {
	sig := func() {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	go watchFileStamp(ctx, systemProxyPrefs, 2*time.Second, sig)
	go d.watchDynamicStoreProxies(ctx, sig)
	d.watchRoutes(ctx, sig)
}

func watchFileStamp(ctx context.Context, path string, every time.Duration, signalFn func()) {
	stamp := func() string {
		st, err := os.Stat(path)
		if err != nil {
			return ""
		}
		return fmt.Sprintf("%d:%d", st.ModTime().UnixNano(), st.Size())
	}
	last := stamp()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if cur := stamp(); cur != last {
				last = cur
				signalFn()
			}
		}
	}
}

// watchDynamicStoreProxies listens for macOS SCDynamicStore State:/Network/Global/Proxies
// notifications via interactive `scutil` (`n.watch`, zero polling) so NetworkExtension VPN/proxy
// toggles (e.g. Shadowrocket/Surge NEProxySettings) wake the watchdog immediately without
// waiting for preferences.plist writes. Falls back to 3s `scutil --proxy` diff if scutil exits.
func (d *darwinAdapter) watchDynamicStoreProxies(ctx context.Context, signalFn func()) {
	fastFails := 0
	for {
		if ctx.Err() != nil {
			return
		}
		startedAt := time.Now()
		ok := d.runScutilProxyWatch(ctx, signalFn)
		if ctx.Err() != nil {
			return
		}
		if !ok || time.Since(startedAt) < 2*time.Second {
			fastFails++
			if fastFails >= 2 {
				d.watchScutilProxyPoll(ctx, darwinScutilPollBackoff, signalFn)
				return
			}
		} else {
			fastFails = 0
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

func (d *darwinAdapter) runScutilProxyWatch(ctx context.Context, signalFn func()) bool {
	cmd := exec.CommandContext(ctx, "/usr/sbin/scutil")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return false
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return false
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return false
	}
	// Write watch commands BEFORE spawning the ctx.Done() closer goroutine so stdin
	// is never written and closed concurrently.
	if _, err := io.WriteString(stdin, "n.add State:/Network/Global/Proxies\nn.watch\n"); err != nil {
		_ = stdin.Close()
		_ = cmd.Wait()
		return false
	}
	done := make(chan struct{})
	closerDone := make(chan struct{})
	go func() {
		defer close(closerDone)
		select {
		case <-ctx.Done():
		case <-done:
		}
		_ = stdin.Close()
	}()
	scanner := bufio.NewScanner(stdout)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.Contains(line, "changedKey") || strings.Contains(line, "State:/Network/Global/Proxies") {
			d.invalidateTunCache()
			signalFn()
		}
	}
	close(done)
	<-closerDone
	_ = cmd.Wait()
	return true
}

func (d *darwinAdapter) watchScutilProxyPoll(ctx context.Context, every time.Duration, signalFn func()) {
	snapshot := func() string {
		out, err := exec.CommandContext(ctx, "/usr/sbin/scutil", "--proxy").Output()
		if err != nil {
			return ""
		}
		return string(out)
	}
	last := snapshot()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if cur := snapshot(); cur != "" && cur != last {
				last = cur
				d.invalidateTunCache()
				signalFn()
			}
		}
	}
}

// consumeDarwinRouteStream frames macOS `/sbin/route -n monitor` message blocks without
// off-by-one stalls: blocks flush immediately once `sockaddrs:` (and its immediate address
// payload line, when `<...>` is non-empty) arrives, or after flushDelay for messages without
// `sockaddrs:` (e.g. RTM_IFINFO).
func consumeDarwinRouteStream(ctx context.Context, r io.Reader, flushDelay time.Duration, onRelevant func(event string)) {
	if flushDelay <= 0 {
		flushDelay = darwinRouteFlushDelay
	}
	lineCh := make(chan string, 64)
	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		defer close(lineCh)
		scanner := bufio.NewScanner(r)
		for scanner.Scan() {
			select {
			case lineCh <- scanner.Text():
			case <-ctx.Done():
				return
			}
		}
	}()

	var block []string
	expectSockaddrValues := false
	timer := time.NewTimer(flushDelay)
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	defer timer.Stop()

	stopTimer := func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
	}
	armTimer := func() {
		stopTimer()
		timer.Reset(flushDelay)
	}
	flush := func() {
		stopTimer()
		expectSockaddrValues = false
		if len(block) == 0 {
			return
		}
		event := strings.Join(block, "\n")
		block = block[:0]
		if isRelevantDarwinRouteEvent(event) && onRelevant != nil {
			onRelevant(event)
		}
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			flush()
		case line, ok := <-lineCh:
			if !ok {
				flush()
				<-readerDone
				return
			}
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				flush()
				continue
			}
			if strings.HasPrefix(trimmed, "got message of size ") && len(block) > 0 {
				flush()
			}
			block = append(block, line)
			if expectSockaddrValues {
				flush()
				continue
			}
			if strings.HasPrefix(trimmed, "sockaddrs:") {
				if !strings.Contains(trimmed, "<") || strings.Contains(trimmed, "<>") {
					flush()
				} else {
					expectSockaddrValues = true
					armTimer()
				}
				continue
			}
			armTimer()
		}
	}
}

func (d *darwinAdapter) watchRoutes(ctx context.Context, signalFn func()) {
	for {
		if ctx.Err() != nil {
			return
		}
		pr, pw, err := os.Pipe()
		if err != nil {
			return
		}
		cmd := exec.CommandContext(ctx, "/sbin/route", "-n", "monitor")
		cmd.Stdout = pw
		if err := cmd.Start(); err != nil {
			_ = pw.Close()
			_ = pr.Close()
			return
		}
		// Close parent's write end immediately so EOF propagates to pr when child exits.
		_ = pw.Close()

		// Run the stream consumer on an explicit os.Pipe read end; wait for child exit
		// first, then close pr and join scanDone so there is no StdoutPipe Read/Wait race
		// and no leaked scanner goroutine.
		scanDone := make(chan struct{})
		go func() {
			defer close(scanDone)
			consumeDarwinRouteStream(context.Background(), pr, darwinRouteFlushDelay, func(_ string) {
				if ctx.Err() != nil {
					return
				}
				d.invalidateTunCache()
				signalFn()
			})
		}()

		_ = cmd.Wait()
		select {
		case <-scanDone:
		case <-time.After(150 * time.Millisecond):
			_ = pr.Close()
			<-scanDone
		}
		_ = pr.Close()

		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Second):
		}
	}
}

// TestDirectLeakBlocked runs this binary's IPv4 leak probe inside the Seatbelt profile:
// only a kernel denial (EPERM/EACCES) is a verified pass; offline/other errors report LeakUnverified.
func (d *darwinAdapter) TestDirectLeakBlocked(ctx context.Context, proxyPort int) (core.LeakCheck, string) {
	return d.runDarwinSandboxLeakProbe(ctx, proxyPort, false)
}

func (d *darwinAdapter) TestIPv6LeakBlocked(ctx context.Context) (core.LeakCheck, string) {
	return d.runDarwinSandboxLeakProbe(ctx, 0, true)
}

func (d *darwinAdapter) runDarwinSandboxLeakProbe(ctx context.Context, proxyPort int, ipv6 bool) (core.LeakCheck, string) {
	self, err := os.Executable()
	if err != nil {
		return core.LeakUnverified, "无法定位自身可执行文件：" + err.Error()
	}
	blockedLocalPorts := d.detectBlockedLocalProxyPorts(proxyPort)
	profile := buildMacSandboxProfile(proxyPort, blockedLocalPorts)
	sbArgs := []string{"-p", profile, self, "__leakprobe"}
	label := "1.1.1.1:443"
	if ipv6 {
		sbArgs = append(sbArgs, "-6")
		label = "IPv6 [2606:4700:4700::1111]:443"
	}

	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "/usr/bin/sandbox-exec", sbArgs...)
	cmd.Stderr = &stderr
	err = cmd.Run()

	code := 0
	var exitErr *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exitErr):
		code = exitErr.ExitCode()
	default:
		return core.LeakUnverified, "无法启动 sandbox-exec：" + err.Error()
	}
	reason := lastLine(stderr.String())
	switch {
	case ctx.Err() != nil:
		return core.LeakUnverified, "自检超时，未能完成裸连测试"
	case code == core.LeakProbeConnected:
		return core.LeakOpen, "警告：沙盒内直连 " + label + " 成功，裸连未被阻断"
	case code == core.LeakProbeDenied:
		return core.LeakBlocked, "Seatbelt 内核已拒绝沙盒内直连 " + label + " (operation not permitted)"
	case ipv6 && code == core.LeakProbeNoRoute:
		return core.LeakBlocked, "Seatbelt 沙盒已挂载且本机无公网 IPv6 直连路由"
	case code == core.LeakProbeOtherError, code == core.LeakProbeNoRoute:
		return core.LeakUnverified, "沙盒内直连失败，但并非被沙盒拒绝（可能未联网）：" + reason
	default:
		return core.LeakUnverified, fmt.Sprintf("沙盒测试异常退出 (code %d)：%s", code, reason)
	}
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return strings.TrimSpace(lines[len(lines)-1])
}

func buildProtectedEnv(proxyPort int, effectiveTZ string, localeAlign bool) []string {
	return buildProtectedEnvWithProto(proxyPort, resolveLoopbackCLIProto(proxyPort), effectiveTZ, localeAlign)
}

func buildProtectedEnvWithProto(proxyPort int, proto core.ProxyProtocol, effectiveTZ string, localeAlign bool) []string {
	var env []string
	skipKeys := map[string]bool{
		"HTTP_PROXY": true, "HTTPS_PROXY": true, "ALL_PROXY": true, "NO_PROXY": true,
		"http_proxy": true, "https_proxy": true, "all_proxy": true, "no_proxy": true,
	}
	if proxyPort > 0 {
		skipKeys["FURCI_SANDBOX_BIN"] = true
		skipKeys["FURCI_PROXY_PORT"] = true
		skipKeys["FURCI_PROXY_PROTO"] = true
		skipKeys["PATH"] = true
	}
	if effectiveTZ != "" {
		skipKeys["TZ"] = true
	}
	if localeAlign {
		skipKeys["LANG"] = true
		skipKeys["LC_ALL"] = true
		skipKeys["LC_TIME"] = true
	}

	origPath := ""
	for _, kv := range os.Environ() {
		if idx := strings.IndexByte(kv, '='); idx > 0 {
			k := kv[:idx]
			if k == "PATH" {
				origPath = kv[idx+1:]
			}
			if skipKeys[k] {
				continue
			}
		}
		env = append(env, kv)
	}

	if proxyPort > 0 {
		proxyURL := core.ProxyURL(proxyPort, proto)
		sandboxBin := SandboxBinDir()
		env = append(env,
			"HTTP_PROXY="+proxyURL,
			"HTTPS_PROXY="+proxyURL,
			"ALL_PROXY="+proxyURL,
			"http_proxy="+proxyURL,
			"https_proxy="+proxyURL,
			"all_proxy="+proxyURL,
			"NO_PROXY=localhost,127.0.0.1,::1",
			"no_proxy=localhost,127.0.0.1,::1",
			"PATH="+prependPathDir(origPath, sandboxBin),
			"FURCI_SANDBOX_BIN="+sandboxBin,
			"FURCI_PROXY_PORT="+strconv.Itoa(proxyPort),
			"FURCI_PROXY_PROTO="+normalizedProxyConnectProto(proto),
		)
	}
	if effectiveTZ != "" {
		env = append(env, "TZ="+effectiveTZ)
	}
	if localeAlign {
		env = append(env, "LANG=en_US.UTF-8", "LC_TIME=en_US.UTF-8")
	}
	return env
}

func copyExecutable(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.CreateTemp(filepath.Dir(dst), filepath.Base(dst)+".*.tmp")
	if err != nil {
		return err
	}
	tmp := out.Name()
	if err := out.Chmod(0o755); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
