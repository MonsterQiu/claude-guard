//go:build realclaude

// The tests called TestReal… start the real Claude through Furci on GitHub's Windows and macOS
// machines, see .github/workflows/real-claude.yml, and look for connections past Furci's gateway.
// Nobody is signed in there: they cover the start of Claude and its sign-in page, not a chat.
package platform

import (
	"cmp"
	"context"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"furci/internal/core"
)

// realOut is where screenshots go. The tests change settings of the machine and end any Claude they
// find, so they do not run without it.
var realOut = os.Getenv("REAL_CLAUDE_OUT")

// knownPast are the connections past the gateway that Claude is known to make, by the end of the
// program's name and the host, or the port for hosts without a known name. Any other fails the test,
// and so does one that the kernel filters should have stopped.
var knownPast = []struct {
	program, host string
	filtered      bool
}{
	// Claude Desktop's updater heeds neither Furci's argument nor the proxy variables, only the
	// system's proxy, and none is set here.
	{`\update.exe`, "api.anthropic.com", true},
	{`\update.exe`, "downloads.claude.ai", true},
	// On macOS it is a part of the app itself.
	{"Claude", "api.anthropic.com", false},
	{"Claude", "downloads.claude.ai", false},
	// Installed as an MSIX package, Claude has Windows itself fetch its updates.
	{`\svchost.exe`, "downloads.claude.ai", false},
	// The service of that package asks DigiCert whether a certificate has been revoked.
	{`\cowork-svc.exe`, ":80", false},
}

// realMachine skips the test on anyone's own computer, and hides from Claude that this one is a CI
// machine, where it behaves differently.
func realMachine(t *testing.T) {
	t.Helper()
	if realOut == "" {
		t.Skip("needs a machine of its own, see .github/workflows/real-claude.yml")
	}
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if name == "CI" || strings.HasPrefix(name, "GITHUB_") || strings.HasPrefix(name, "RUNNER_") || strings.HasPrefix(name, "ACTIONS_") {
			os.Unsetenv(name)
		}
	}
}

// recorder is the local proxy in front of Furci's gateway, as Clash would be on a user's machine.
// It notes where everything goes that comes through the gateway.
type recorder struct {
	port  int
	mu    sync.Mutex
	hosts map[string]int
}

func startRecorder(t *testing.T) *recorder {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &recorder{port: ln.Addr().(*net.TCPAddr).Port, hosts: make(map[string]int)}
	srv := &http.Server{Handler: r}
	go srv.Serve(ln)
	t.Cleanup(func() { srv.Close() })
	return r
}

func (r *recorder) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if req.Method != http.MethodConnect {
		r.note(req.URL.Host)
		(&httputil.ReverseProxy{Rewrite: func(*httputil.ProxyRequest) {}}).ServeHTTP(w, req)
		return
	}
	if !strings.HasPrefix(req.Host, "127.0.0.1:") { // Furci asks whether this is a proxy
		r.note(req.Host)
	}
	up, err := net.DialTimeout("tcp", req.Host, 15*time.Second)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer up.Close()
	conn, buf, err := w.(http.Hijacker).Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
	go func() {
		_, _ = io.Copy(up, buf)
		up.(*net.TCPConn).CloseWrite()
	}()
	_, _ = io.Copy(conn, up)
}

func (r *recorder) note(host string) {
	r.mu.Lock()
	r.hosts[host]++
	r.mu.Unlock()
}

// take returns how often each host was asked for since the last call.
func (r *recorder) take() map[string]int {
	r.mu.Lock()
	defer r.mu.Unlock()
	hosts := r.hosts
	r.hosts = make(map[string]int)
	return hosts
}

// startFurci turns protection on, with rec as the user's local proxy.
func startFurci(t *testing.T, rec *recorder, app string) *Controller {
	t.Helper()
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")
	c := NewController(app, func(title, body string) { fmt.Printf("Furci says: %s: %s\n", title, body) })
	t.Cleanup(c.Shutdown)
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	snap, err := c.Enable(ctx, rec.port, false)
	if err != nil {
		t.Fatal(err)
	}
	if !snap.ExitReachable {
		t.Fatalf("Furci cannot go online through the recorder: %s", snap.StatusNote)
	}
	return c
}

// buildFurci builds the app as it is released, for its claude in the PATH to be the real one.
func buildFurci(t *testing.T, name string, flags ...string) string {
	t.Helper()
	app := filepath.Join(t.TempDir(), name)
	args := append(append([]string{"build"}, flags...), "-o", app, "furci/cmd/furci")
	if out, err := exec.Command("go", args...).CombinedOutput(); err != nil {
		t.Fatalf("go build: %v, %s", err, out)
	}
	return app
}

// A realProc is a process that was started while the test watched.
type realProc struct {
	at          time.Time
	pid, parent int
	path, args  string
}

// A realConn is a connection to an address outside this machine, or a series of UDP packets to one.
type realConn struct {
	at      time.Time
	pid     int
	program string
	proto   string
	addr    netip.AddrPort
	host    string // the name it was opened for, if that is known
	blocked bool   // by the kernel filters
}

// A realQuery is a name that some process had the system look up.
type realQuery struct {
	at      time.Time
	pid     int
	program string
	name    string
}

type realLog struct {
	procs   []realProc
	conns   []realConn
	queries []realQuery
}

// process returns the process that had pid at the given time, nil if it is older than the log.
func (l *realLog) process(pid int, at time.Time) *realProc {
	var p *realProc
	for i := range l.procs {
		if q := &l.procs[i]; q.pid == pid && !q.at.After(at.Add(time.Second)) && (p == nil || q.at.After(p.at)) {
			p = q
		}
	}
	return p
}

// from reports whether the process that had pid at the given time, or one of those that led to its
// start, is a program that match says it looks for. What a browser does is not Claude's doing.
func (l *realLog) from(pid int, program string, at time.Time, match func(path string) bool) bool {
	for range 20 {
		if browserRe.MatchString(program) {
			return false
		}
		if match(program) {
			return true
		}
		p := l.process(pid, at)
		if p == nil {
			return false
		}
		if browserRe.MatchString(p.path) {
			return false
		}
		if match(p.path) {
			return true
		}
		pid, program, at = p.parent, "", p.at
	}
	return false
}

// realNames are the names that addresses were looked up by. Claude's sites share addresses, so what
// the process that connects has asked for itself comes first.
type realNames map[realLookup]string

type realLookup struct {
	pid  int // 0 for any
	addr netip.Addr
}

func (n realNames) add(pid int, addr netip.Addr, name string) {
	name = strings.TrimSuffix(name, ".")
	n[realLookup{pid, addr.Unmap()}], n[realLookup{0, addr.Unmap()}] = name, name
}

func (n realNames) of(pid int, addr netip.Addr) string {
	return cmp.Or(n[realLookup{pid, addr.Unmap()}], n[realLookup{0, addr.Unmap()}])
}

var (
	browserRe    = regexp.MustCompile(`(?i)(msedge|chrome|firefox)\.exe$|Safari|com\.apple\.WebKit|Google Chrome|firefox$`)
	claudeSiteRe = regexp.MustCompile(`(^|\.)(claude\.ai|claude\.com|anthropic\.com)$`)
	linkRe       = regexp.MustCompile(`https?://[^\s"']+`)
	queryRe      = regexp.MustCompile(`(https?://[^\s?"']+)\?[^\s"']*`) // may hold what belongs to one sign-in only
)

// table counts alike rows and orders them by the time of the first, in seconds after start.
type table struct {
	start time.Time
	first map[string]time.Time
	n     map[string]int
}

func (tb *table) add(at time.Time, row string) {
	if tb.n == nil {
		tb.first, tb.n = make(map[string]time.Time), make(map[string]int)
	}
	if first, ok := tb.first[row]; !ok || at.Before(first) {
		tb.first[row] = at
	}
	tb.n[row]++
}

func (tb *table) String() string {
	var b strings.Builder
	for _, row := range slices.SortedFunc(maps.Keys(tb.n), func(a, b string) int {
		return cmp.Or(tb.first[a].Compare(tb.first[b]), strings.Compare(a, b))
	}) {
		fmt.Fprintf(&b, "\n  %5.0fs ×%-2d %s", tb.first[row].Sub(tb.start).Seconds(), tb.n[row], row)
	}
	if b.Len() == 0 {
		return " none"
	}
	return b.String()
}

// judge shows where Claude went since start, and fails the test if it went past the gateway in a way
// that is not among knownPast. It returns how often each host was asked for through the gateway.
func judge(t *testing.T, start time.Time, l *realLog, rec *recorder, filters bool) map[string]int {
	t.Helper()
	past, blocked, queries := table{start: start}, table{start: start}, table{start: start}
	for _, c := range l.conns {
		// A service of the system may do Claude's errands.
		if !l.from(c.pid, c.program, c.at, isClaudeProgram) && (!claudeSiteRe.MatchString(c.host) || browserRe.MatchString(c.program)) || c.pid == os.Getpid() {
			continue
		}
		row := fmt.Sprintf("%s %s %s by %s", c.proto, c.addr, c.host, c.program)
		if c.blocked {
			blocked.add(c.at, row)
			continue
		}
		known := false
		for _, k := range knownPast {
			known = known || strings.HasSuffix(c.program, k.program) && (c.host == k.host || k.host == fmt.Sprintf(":%d", c.addr.Port())) && !(filters && k.filtered)
		}
		if known {
			row += " (known)"
		} else {
			t.Errorf("Claude went past the gateway: %s", row)
		}
		past.add(c.at, row)
	}
	for _, q := range l.queries {
		if l.from(q.pid, q.program, q.at, isClaudeProgram) && q.pid != os.Getpid() {
			queries.add(q.at, q.name+" by "+q.program)
		}
	}
	hosts := rec.take()
	through := slices.Sorted(maps.Keys(hosts))
	for i, host := range through {
		through[i] = fmt.Sprintf("%s ×%d", host, hosts[host])
	}
	t.Logf("past the gateway:%v\nblocked by the kernel filters:%v\nnames looked up by the system for Claude:%v\nthrough the gateway: %s",
		&past, &blocked, &queries, strings.Join(through, ", "))
	return hosts
}

// checkDetector makes sure that what goes past the gateway is seen, by means of two programs that do
// so on purpose: one opens a connection by name, the other sends its own UDP packets.
func checkDetector(t *testing.T, null string) {
	t.Helper()
	stop := watchMachine(t)
	if out, err := exec.Command("curl", "--noproxy", "*", "-sS", "-o", null, "https://example.com/").CombinedOutput(); err != nil {
		t.Fatalf("curl: %v, %s", err, out)
	}
	_ = exec.Command("nslookup", "example.org", "1.1.1.1").Run()
	l := stop()
	seen := func(program, proto string, port uint16, host string) bool {
		return slices.ContainsFunc(l.conns, func(c realConn) bool {
			return strings.Contains(c.program, program) && c.proto == proto && c.addr.Port() == port && c.host == host
		})
	}
	if !seen("curl", "tcp", 443, "example.com") || !seen("nslookup", "udp", 53, "") {
		t.Fatalf("connections made on purpose were not seen among %d", len(l.conns))
	}
}

// runClaude runs a command in the PATH of someone who uses Furci for at most 40 seconds. Signing in
// waits for the browser until then.
func runClaude(t *testing.T, env []string, cancel func(*exec.Cmd) error, args ...string) string {
	t.Helper()
	ctx, stop := context.WithTimeout(t.Context(), 40*time.Second)
	defer stop()
	cmd := exec.CommandContext(ctx, filepath.Join(core.BinDir(), "claude"), args...)
	cmd.Env = append(os.Environ(), env...)
	cmd.WaitDelay = 5 * time.Second
	cmd.Cancel = func() error { return cancel(cmd) }
	out, err := cmd.CombinedOutput()
	text := queryRe.ReplaceAllString(string(out), "$1?…")
	t.Logf("claude %s: %v\n%s", strings.Join(args, " "), err, text)
	return text
}

// tryTerminal runs claude as people do in a terminal, while the app is running and without it.
// $BROWSER names a program that ends at once, and opened tells what that was started with.
func tryTerminal(t *testing.T, rec *recorder, c *Controller, filters bool, browser string, opened func(*realLog) string, cancel func(*exec.Cmd) error) {
	t.Helper()
	rec.take()
	start := time.Now()
	stop := watchMachine(t)
	if out := runClaude(t, nil, cancel, "--version"); !strings.Contains(out, "Claude Code") {
		t.Errorf("this is not Claude: %q", out)
	}
	runClaude(t, nil, cancel, "-p", "hi")
	runClaude(t, []string{"BROWSER=" + browser}, cancel, "auth", "login")
	c.Shutdown()
	runClaude(t, nil, cancel, "-p", "hi")

	l := stop()
	link := queryRe.ReplaceAllString(opened(l), "$1?…")
	t.Logf("$BROWSER was started with %q", link)
	if !strings.HasPrefix(link, "https://claude.") {
		t.Error("Claude did not open its sign-in page with $BROWSER")
	}
	if hosts := judge(t, start, l, rec, filters); hosts["api.anthropic.com:443"] == 0 {
		t.Error("Claude did not go through the gateway at all")
	}
}

// trySignIn has claude open its sign-in page as it does for people who use Furci, with the app running
// and without it: in the protected browser, which must not go past the gateway to Claude's sites either.
func trySignIn(t *testing.T, rec *recorder, c *Controller, cancel func(*exec.Cmd) error) {
	t.Helper()
	browsers := c.adapter.(browserAdapter)
	b := browsers.FindBrowser()
	if b.Path == "" {
		t.Fatal("there is no browser for this")
	}
	for _, app := range []bool{true, false} {
		if !app {
			c.Shutdown()
		}
		rec.take()
		stop := watchMachine(t)
		runClaude(t, nil, cancel, "auth", "login")
		pid, cmdline := browsers.RunningBrowser(b.dataDir())
		if _, link, _ := strings.Cut(cmdline, " https://"); pid == 0 || !strings.HasPrefix(link, "claude.com/cai/oauth/") {
			t.Errorf("with the app: %v, the protected browser (process %d) shows %q", app, pid, queryRe.ReplaceAllString(cmdline, "$1?…"))
		}
		if hosts := rec.take(); hosts["claude.com:443"] == 0 {
			t.Errorf("with the app: %v, the sign-in page did not come through the gateway, only %v", app, slices.Sorted(maps.Keys(hosts)))
		}
		direct := make(map[string]int)
		for _, conn := range stop().conns {
			if !browserRe.MatchString(conn.program) {
				continue
			}
			direct[fmt.Sprintf("%s %s %s", conn.proto, conn.addr, conn.host)]++
			if claudeSiteRe.MatchString(conn.host) {
				t.Errorf("the protected browser went past the gateway: %s %s %s by %s", conn.proto, conn.addr, conn.host, conn.program)
			}
		}
		t.Logf("with the app: %v, the browser went online directly to %v", app, direct)
		c.removeBrowser()
	}
}
