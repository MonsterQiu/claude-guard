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

// realOut is where the tests leave screenshots and tables. They change settings of the machine and
// end any Claude they find, so without it they do not run.
var realOut = os.Getenv("REAL_CLAUDE_OUT")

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
// It notes where everything that comes through the gateway goes.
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
		r.note(req.URL.Host + " (http)")
		(&httputil.ReverseProxy{Rewrite: func(*httputil.ProxyRequest) {}}).ServeHTTP(w, req)
		return
	}
	if !strings.HasPrefix(req.Host, "127.0.0.1:") { // Furci asking whether this is a proxy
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

// take returns what was asked for since the last call, and forgets it.
func (r *recorder) take() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []string
	for _, host := range slices.Sorted(maps.Keys(r.hosts)) {
		out = append(out, fmt.Sprintf("%s ×%d", host, r.hosts[host]))
	}
	clear(r.hosts)
	return out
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
	t.Logf("Furci is on: gateway at port %d, exit reachable %v in %s", snap.ProxyPort, snap.ExitReachable, snap.ExitCountry)
	return c
}

// buildFurci builds the app as it is released, for its shim to be the real one.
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

// A realConn is a connection that some process opened to an address outside this machine, or
// a series of UDP packets it sent there.
type realConn struct {
	at      time.Time
	pid     int
	program string
	proto   string
	addr    netip.AddrPort
	host    string // the name it asked for, if that is known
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

// started returns the process that had pid at the given time.
func (l *realLog) started(pid int, at time.Time) (realProc, bool) {
	var found realProc
	ok := false
	for _, p := range l.procs {
		if p.pid == pid && !p.at.After(at.Add(time.Second)) && (!ok || p.at.After(found.at)) {
			found, ok = p, true
		}
	}
	return found, ok
}

// comesFrom reports whether the process that had pid at the given time, or one of those that led to
// its start, is a program that match says it looks for.
func (l *realLog) comesFrom(pid int, program string, at time.Time, match func(path string) bool) bool {
	if match(program) {
		return true
	}
	for range 20 {
		p, ok := l.started(pid, at)
		if !ok {
			return false
		}
		if match(p.path) {
			return true
		}
		pid, at = p.parent, p.at
	}
	return false
}

// table counts alike rows and puts them in order, with the time of the first after start.
type table struct {
	start time.Time
	rows  map[string]*tableRow
}

type tableRow struct {
	first time.Time
	n     int
}

func (tb *table) add(at time.Time, format string, args ...any) {
	if tb.rows == nil {
		tb.rows = make(map[string]*tableRow)
	}
	key := fmt.Sprintf(format, args...)
	if row := tb.rows[key]; row != nil {
		row.n++
		if at.Before(row.first) {
			row.first = at
		}
		return
	}
	tb.rows[key] = &tableRow{first: at, n: 1}
}

func (tb *table) String() string {
	if len(tb.rows) == 0 {
		return "  (none)\n"
	}
	keys := slices.SortedFunc(maps.Keys(tb.rows), func(a, b string) int {
		return cmp.Or(tb.rows[a].first.Compare(tb.rows[b].first), strings.Compare(a, b))
	})
	var b strings.Builder
	for _, key := range keys {
		fmt.Fprintf(&b, "  %6.1fs ×%-3d %s\n", tb.rows[key].first.Sub(tb.start).Seconds(), tb.rows[key].n, key)
	}
	return b.String()
}

// save keeps text beside the screenshots, and shows it in the log.
func save(t *testing.T, name, text string) {
	t.Helper()
	t.Logf("%s\n%s", name, text)
	if err := os.WriteFile(filepath.Join(realOut, name+".txt"), []byte(text), 0o644); err != nil {
		t.Error(err)
	}
}

// protectedShim returns the claude that Furci puts in the PATH.
func protectedShim(exe string) string { return filepath.Join(core.BinDir(), "claude"+exe) }

// queryRe finds the query of a URL, which may hold what belongs to one sign-in only.
var queryRe = regexp.MustCompile(`(https?://[^\s?"']+)\?[^\s"']*`)

func writeTables(t *testing.T, name string, start time.Time, l *realLog, rec *recorder, isClaude func(string) bool) (past []realConn) {
	t.Helper()
	direct, blocked, others, queries, otherQueries, procs := table{start: start}, table{start: start}, table{start: start}, table{start: start}, table{start: start}, table{start: start}
	for _, c := range l.conns {
		row := fmt.Sprintf("%s %s %s by %s", c.proto, c.addr, c.host, c.program)
		switch {
		case !l.comesFrom(c.pid, c.program, c.at, isClaude):
			if c.pid != os.Getpid() {
				others.add(c.at, "%s blocked=%v", row, c.blocked)
			}
		case c.blocked:
			blocked.add(c.at, "%s", row)
		default:
			direct.add(c.at, "%s", row)
			past = append(past, c)
		}
	}
	for _, q := range l.queries {
		tb := &otherQueries
		if l.comesFrom(q.pid, q.program, q.at, isClaude) {
			tb = &queries
		}
		tb.add(q.at, "%s by %s", q.name, q.program)
	}
	for _, p := range l.procs {
		if l.comesFrom(p.pid, p.path, p.at, isClaude) {
			args := queryRe.ReplaceAllString(p.args, "$1?…")
			if len(args) > 700 {
				args = args[:700] + "…"
			}
			procs.add(p.at, "%d (from %d) %s | %s", p.pid, p.parent, p.path, args)
		}
	}
	save(t, name, fmt.Sprintf("Past the gateway, by Claude's processes:\n%s\nBlocked by the kernel filters:\n%s\nNames Claude's processes looked up:\n%s\nThrough the gateway:\n  %s\n\nProcesses:\n%s\nConnections of others:\n%s\nNames others looked up:\n%s",
		&direct, &blocked, &queries, strings.Join(rec.take(), "\n  "), &procs, &others, &otherQueries))
	return past
}
