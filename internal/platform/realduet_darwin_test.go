//go:build realclaude

package platform

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"furci/internal/core"
)

// macNetwork changes the proxy settings of this Mac.
type macNetwork struct {
	t       *testing.T
	service string
}

func newMacNetwork(t *testing.T) *macNetwork {
	t.Helper()
	out, err := exec.Command("sh", "-c", `networksetup -listnetworkserviceorder | grep -B1 "Device: $(route -n get default | awk '/interface:/{print $2}'))" | head -1 | sed 's/^([0-9*]*) //'`).Output()
	n := &macNetwork{t: t, service: strings.TrimSpace(string(out))}
	if err != nil || n.service == "" {
		t.Fatalf("no network service: %v %q", err, out)
	}
	t.Cleanup(func() { n.use() })
	return n
}

// use switches off all proxies, and then runs networksetup with each of settings, where "%s" stands
// for the network service.
func (n *macNetwork) use(settings ...string) {
	n.t.Helper()
	off := []string{"-setwebproxystate %s off", "-setsecurewebproxystate %s off", "-setsocksfirewallproxystate %s off", "-setautoproxystate %s off", "-setproxybypassdomains %s *.local"}
	for _, line := range append(off, settings...) {
		args := []string{"-n", "networksetup"}
		for _, arg := range strings.Fields(line) {
			args = append(args, strings.Replace(arg, "%s", n.service, 1))
		}
		if out, err := exec.Command("sudo", args...).CombinedOutput(); err != nil {
			n.t.Fatalf("networksetup %s: %v, %s", line, err, out)
		}
	}
}

// standIn is a program that macOS takes for Claude Duet.
type standIn struct {
	t   *testing.T
	exe string
	cmd *exec.Cmd

	mu    sync.Mutex
	lines []string
}

func buildStandIn(t *testing.T) *standIn {
	t.Helper()
	d := &standIn{t: t, exe: filepath.Join(t.TempDir(), "Claude Duet.app", "Contents", "MacOS", "Aibo")}
	if err := os.MkdirAll(filepath.Dir(d.exe), 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("swiftc", "-O", "-o", d.exe, "testdata/aibo.swift").CombinedOutput(); err != nil {
		t.Fatalf("swiftc: %v, %s", err, out)
	}
	t.Cleanup(d.quit)
	return d
}

func (d *standIn) open() {
	d.t.Helper()
	d.quit()
	d.cmd = exec.Command(d.exe, core.ClaudeTraceURL(claudeMainSite))
	d.cmd.Stdout = d
	if err := d.cmd.Start(); err != nil {
		d.t.Fatal(err)
	}
}

// quit does to it what "Force Quit" does.
func (d *standIn) quit() {
	if d.cmd != nil {
		_ = d.cmd.Process.Kill()
		_ = d.cmd.Wait()
		d.cmd = nil
	}
}

func (d *standIn) Write(b []byte) (int, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.lines = append(d.lines, strings.Split(strings.TrimSpace(string(b)), "\n")...)
	return len(b), nil
}

// take returns what it has said since the last call.
func (d *standIn) take() []string {
	d.mu.Lock()
	defer d.mu.Unlock()
	lines := d.lines
	d.lines = nil
	return lines
}

func (d *standIn) stopped() bool {
	out, _ := exec.Command("ps", "-o", "stat=", "-p", strconv.Itoa(d.cmd.Process.Pid)).Output()
	return strings.HasPrefix(string(out), "T")
}

// expect waits until d is stopped, or not, and stays so for a while. It returns how long that took,
// and what d said meanwhile and from then on.
func (d *standIn) expect(stopped bool) (took time.Duration, before, after []string) {
	d.t.Helper()
	start := time.Now()
	for d.stopped() != stopped {
		if took = time.Since(start); took > 20*time.Second {
			d.t.Errorf("after 20 s, stopped is still %v", !stopped)
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	before = d.take()
	for range 30 {
		time.Sleep(100 * time.Millisecond)
		if d.stopped() != stopped {
			d.t.Errorf("stopped did not stay %v", stopped)
			break
		}
	}
	return took, before, d.take()
}

func count(lines []string, word string) (n int) {
	for _, line := range lines {
		if strings.Contains(line, " "+word) {
			n++
		}
	}
	return n
}

// The guard keeps a program that goes online as Claude Duet does from doing so without a proxy,
// whatever the settings of macOS look like, and lets it go on where they lead through one.
func TestRealDuetDarwin(t *testing.T) {
	realMachine(t)
	network := newMacNetwork(t)
	network.use()
	duet := buildStandIn(t)
	rec := startRecorder(t)
	c := startFurci(t, rec, "")
	cfg := core.LoadConfig()
	adapter := c.adapter.(*darwinAdapter)

	pacs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, `function FindProxyForURL(url, host) { return "%s"; }`, r.URL.Query().Get("says"))
	}))
	defer pacs.Close()
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "the node is down", http.StatusBadGateway) // as proxy clients say
	}))
	defer refusing.Close()
	refuses := strings.TrimPrefix(refusing.URL, "http://")
	pac := func(says string) string {
		return "-setautoproxyurl %s " + pacs.URL + "/proxy.pac?says=" + strings.NewReplacer(" ", "%20", ";", "%3B").Replace(says)
	}
	https := fmt.Sprintf("-setsecurewebproxy %%s 127.0.0.1 %d", rec.port)

	step := func(name string, stopped bool, settings ...string) {
		t.Helper()
		network.use(settings...)
		duet.take()
		took, before, after := duet.expect(stopped)
		route := adapter.DuetRoute(t.Context(), false)
		t.Logf("%-28s stopped=%-5v after %5.1fs; meanwhile %d direct, %d by proxy; then %d direct, %d by proxy, %d errors; %+v",
			name, stopped, took.Seconds(), count(before, "direct"), count(before, "proxy"), count(after, "direct"), count(after, "proxy"), count(after, "error"), route)
		switch {
		case stopped && len(after) > 0:
			t.Errorf("%s: a stopped Duet says %q", name, after)
		case !stopped && count(after, "proxy") == 0:
			t.Errorf("%s: nothing by proxy: %q", name, after)
		case !stopped && count(after, "direct") > 0:
			t.Errorf("%s: directly: %q", name, after)
		}
	}

	duet.open()
	step("no proxy", true)
	step("HTTPS", false, https)
	step("HTTP alone", true, fmt.Sprintf("-setwebproxy %%s 127.0.0.1 %d", rec.port))
	step("PAC", false, pac(fmt.Sprintf("PROXY 127.0.0.1:%d; DIRECT", rec.port)))
	step("PAC, direct", true, pac("DIRECT"))
	step("PAC, closed port", true, pac("PROXY 127.0.0.1:9"))
	step("PAC, closed port, HTTPS", false, pac("PROXY 127.0.0.1:9"), https)
	step("PAC, the node is down, HTTPS", false, pac("PROXY "+refuses), https)

	// Now the node goes down while Duet is at it.
	var down atomic.Bool
	flaky := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if down.Load() {
			http.Error(w, "the node is down", http.StatusBadGateway)
			return
		}
		rec.ServeHTTP(w, r)
	}))
	wire := &cutListener{Listener: flaky.Listener}
	flaky.Listener = wire
	flaky.Start()
	defer flaky.Close()
	step("PAC, a node that is up", false, pac("PROXY "+strings.TrimPrefix(flaky.URL, "http://")))
	down.Store(true)
	wire.cut()
	took, before, after := duet.expect(true)
	t.Logf("the node goes down: stopped after %.1fs, %d direct requests and %d errors before that", took.Seconds(), count(before, "direct"), count(before, "error"))
	if len(after) > 0 {
		t.Errorf("the node is down: a stopped Duet says %q", after)
	}
	step("HTTPS, claude.ai excepted", true, https, "-setproxybypassdomains %s claude.ai")
	step("Furci's gateway", false, fmt.Sprintf("-setsecurewebproxy %%s 127.0.0.1 %d", c.relay.Port()))

	// Whoever finds Duet hanging quits it by force, and opens it again.
	step("no proxy again", true)
	duet.open()
	took, before, after = duet.expect(true)
	t.Logf("opened again: stopped after %.1fs, %d requests before that", took.Seconds(), len(before))
	if len(after) > 0 {
		t.Errorf("opened again: a stopped Duet says %q", after)
	}

	// Furci restarts into an update.
	c.RestartIntoUpdate()
	c.Shutdown()
	if !duet.stopped() {
		t.Error("Duet goes on while Furci restarts")
	}
	next := NewController("", c.notify)
	t.Cleanup(next.Shutdown)
	next.recoverFreeze(cfg)
	if _, err := next.ensureRelayRunning(cfg); err != nil {
		t.Fatal(err)
	}
	next.standGuard(cfg)
	if took, _, after := duet.expect(true); took > 0 || len(after) > 0 {
		t.Errorf("the new version let Duet go on: %v %q", took, after)
	}
	step("HTTPS, in the new version", false, https)

	// A proxy client with a virtual network card, and no system proxy. The card of this test leads
	// nowhere, so claude.ai is reached past it: what counts is that the guard sees it.
	card := startCard(t)
	network.use()
	took, _, after = duet.expect(false)
	route := adapter.DuetRoute(t.Context(), true)
	t.Logf("virtual network card: stopped=false after %.1fs, %d answers; %+v", took.Seconds(), len(after), route)
	if route.Kind != duetRouteTUN || len(after) == 0 {
		t.Errorf("virtual network card: %+v, %q", route, after)
	}
	card()
	if _, _, after := duet.expect(true); len(after) > 0 {
		t.Errorf("without the card, a stopped Duet says %q", after)
	}

	next.Shutdown()
	if duet.stopped() {
		t.Error("Furci has quit, and Duet is still stopped")
	}
}

// The official app, as far as it goes without an account: with a system proxy it goes online through
// that alone, without one it is stopped, and then it goes on.
func TestRealDuetAppDarwin(t *testing.T) {
	realMachine(t)
	network := newMacNetwork(t)
	rec := startRecorder(t)
	https := fmt.Sprintf("-setsecurewebproxy %%s 127.0.0.1 %d", rec.port)
	network.use(https)
	c := startFurci(t, rec, "")
	d := c.adapter.(*darwinAdapter)
	app := d.FindClaudeDuetApp()
	if app == "" {
		t.Fatal("Claude Duet is not installed")
	}
	t.Cleanup(func() { _ = exec.Command("pkill", "-9", "-f", "/Claude Duet.app/").Run() })
	isDuet := func(path string) bool {
		return strings.Contains(path, "/Claude Duet.app/") || strings.HasPrefix(filepath.Base(path), "Aibo") // packets come with bare names
	}
	during := func(name string, stopped bool, change func(), wait time.Duration) {
		t.Helper()
		rec.take()
		start := time.Now()
		stop := watchMachine(t)
		change()
		time.Sleep(wait)
		l := stop()
		screenshot(t, "duet "+name)
		past := table{start: start}
		for _, conn := range l.conns {
			if l.from(conn.pid, conn.program, conn.at, isDuet) {
				past.add(conn.at, fmt.Sprintf("%s %s %s by %s", conn.proto, conn.addr, conn.host, conn.program))
			}
		}
		t.Logf("%s: pids %v, stopped=%v\npast the proxy:%v\nthrough it: %v", name, d.claudeDuetPIDs(), c.DuetStopped(), &past, rec.take())
		if !d.IsClaudeDuetRunning() || c.DuetStopped() != stopped {
			t.Errorf("%s: running=%v, stopped=%v", name, d.IsClaudeDuetRunning(), c.DuetStopped())
		}
		if !stopped && len(past.n) > 0 {
			t.Errorf("%s: it went online past the proxy", name)
		}
	}
	during("with a proxy", false, func() {
		if out, err := exec.Command("open", "-a", app).CombinedOutput(); err != nil {
			t.Fatalf("open: %v, %s", err, out)
		}
	}, 45*time.Second)
	during("without a proxy", true, func() { network.use() }, 12*time.Second)
	during("with the proxy again", false, func() { network.use(https) }, 20*time.Second)
}

// cutListener can cut the connections it has accepted, those of a proxy included.
type cutListener struct {
	net.Listener
	mu    sync.Mutex
	conns []net.Conn
}

func (l *cutListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.mu.Lock()
		l.conns = append(l.conns, conn)
		l.mu.Unlock()
	}
	return conn, err
}

func (l *cutListener) cut() {
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, conn := range l.conns {
		_ = conn.Close()
	}
}

// startCard sets up a virtual network card, and routes what DetectTunInterface asks about to it. The
// function it returns takes it down.
func startCard(t *testing.T) (stop func()) {
	t.Helper()
	const script = `
import socket, subprocess, sys
s = socket.socket(socket.PF_SYSTEM, socket.SOCK_DGRAM, socket.SYSPROTO_CONTROL)
s.connect("com.apple.net.utun_control")
name = s.getsockopt(socket.SYSPROTO_CONTROL, 2, 16).rstrip(b"\0").decode()
subprocess.check_call(["ifconfig", name, "198.18.0.1", "198.18.0.2", "up"])
subprocess.check_call(["route", "-n", "add", "-host", "1.1.1.1", "-interface", name], stdout=subprocess.DEVNULL)
print(name, flush=True)
sys.stdin.read()
subprocess.call(["route", "-n", "delete", "-host", "1.1.1.1"], stdout=subprocess.DEVNULL)
`
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	cmd := exec.CommandContext(ctx, "sudo", "-n", "python3", "-c", script)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	var says, errs bytes.Buffer
	ready := make(chan struct{})
	cmd.Stdout, cmd.Stderr = writerFunc(func(b []byte) (int, error) {
		defer close(ready)
		return says.Write(b)
	}), &errs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ready:
	case <-ctx.Done():
		t.Fatalf("no virtual network card: %s", errs.String())
	}
	return func() {
		stdin.Close()
		_ = cmd.Wait()
		cancel()
	}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }
