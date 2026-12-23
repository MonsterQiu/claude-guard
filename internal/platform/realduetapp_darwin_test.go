//go:build realclaude

package platform

import (
	"fmt"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func isDuet(path string) bool {
	return strings.Contains(path, "/Claude Duet.app/") || strings.HasPrefix(strings.ToLower(path[strings.LastIndex(path, "/")+1:]), "aibo")
}

// The official app under the guard, as far as it goes without an account.
func TestRealDuetApp(t *testing.T) {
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
	show := func(when string, start time.Time, l *realLog) {
		var past, names table
		past.start, names.start = start, start
		for _, conn := range l.conns {
			if l.from(conn.pid, conn.program, conn.at, isDuet) {
				past.add(conn.at, fmt.Sprintf("%s %s %s by %s", conn.proto, conn.addr, conn.host, conn.program))
			}
		}
		for _, q := range l.queries {
			if l.from(q.pid, q.program, q.at, isDuet) {
				names.add(q.at, q.name+" by "+q.program)
			}
		}
		out, _ := exec.Command("sh", "-c", `ps -axo pid=,ppid=,stat=,command= | grep "Claude Duet.app" | grep -v grep`).Output()
		t.Logf("== %s: running %v, stopped by the guard %v, pids %v\nprocesses:\n%spast any proxy:%v\nnames looked up:%v\nthrough the proxy: %v\nroute: %+v",
			when, d.IsClaudeDuetRunning(), c.DuetStopped(), d.claudeDuetPIDs(), out, &past, &names, rec.take(), d.DuetRoute(t.Context(), true))
	}
	t.Cleanup(func() { _ = exec.Command("pkill", "-9", "-f", "Claude Duet.app").Run() })

	rec.take()
	start := time.Now()
	stop := watchMachine(t)
	if out, err := exec.Command("open", "-a", app).CombinedOutput(); err != nil {
		t.Fatalf("open: %v, %s", err, out)
	}
	time.Sleep(45 * time.Second)
	screenshot(t, "duet-with-proxy")
	show("with the system proxy", start, stop())

	start = time.Now()
	stop = watchMachine(t)
	network.use()
	time.Sleep(12 * time.Second)
	show("without a proxy", start, stop())

	start = time.Now()
	stop = watchMachine(t)
	network.use(https)
	time.Sleep(20 * time.Second)
	screenshot(t, "duet-again")
	show("with the proxy again", start, stop())
}
