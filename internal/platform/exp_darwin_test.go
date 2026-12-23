//go:build realclaude

package platform

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestExpDuetPAC(t *testing.T) {
	realMachine(t)
	network := newMacNetwork(t)
	rec := startRecorder(t)
	pac := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Logf("%s the PAC file is asked for by %s: %s", time.Now().Format("05.000"), r.UserAgent(), r.URL)
		w.Header().Set("Content-Type", "application/x-ns-proxy-autoconfig")
		fmt.Fprintf(w, `function FindProxyForURL(url, host) { return /(^|\.)(claude\.ai|claude\.com|claude\.app|clau\.de|anthropic\.com|claudeusercontent\.com|claudemcpcontent\.com|claudemcpclient\.com)$/.test(host) ? "PROXY 127.0.0.1:%d" : "DIRECT"; }`, rec.port)
	}))
	defer pac.Close()
	network.use("-setautoproxyurl %s " + pac.URL + "/furci.pac")
	time.Sleep(time.Second)
	isDuet := func(path string) bool { return strings.Contains(path, "/Claude Duet.app/") || strings.HasPrefix(path, "Aibo") }
	rec.take()
	start := time.Now()
	stop := watchMachine(t)
	if out, err := exec.Command("open", "-a", "/Applications/Claude Duet.app").CombinedOutput(); err != nil {
		t.Fatalf("open: %v, %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("pkill", "-9", "-f", "/Claude Duet.app/").Run() })
	time.Sleep(20 * time.Second)
	screenshot(t, "duet pac 20s")
	time.Sleep(30 * time.Second)
	l := stop()
	screenshot(t, "duet pac 50s")
	past, all := table{start: start}, table{start: start}
	for _, conn := range l.conns {
		line := fmt.Sprintf("%s %s %s by %s", conn.proto, conn.addr, conn.host, conn.program)
		if l.from(conn.pid, conn.program, conn.at, isDuet) {
			past.add(conn.at, line)
		} else {
			all.add(conn.at, line)
		}
	}
	t.Logf("directly:%v\nthrough the proxy: %v\neverything else on this machine:%v", &past, rec.take(), &all)
}
