//go:build darwin || windows

package platform

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"furci/internal/core"
)

// realBrowserAdapter has one of the browsers that are installed for the protected one.
type realBrowserAdapter struct {
	gatewayTestAdapter
	browserAdapter
	browser Browser
}

func (a *realBrowserAdapter) FindBrowser() Browser { return a.browser }

// startRecordingProxy starts a proxy that connects to nothing and only notes what it is asked for.
func startRecordingProxy(t *testing.T) (port int, asked func(target string) bool) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var mu sync.Mutex
	seen := make(map[string]bool)
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if req, err := http.ReadRequest(bufio.NewReader(conn)); err == nil {
					mu.Lock()
					seen[req.Host] = true
					mu.Unlock()
					_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, func(target string) bool {
		mu.Lock()
		defer mu.Unlock()
		return seen[target]
	}
}

// The protected browser as it is on the user's computer: it goes online through the gateway, opens a
// link in the window that is there, starts anew if the gateway has moved, and leaves nothing behind.
// GitHub's computers have both Chrome and Edge.
func TestRealBrowser(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("opens browser windows")
	}
	for _, id := range []string{"chrome", "edge"} {
		t.Run(id, func(t *testing.T) {
			k := knownBrowsers[slices.IndexFunc(knownBrowsers, func(k knownBrowser) bool { return k.id == id })]
			b := Browser{ID: k.id, Name: k.name, Path: browserPath(k)}
			if b.Path == "" {
				t.Fatal("it is not installed")
			}
			usedBefore(t, b)
			setupHome(t, true)
			home, err := filepath.EvalSymlinks(core.HomeDir()) // on Windows this may be a short name
			if err != nil {
				t.Fatal(err)
			}
			home = filepath.Join(home, "furci")
			t.Setenv("FURCI_HOME", home)
			proxyPort, asked := startRecordingProxy(t)
			cfg := core.DefaultConfig()
			cfg.Enabled, cfg.ChannelMode, cfg.AutoPort, cfg.CustomPort = true, core.ChannelLocal, false, proxyPort
			if err := core.SaveConfig(cfg); err != nil {
				t.Fatal(err)
			}
			real := newPlatformAdapter().(browserAdapter)
			c := testController()
			c.adapter = &realBrowserAdapter{browserAdapter: real, browser: b}
			t.Cleanup(c.Shutdown)
			t.Cleanup(c.removeBrowser)

			// What the browser asks for is not what the gateway's own check of the exit does.
			open := func(link string) (pid int, cmdline string) {
				t.Helper()
				if _, err := c.OpenBrowser(t.Context(), link); err != nil {
					t.Fatal(err)
				}
				return real.RunningBrowser(b.dataDir())
			}
			expect := func(target string) {
				t.Helper()
				for deadline := time.Now().Add(30 * time.Second); !asked(target); time.Sleep(100 * time.Millisecond) {
					if time.Now().After(deadline) {
						t.Fatalf("the browser did not ask for %s", target)
					}
				}
			}

			first, cmdline := open("https://support.claude.com/en/")
			if !strings.Contains(cmdline, b.dataDir()) || extractProxyServerArg(cmdline) != core.ProxyURL(c.relay.Port(), core.ProtoHTTP) {
				t.Errorf("it runs as %q", cmdline)
			}
			expect("support.claude.com:443")
			if again, _ := open("https://docs.claude.com/"); again != first {
				t.Errorf("the link went to process %d, not %d", again, first)
			}
			expect("docs.claude.com:443")

			port := c.relay.Port()
			c.stopRelay()
			// Someone else takes the port. The tests of the other packages, which run at the same time,
			// start gateways, too, so that it may be one of those for a moment.
			for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
				taken, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
				if err == nil {
					defer taken.Close()
					break
				}
				if time.Now().After(deadline) {
					break // it is taken for good
				}
			}
			if moved, cmdline := open("https://console.anthropic.com/"); moved == first || c.relay.Port() == port || extractProxyServerArg(cmdline) != core.ProxyURL(c.relay.Port(), core.ProtoHTTP) {
				t.Errorf("the gateway went from port %d to %d, the browser from process %d to %d: %q", port, c.relay.Port(), first, moved, cmdline)
			}
			expect("console.anthropic.com:443")

			if err := c.UninstallAll(); err != nil {
				t.Error(err)
			}
			if c.BrowserRunning() {
				t.Error("it still runs")
			}
			if _, err := os.Stat(home); !os.IsNotExist(err) {
				t.Errorf("Furci's directory is still there: %v", err)
			}
		})
	}
}
