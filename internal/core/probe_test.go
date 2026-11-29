package core

import (
	"bufio"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// listen starts a loopback listener whose connections are served by handle.
func listen(t *testing.T, handle func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if handle != nil {
					handle(conn)
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// closedPort returns a loopback port nothing listens on.
func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func TestFirstOpenPortKeepsPreferenceOrder(t *testing.T) {
	a, b, closed := listen(t, nil), listen(t, nil), closedPort(t)
	if p, ok := FirstOpenPort([]int{closed, b, a}, 300*time.Millisecond); !ok || p != b {
		t.Fatalf("got %d %v, want %d", p, ok, b)
	}
	if _, ok := FirstOpenPort([]int{closedPort(t), closedPort(t)}, 300*time.Millisecond); ok {
		t.Fatal("expected no open port")
	}
	if _, ok := FirstOpenPort(nil, 300*time.Millisecond); ok {
		t.Fatal("expected no open port for an empty list")
	}
}

func TestDetectProxyPort(t *testing.T) {
	sys, custom := listen(t, nil), listen(t, nil)

	cfg := DefaultConfig()
	cfg.CustomPort = custom
	if p, ok := DetectProxyPort(cfg, func() int { return sys }); !ok || p != sys {
		t.Fatalf("auto mode should prefer the system proxy port: got %d %v", p, ok)
	}
	if p, ok := DetectProxyPort(cfg, func() int { return 0 }); !ok || p != custom {
		t.Fatalf("auto mode should fall back to the custom port: got %d %v", p, ok)
	}

	closed := closedPort(t)
	cfg.AutoPort, cfg.CustomPort = false, closed
	if p, ok := DetectProxyPort(cfg, func() int { return sys }); ok || p != closed {
		t.Fatalf("manual mode must stick to its port: got %d %v", p, ok)
	}
}

func httpProxyReply(conn net.Conn) {
	_, _ = bufio.NewReader(conn).ReadString('\n')
	_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
}

func socksReply(conn net.Conn) {
	greeting := make([]byte, 3)
	if _, err := io.ReadFull(conn, greeting); err == nil && greeting[0] == 0x05 {
		_, _ = conn.Write([]byte{0x05, 0x00})
	}
}

func TestDetectProxyProtocol(t *testing.T) {
	mixed := listen(t, func(conn net.Conn) {
		r := bufio.NewReader(conn)
		first, err := r.Peek(1)
		if err != nil {
			return
		}
		if first[0] == 0x05 {
			_, _ = io.ReadFull(r, make([]byte, 3))
			_, _ = conn.Write([]byte{0x05, 0x00})
			return
		}
		_, _ = r.ReadString('\n')
		_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\n\r\n")
	})
	cases := []struct {
		name string
		port int
		want ProxyProtocol
	}{
		{"http", listen(t, httpProxyReply), ProtoHTTP},
		{"socks5", listen(t, socksReply), ProtoSOCKS5},
		{"mixed", mixed, ProtoMixed},
		{"silent", listen(t, func(conn net.Conn) { time.Sleep(2 * time.Second) }), ProtoUnknown},
		{"closed", closedPort(t), ProtoUnknown},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := DetectProxyProtocol(tc.port); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
	if !ProtoMixed.SupportsHTTP() || !ProtoUnknown.SupportsHTTP() || ProtoSOCKS5.SupportsHTTP() {
		t.Fatal("SupportsHTTP: only a SOCKS5-only port lacks HTTP")
	}
	if got := ProxyURL(1080, ProtoSOCKS5); got != "socks5h://127.0.0.1:1080" {
		t.Fatalf("ProxyURL socks5 = %q", got)
	}
	if got := ProxyURL(7890, ProtoMixed); got != "http://127.0.0.1:7890" {
		t.Fatalf("ProxyURL mixed = %q", got)
	}
}

func TestConfigCacheReloadsOnChange(t *testing.T) {
	t.Setenv("CLAUDE_GUARD_HOME", t.TempDir())
	var cache ConfigCache

	if cache.Get().Enabled {
		t.Fatal("missing config should read as the default (disabled)")
	}
	cfg := DefaultConfig()
	cfg.Enabled = true
	if err := SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if !cache.Get().Enabled {
		t.Fatal("cache should pick up the saved config")
	}

	cfg.Enabled = false
	if err := SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}
	// Make the change visible even on file systems with coarse timestamps.
	later := time.Now().Add(2 * time.Second)
	if err := os.Chtimes(filepath.Join(os.Getenv("CLAUDE_GUARD_HOME"), "config.json"), later, later); err != nil {
		t.Fatal(err)
	}
	if cache.Get().Enabled {
		t.Fatal("cache should reload after the file changed")
	}
}
