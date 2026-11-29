package core

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

var claudeEcosystemDomains = []string{
	"claude.ai",
	"claude.com",
	"clau.de",
	"anthropic.com",
	"claudeusercontent.com",
	"claudemcpcontent.com",
	"claudemcpclient.com",
	"modelcontextprotocol.io",
	"auth0.com",
	"workos.com",
	"stripe.com",
	"stripe.network",
	"stripecdn.com",
	"hcaptcha.com",
	"challenges.cloudflare.com",
	"recaptcha.net",
	"gstatic.com",
	"accounts.google.com",
	"oauth2.googleapis.com",
	"www.google.com",
	"appleid.apple.com",
	"withpersona.com",
	"intercom.io",
	"intercomcdn.com",
	"sentry.io",
	"datadoghq.com",
	"featuregates.org",
	"prodregistryv2.org",
	"growthbook.io",
	"segment.io",
	"siftscience.com",
	// Diagnostic & exit-probe endpoints
	"ipinfo.io",
	"ipwho.is",
	"ipapi.co",
	"cloudflare.com",
	"www.cloudflare.com",
}

// IsClaudeEcosystemHost reports whether host (with or without :port) belongs to Claude's
// required login/API/payment/MCP/telemetry ecosystem or Claude Guard's exit probe hosts.
func IsClaudeEcosystemHost(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return false
	}
	if strings.Contains(h, "://") {
		if u, err := url.Parse(h); err == nil && u.Host != "" {
			h = u.Host
		}
	}
	if sh, _, err := net.SplitHostPort(h); err == nil {
		h = sh
	} else if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		h = h[1 : len(h)-1]
	} else if idx := strings.LastIndexByte(h, ':'); idx > 0 && !strings.Contains(h[:idx], ":") {
		// Fallback for host:port where port might be non-numeric or trailing colon
		h = h[:idx]
	}
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	if h == "" {
		return false
	}
	if h == "1.1.1.1" {
		return true
	}
	if net.ParseIP(h) != nil {
		return false
	}
	for _, domain := range claudeEcosystemDomains {
		if h == domain || strings.HasSuffix(h, "."+domain) {
			return true
		}
	}
	return false
}

// TrafficPath returns the path to ~/.claude-guard/traffic.json.
func TrafficPath() string {
	return filepath.Join(HomeDir(), "traffic.json")
}

// TrafficStats tracks daily and cumulative bytes relayed through Claude Guard's upstream channel.
type TrafficStats struct {
	Date        string `json:"date"`
	TodayBytes  int64  `json:"todayBytes"`
	TotalBytes  int64  `json:"totalBytes"`
	AllowedReqs int64  `json:"allowedReqs"`
	BlockedReqs int64  `json:"blockedReqs"`
}

// TrafficMeter provides thread-safe accounting and persistence for TrafficStats.
type TrafficMeter struct {
	mu         sync.Mutex
	customPath string
	loadedPath string
	stats      TrafficStats
	dirty      bool
	lastSaved  time.Time
}

var defaultTrafficMeter = NewTrafficMeter()

// DefaultTrafficMeter returns the shared process-wide TrafficMeter backed by TrafficPath().
func DefaultTrafficMeter() *TrafficMeter {
	return defaultTrafficMeter
}

// NewTrafficMeter creates a TrafficMeter backed by TrafficPath().
func NewTrafficMeter() *TrafficMeter {
	return &TrafficMeter{}
}

func (m *TrafficMeter) targetPath() string {
	if m.customPath != "" {
		return m.customPath
	}
	return TrafficPath()
}

func todayDateString() string {
	return time.Now().Format("2006-01-02")
}

func (m *TrafficMeter) ensureLoadedLocked(today string) {
	p := m.targetPath()
	if m.loadedPath != p {
		m.stats = TrafficStats{}
		m.dirty = false
		m.lastSaved = time.Time{}
		if data, err := os.ReadFile(p); err == nil && len(data) > 0 {
			_ = json.Unmarshal(data, &m.stats)
		}
		m.loadedPath = p
	}
	if m.stats.Date != today {
		m.stats.Date = today
		m.stats.TodayBytes = 0
		m.dirty = true
	}
}

func (m *TrafficMeter) saveLocked() {
	p := m.targetPath()
	dir := filepath.Dir(p)
	// Never recreate HomeDir() if missing (e.g. after "还原并卸载" deleted ~/.claude-guard)
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return
	}
	data, err := json.MarshalIndent(m.stats, "", "  ")
	if err != nil {
		return
	}
	tmp := p + ".tmp"
	if os.WriteFile(tmp, data, 0o600) == nil {
		if os.Rename(tmp, p) == nil {
			m.dirty = false
			m.lastSaved = time.Now()
		}
	}
}

// AddBytes records relayed payload bytes and periodically flushes to traffic.json.
func (m *TrafficMeter) AddBytes(n int64) {
	if n <= 0 {
		return
	}
	now := time.Now()
	today := now.Format("2006-01-02")

	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked(today)
	m.stats.TodayBytes += n
	m.stats.TotalBytes += n
	m.dirty = true
	if m.lastSaved.IsZero() || now.Sub(m.lastSaved) >= time.Second {
		m.saveLocked()
	}
}

// RecordAllowed increments the allowed request counter.
func (m *TrafficMeter) RecordAllowed() {
	today := todayDateString()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked(today)
	m.stats.AllowedReqs++
	m.dirty = true
}

// RecordBlocked increments the blocked non-Claude domain counter and persists immediately.
func (m *TrafficMeter) RecordBlocked() {
	today := todayDateString()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked(today)
	m.stats.BlockedReqs++
	m.dirty = true
	m.saveLocked()
}

// Flush persists any pending traffic counters to disk if HomeDir() exists.
func (m *TrafficMeter) Flush() {
	today := todayDateString()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked(today)
	if m.dirty {
		m.saveLocked()
	}
}

// Stats returns a snapshot of current traffic counters with automatic daily rollover.
func (m *TrafficMeter) Stats() TrafficStats {
	today := todayDateString()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureLoadedLocked(today)
	return m.stats
}

// LoadTrafficStats returns the latest TrafficStats from DefaultTrafficMeter().
func LoadTrafficStats() TrafficStats {
	return DefaultTrafficMeter().Stats()
}

// WrapConn wraps an upstream net.Conn so all Read and Write bytes are accounted once into m
// and flushed to disk when the connection closes.
func (m *TrafficMeter) WrapConn(conn net.Conn) net.Conn {
	if conn == nil || m == nil {
		return conn
	}
	return &meteredConn{Conn: conn, meter: m}
}

type meteredConn struct {
	net.Conn
	meter     *TrafficMeter
	flushOnce sync.Once
}

func (c *meteredConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.meter.AddBytes(int64(n))
	}
	return n, err
}

func (c *meteredConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.meter.AddBytes(int64(n))
	}
	return n, err
}

func (c *meteredConn) CloseWrite() error {
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return nil
}

func (c *meteredConn) Close() error {
	err := c.Conn.Close()
	c.flushOnce.Do(func() {
		c.meter.Flush()
	})
	return err
}

// FormatBytes formats a byte count into a concise human-readable unit string (B / KB / MB / GB / TB).
func FormatBytes(n int64) string {
	if n <= 0 {
		return "0 B"
	}
	const (
		kb = 1024
		mb = 1024 * kb
		gb = 1024 * mb
		tb = 1024 * gb
	)
	switch {
	case n < kb:
		return fmt.Sprintf("%d B", n)
	case n < mb:
		return fmt.Sprintf("%.1f KB", float64(n)/float64(kb))
	case n < gb:
		return fmt.Sprintf("%.1f MB", float64(n)/float64(mb))
	case n < tb:
		return fmt.Sprintf("%.2f GB", float64(n)/float64(gb))
	default:
		return fmt.Sprintf("%.2f TB", float64(n)/float64(tb))
	}
}
