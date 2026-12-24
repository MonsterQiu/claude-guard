package core

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var claudeEcosystemDomains = []string{
	"claude.ai",
	"claude.com",
	"claude.app", // live previews; it is on Anthropic's list of what has to get through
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
	"accounts.youtube.com", // a step on the way through Google's sign-in
	"oauth2.googleapis.com",
	"www.google.com",
	"appleid.apple.com",
	"appleid.cdn-apple.com", // the scripts of Apple's sign-in form
	"idmsa.apple.com",
	// SSO leads to the company's own sign-in page, which may be anywhere: here are Microsoft's and Okta's.
	"login.microsoftonline.com",
	"msauth.net",
	"msftauth.net",
	"okta.com",
	"oktacdn.com",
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
	"ip.net.coffee",
	"cloudflare.com",
	"www.cloudflare.com",
	// Common IP-echo endpoints (kept on Dedicated IP so IP checks inside Claude never split-leak)
	"ipify.org",
	"ifconfig.me",
	"icanhazip.com",
	"ident.me",
	"ipecho.net",
	"checkip.amazonaws.com",
	"ipip.net",
	"webshare.io",
	"ip.sb",
	"ifconfig.co",
	"myip.com",
}

// anthropicIPPrefixes lists Anthropic's official IP CIDRs so IP-literal requests
// to Anthropic always remain locked to the Dedicated IP.
var anthropicIPPrefixes = []netip.Prefix{
	netip.MustParsePrefix("160.79.104.0/21"),
	netip.MustParsePrefix("2607:6bc0::/32"),
}

// claudeSites are the sites, with their subdomains, on which people sign in to Claude and use it.
var claudeSites = []string{"claude.ai", "claude.com", "claude.app", "clau.de", "anthropic.com"}

// claudeCoreHosts are the sites Claude cannot do without, and which are known to be up. Whether a
// proxy or a node works for Claude is judged by them alone: any other site may be down, slow or
// blocked by itself, which is no reason to move Claude to another exit.
var claudeCoreHosts = map[string]bool{
	"claude.ai":             true,
	"claude.com":            true,
	"api.anthropic.com":     true,
	"platform.claude.com":   true,
	"console.anthropic.com": true,
}

// isClaudeCoreHost reports whether host (with or without :port) is one of claudeCoreHosts.
func isClaudeCoreHost(host string) bool {
	return claudeCoreHosts[bareHost(host)]
}

// bareHost returns the lowercase host name or IP in host, which may be a URL or carry a port.
func bareHost(host string) string {
	h := strings.TrimSpace(host)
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
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
}

// IsClaudeEcosystemHost reports whether host (with or without :port) belongs to Claude's
// required login/API/payment/MCP/telemetry ecosystem or Furci's exit probe hosts.
func IsClaudeEcosystemHost(host string) bool {
	h := bareHost(host)
	if h == "" {
		return false
	}
	if ip, err := netip.ParseAddr(h); err == nil {
		ip = ip.Unmap()
		if ip == netip.AddrFrom4([4]byte{1, 1, 1, 1}) {
			return true
		}
		for _, pfx := range anthropicIPPrefixes {
			if pfx.Contains(ip) {
				return true
			}
		}
		return false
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

// ClaudeLink returns the link that text consists of if it is an https one to a site of Claude's, as
// the sign-in link of Claude Code or of an e-mail, and "" otherwise.
func ClaudeLink(text string) string {
	if len(text) > 8<<10 {
		return "" // a document, not a link
	}
	link := strings.Join(strings.Fields(text), "") // a terminal breaks a long link into lines
	// Browsers and Go do not read every malformed link alike, so it has to be a proper one.
	if strings.ContainsFunc(link, func(r rune) bool { return r <= ' ' || r > '~' || strings.ContainsRune("\"<>\\^`{|}", r) }) {
		return ""
	}
	u, err := url.Parse(link)
	if err != nil || u.Scheme != "https" || u.User != nil {
		return ""
	}
	host := strings.ToLower(u.Host)
	for _, site := range claudeSites {
		if host == site || strings.HasSuffix(host, "."+site) {
			return link
		}
	}
	return ""
}

// TrafficPath returns the path to ~/.furci/traffic.json.
func TrafficPath() string {
	return filepath.Join(HomeDir(), "traffic.json")
}

// TrafficStats tracks daily and cumulative bytes relayed through Furci's upstream channel.
type TrafficStats struct {
	Date        string `json:"date"`
	TodayBytes  int64  `json:"todayBytes"`
	TotalBytes  int64  `json:"totalBytes"`
	AllowedReqs int64  `json:"allowedReqs"`
	BlockedReqs int64  `json:"blockedReqs"`
}

// trafficSaveInterval is how often counting writes traffic.json at most.
// The panel reads the meter in memory, so the file only has to survive a
// restart; Flush, which the relay calls as it stops, writes the rest.
const trafficSaveInterval = 10 * time.Second

// TrafficMeter provides thread-safe accounting and persistence for TrafficStats.
//
// Every read and write of every relayed connection counts into it, so the
// counting is lock-free: atomics hold what was counted since the last fold,
// and folding them in (and writing the file) happens on Stats, Flush and at
// most every trafficSaveInterval, never under a lock connections wait on.
//
// Several processes may count into one traffic.json: the panel's relay, and
// the relay a terminal claude starts for itself when the panel is not
// running. So a meter keeps what it counted apart from what the file held
// (delta and base), and saving adds its delta to the file as it is then
// rather than overwriting the file with its own totals.
type TrafficMeter struct {
	pendingBytes   atomic.Int64
	pendingAllowed atomic.Int64
	pendingBlocked atomic.Int64
	nextSave       atomic.Int64 // UnixNano when counting next saves

	mu         sync.Mutex // guards base/delta folding and file persistence
	customPath string
	loadedPath string       // the file base was read from
	base       TrafficStats // the file as last read or written
	delta      trafficDelta // counted here and not yet saved
}

type trafficDelta struct {
	bytes, allowed, blocked int64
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

// foldLocked moves what was counted since the last fold into m.delta.
func (m *TrafficMeter) foldLocked() {
	m.delta.bytes += m.pendingBytes.Swap(0)
	m.delta.allowed += m.pendingAllowed.Swap(0)
	m.delta.blocked += m.pendingBlocked.Swap(0)
}

// syncBaseLocked reads traffic.json so counts saved by another process (even
// within the same filesystem timestamp tick or with identical byte length) are
// always observed. A missing file counts as empty, as after "还原并卸载".
func (m *TrafficMeter) syncBaseLocked() {
	p := m.targetPath()
	data, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) || m.loadedPath != p {
			m.base = TrafficStats{}
		}
		m.loadedPath = p
		return
	}
	var base TrafficStats
	if len(data) > 0 && json.Unmarshal(data, &base) == nil {
		m.base = base
	} else if m.loadedPath != p {
		m.base = TrafficStats{}
	}
	m.loadedPath = p
}

// viewLocked returns the file's counts with this meter's unsaved ones added,
// starting today's count afresh on a new day.
func (m *TrafficMeter) viewLocked() TrafficStats {
	s := m.base
	if today := todayDateString(); s.Date != today {
		s.Date, s.TodayBytes = today, 0
	}
	s.TodayBytes += m.delta.bytes
	s.TotalBytes += m.delta.bytes
	s.AllowedReqs += m.delta.allowed
	s.BlockedReqs += m.delta.blocked
	return s
}

// writeTrafficFile saves stats to path atomically, and reports whether it did.
func writeTrafficFile(path string, stats TrafficStats) bool {
	// Never recreate HomeDir() if missing (e.g. after "还原并卸载" deleted ~/.furci)
	dir := filepath.Dir(path)
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return false
	}
	data, err := json.MarshalIndent(stats, "", "  ")
	if err != nil {
		return false
	}
	return WriteFileAtomic(path, data, 0o600) == nil
}

// maybeSave flushes when trafficSaveInterval has passed since counting last did.
func (m *TrafficMeter) maybeSave() {
	now := time.Now().UnixNano()
	due := m.nextSave.Load()
	if now < due || !m.nextSave.CompareAndSwap(due, now+int64(trafficSaveInterval)) {
		return
	}
	m.Flush()
}

// AddBytes records relayed payload bytes; they reach traffic.json within trafficSaveInterval.
func (m *TrafficMeter) AddBytes(n int64) {
	if n <= 0 {
		return
	}
	m.pendingBytes.Add(n)
	m.maybeSave()
}

// RecordAllowed increments the allowed request counter.
func (m *TrafficMeter) RecordAllowed() {
	m.pendingAllowed.Add(1)
	m.maybeSave()
}

// RecordBlocked increments the blocked non-Claude domain counter.
func (m *TrafficMeter) RecordBlocked() {
	m.pendingBlocked.Add(1)
	m.maybeSave()
}

// Flush adds this meter's unsaved counts to traffic.json as it is now, if
// HomeDir() exists. Holding m.mu keeps Stats linearizable with Flush (no
// double-counting window) while AddBytes/RecordAllowed/RecordBlocked stay lock-free.
func (m *TrafficMeter) Flush() {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.foldLocked()
	m.syncBaseLocked()
	merged, path := m.viewLocked(), m.targetPath()
	if m.delta == (trafficDelta{}) && merged.Date == m.base.Date {
		return
	}
	if !writeTrafficFile(path, merged) {
		return
	}
	m.delta = trafficDelta{}
	m.base, m.loadedPath = merged, path
}

// Stats returns the counts of every process sharing traffic.json, this
// meter's unsaved ones included, with automatic daily rollover.
func (m *TrafficMeter) Stats() TrafficStats {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.foldLocked()
	m.syncBaseLocked()
	return m.viewLocked()
}

// LoadTrafficStats returns the latest TrafficStats from DefaultTrafficMeter().
func LoadTrafficStats() TrafficStats {
	return DefaultTrafficMeter().Stats()
}

// WrapConn wraps an upstream net.Conn so all Read and Write bytes are accounted once into m.
func (m *TrafficMeter) WrapConn(conn net.Conn) net.Conn {
	if conn == nil || m == nil {
		return conn
	}
	return &meteredConn{Conn: conn, meter: m}
}

type meteredConn struct {
	net.Conn
	meter *TrafficMeter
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
	c.meter.maybeSave()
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
