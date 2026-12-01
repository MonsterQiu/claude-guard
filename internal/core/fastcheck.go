package core

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// DefaultVerifiedExitMaxAge is the maximum age for reusing a verified compliant
	// exit record during terminal `claude` CLI startup before falling back to a full probe.
	DefaultVerifiedExitMaxAge = 60 * time.Second

	// FastLoopbackDialTimeout bounds the synchronous TCP check against 127.0.0.1:<port>
	// so quitting Clash/Shadowrocket or stopping the relay invalidates cached state immediately.
	FastLoopbackDialTimeout = 40 * time.Millisecond

	maxFutureClockSkewMs = 5000
)

var fastCheckNow = time.Now

// VerifiedExitRecord caches a recently verified compliant exit on disk (0600) so
// rapid terminal `claude` invocations skip redundant remote geo probes while the
// local proxy/relay port remains open and configuration/network has not changed.
type VerifiedExitRecord struct {
	CheckedAtUnixMs     int64    `json:"checkedAtUnixMs"`
	Exit                ExitInfo `json:"exit"`
	ChannelMode         string   `json:"channelMode"`
	ProxyPort           int      `json:"proxyPort"`
	UpstreamFingerprint string   `json:"upstreamFingerprint"`
}

// VerifiedExitPath returns ~/.claude-guard/verified_exit.json (respecting CLAUDE_GUARD_HOME).
func VerifiedExitPath() string {
	return filepath.Join(HomeDir(), "verified_exit.json")
}

func canonicalChannelMode(mode string) string {
	if strings.TrimSpace(mode) == ChannelUpstream {
		return ChannelUpstream
	}
	return ChannelLocal
}

func canonicalUpstreamIdentity(u UpstreamConfig) string {
	if !u.IsValid() && strings.TrimSpace(u.SealedSecret) != "" {
		if unsealed, err := UnsealUpstreamSecret(u.SealedSecret); err == nil {
			u = unsealed
		}
	}
	proto := strings.ToLower(strings.TrimSpace(u.Protocol))
	if proto == "" {
		proto = UpstreamProtoAuto
	}
	dial := strings.ToLower(strings.TrimSpace(u.DialMode))
	if dial == "" {
		dial = DialAuto
	}
	if u.IsValid() {
		return fmt.Sprintf("ep:%s|%s|%d|%s|%s|%s",
			proto,
			strings.ToLower(strings.TrimSpace(u.Host)),
			u.Port,
			u.Username,
			u.Password,
			dial,
		)
	}
	if sealed := strings.TrimSpace(u.SealedSecret); sealed != "" {
		return fmt.Sprintf("sealed:%s|%s|%s", proto, sealed, dial)
	}
	return fmt.Sprintf("empty:%s|%s", proto, dial)
}

// ComputeUpstreamFingerprint returns a deterministic SHA-256 hex prefix (32 hex chars)
// over channelMode + primary upstream + backup upstream without exposing any plaintext
// host, username, password, or token material on disk.
func ComputeUpstreamFingerprint(cfg Config) string {
	mode := canonicalChannelMode(cfg.ChannelMode)
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "cg-fastcheck-v1|%s|%s|%s",
		mode,
		canonicalUpstreamIdentity(cfg.Upstream),
		canonicalUpstreamIdentity(cfg.BackupUpstream),
	)
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:16])
}

func isCompliantExit(exit ExitInfo) bool {
	if !exit.Reachable || exit.Restricted {
		return false
	}
	if cc := strings.TrimSpace(exit.CountryCode); cc != "" {
		if restricted, _ := IsRestrictedCountry(cc); restricted {
			return false
		}
	}
	return true
}

// SaveVerifiedExit persists a compliant exit verification result to VerifiedExitPath()
// with mode 0600. It is a no-op if exit is unreachable or restricted, if port is invalid,
// or if HomeDir() does not exist (never recreating ~/.claude-guard after uninstall).
func SaveVerifiedExit(cfg Config, port int, exit ExitInfo) error {
	if port <= 0 || port > 65535 || !isCompliantExit(exit) {
		return nil
	}
	mode := canonicalChannelMode(cfg.ChannelMode)
	if mode == ChannelLocal && !exit.Protocol.SupportsHTTP() {
		return nil
	}

	dir := HomeDir()
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return nil
	}

	fp := ComputeUpstreamFingerprint(cfg)
	cleanExit := exit
	cleanExit.RawIP = ""

	// If a lightweight Cloudflare country trace (no Org/city TZ) refreshes an existing
	// record for the same masked IP + country + fingerprint, preserve richer ASN/city TZ metadata.
	if cleanExit.Org == "" {
		if prevData, err := os.ReadFile(VerifiedExitPath()); err == nil {
			var prev VerifiedExitRecord
			if json.Unmarshal(prevData, &prev) == nil &&
				prev.UpstreamFingerprint == fp &&
				prev.ProxyPort == port &&
				prev.Exit.MaskedIP != "" &&
				prev.Exit.MaskedIP == cleanExit.MaskedIP &&
				strings.EqualFold(prev.Exit.CountryCode, cleanExit.CountryCode) {
				if prev.Exit.Org != "" {
					cleanExit.Org = prev.Exit.Org
					cleanExit.NodeType = prev.Exit.NodeType
					cleanExit.NodeLabel = prev.Exit.NodeLabel
				}
				if prev.Exit.Timezone != "" && !isMainlandTimezoneName(prev.Exit.Timezone) {
					cleanExit.Timezone = prev.Exit.Timezone
				}
			}
		}
	}

	rec := VerifiedExitRecord{
		CheckedAtUnixMs:     fastCheckNow().UnixMilli(),
		Exit:                cleanExit,
		ChannelMode:         mode,
		ProxyPort:           port,
		UpstreamFingerprint: fp,
	}
	data, err := json.Marshal(rec)
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, ".verified-exit-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanupTmp := func() {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
	}
	if err := tmp.Chmod(0o600); err != nil {
		cleanupTmp()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		cleanupTmp()
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, VerifiedExitPath()); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

// ClearVerifiedExit removes verified_exit.json immediately.
func ClearVerifiedExit() {
	_ = os.Remove(VerifiedExitPath())
}

// LoadFreshVerifiedExit returns (exit, true) only when verified_exit.json exists,
// its age is within maxAge, ChannelMode + ProxyPort + UpstreamFingerprint match cfg,
// the recorded exit is reachable and non-restricted, and a live loopback TCP dial to
// 127.0.0.1:<port> succeeds within 40ms.
func LoadFreshVerifiedExit(cfg Config, port int, maxAge time.Duration) (ExitInfo, bool) {
	if port <= 0 || port > 65535 || maxAge <= 0 {
		return ExitInfo{}, false
	}
	data, err := os.ReadFile(VerifiedExitPath())
	if err != nil {
		return ExitInfo{}, false
	}
	var rec VerifiedExitRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		return ExitInfo{}, false
	}
	if rec.CheckedAtUnixMs <= 0 {
		return ExitInfo{}, false
	}

	nowMs := fastCheckNow().UnixMilli()
	ageMs := nowMs - rec.CheckedAtUnixMs
	if ageMs < -maxFutureClockSkewMs || ageMs > maxAge.Milliseconds() {
		return ExitInfo{}, false
	}

	mode := canonicalChannelMode(cfg.ChannelMode)
	if rec.ChannelMode != mode || rec.ProxyPort != port {
		return ExitInfo{}, false
	}
	if rec.UpstreamFingerprint == "" || rec.UpstreamFingerprint != ComputeUpstreamFingerprint(cfg) {
		return ExitInfo{}, false
	}
	if !isCompliantExit(rec.Exit) {
		ClearVerifiedExit()
		return ExitInfo{}, false
	}
	if mode == ChannelLocal && !rec.Exit.Protocol.SupportsHTTP() {
		return ExitInfo{}, false
	}

	if !IsLocalPortOpen(port, FastLoopbackDialTimeout) {
		ClearVerifiedExit()
		return ExitInfo{}, false
	}

	rec.Exit.RawIP = ""
	return rec.Exit, true
}
