package core

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func randTestToken(t *testing.T, bytesLen int) string {
	t.Helper()
	buf := make([]byte, bytesLen)
	if _, err := rand.Read(buf); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	return hex.EncodeToString(buf)
}

func TestFastTerminalLaunchDefaultAndPersistence(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("FURCI_HOME", tmp)
	t.Setenv("FURCI_SKIP_RC", "1")

	var zero Config
	if !zero.FastTerminalLaunchEnabled() {
		t.Fatal("zero Config should default FastTerminalLaunchEnabled() to true")
	}
	def := DefaultConfig()
	if !def.FastTerminalLaunchEnabled() {
		t.Fatal("DefaultConfig() should enable FastTerminalLaunch by default")
	}

	// Simulate upgrading from a v1.3.0 config.json that has no fastTerminalLaunch key.
	legacyJSON := `{"enabled":true,"channelMode":"local","customPort":7890}`
	if err := os.WriteFile(ConfigPath(), []byte(legacyJSON), 0o600); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}
	loadedLegacy := LoadConfig()
	if !loadedLegacy.FastTerminalLaunchEnabled() {
		t.Fatal("legacy config without fastTerminalLaunch should default to true")
	}

	loadedLegacy.SetFastTerminalLaunch(false)
	if err := SaveConfig(loadedLegacy); err != nil {
		t.Fatalf("SaveConfig(false): %v", err)
	}
	reloadedOff := LoadConfig()
	if reloadedOff.FastTerminalLaunchEnabled() {
		t.Fatal("expected FastTerminalLaunchEnabled() == false after saving false")
	}

	reloadedOff.SetFastTerminalLaunch(true)
	if err := SaveConfig(reloadedOff); err != nil {
		t.Fatalf("SaveConfig(true): %v", err)
	}
	if !LoadConfig().FastTerminalLaunchEnabled() {
		t.Fatal("expected FastTerminalLaunchEnabled() == true after saving true")
	}
}

func TestSaveVerifiedExitNeverRecreatesMissingHomeDir(t *testing.T) {
	missingHome := filepath.Join(t.TempDir(), "uninstalled-guard-home")
	t.Setenv("FURCI_HOME", missingHome)
	t.Setenv("FURCI_SKIP_RC", "1")

	cfg := DefaultConfig()
	exit := ExitInfo{
		Reachable:   true,
		MaskedIP:    "198.51.100.*.*",
		CountryCode: "US",
		CountryName: "美国",
		Timezone:    "America/Los_Angeles",
		Protocol:    ProtoMixed,
	}
	if err := SaveVerifiedExit(cfg, 7890, exit); err != nil {
		t.Fatalf("SaveVerifiedExit on missing dir returned error: %v", err)
	}
	if _, err := os.Stat(missingHome); !os.IsNotExist(err) {
		t.Fatalf("SaveVerifiedExit must never recreate missing HomeDir, stat err=%v", err)
	}
}

func TestSaveVerifiedExitRejectsNonCompliantAndPureSOCKS5(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("FURCI_HOME", tmp)
	t.Setenv("FURCI_SKIP_RC", "1")

	cfg := DefaultConfig()
	cases := []struct {
		name string
		mode string
		exit ExitInfo
	}{
		{
			name: "unreachable",
			mode: ChannelLocal,
			exit: ExitInfo{Reachable: false, CountryCode: "US", Protocol: ProtoHTTP},
		},
		{
			name: "restricted_flag",
			mode: ChannelLocal,
			exit: ExitInfo{Reachable: true, Restricted: true, CountryCode: "HK", Protocol: ProtoHTTP},
		},
		{
			name: "restricted_country_code",
			mode: ChannelLocal,
			exit: ExitInfo{Reachable: true, Restricted: false, CountryCode: "CN", Protocol: ProtoHTTP},
		},
		{
			name: "local_socks5_only",
			mode: ChannelLocal,
			exit: ExitInfo{Reachable: true, Restricted: false, CountryCode: "US", Protocol: ProtoSOCKS5},
		},
	}

	for _, tc := range cases {
		cfg.ChannelMode = tc.mode
		if err := SaveVerifiedExit(cfg, 7890, tc.exit); err != nil {
			t.Fatalf("%s: unexpected error: %v", tc.name, err)
		}
		if _, err := os.Stat(VerifiedExitPath()); !os.IsNotExist(err) {
			t.Fatalf("%s: verified_exit.json must not be written for non-compliant exit", tc.name)
		}
	}
}

func TestVerifiedExitRoundTripSealingAndInvalidations(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("FURCI_HOME", tmp)
	t.Setenv("FURCI_SKIP_RC", "1")

	origNow := fastCheckNow
	baseTime := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	now := baseTime
	fastCheckNow = func() time.Time { return now }
	defer func() { fastCheckNow = origNow }()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen loopback: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	u1 := "u_" + randTestToken(t, 6)
	p1 := "p_" + randTestToken(t, 10)
	u2 := "b_" + randTestToken(t, 6)
	p2 := "q_" + randTestToken(t, 10)

	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.ChannelMode = ChannelUpstream
	cfg.Upstream = UpstreamConfig{
		Protocol: UpstreamProtoSOCKS5,
		Host:     "198.51.100.10",
		Port:     1080,
		Username: u1,
		Password: p1,
		DialMode: DialAuto,
		Bundled:  true,
	}
	cfg.BackupUpstream = UpstreamConfig{
		Protocol: UpstreamProtoHTTP,
		Host:     "203.0.113.20",
		Port:     8080,
		Username: u2,
		Password: p2,
		DialMode: DialAuto,
		Bundled:  true,
	}

	fpBeforeSave := ComputeUpstreamFingerprint(cfg)
	if len(fpBeforeSave) != 32 {
		t.Fatalf("expected 32-char hex fingerprint, got %q", fpBeforeSave)
	}
	if err := SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	cfgLoaded := LoadConfig()
	if got := ComputeUpstreamFingerprint(cfgLoaded); got != fpBeforeSave {
		t.Fatalf("fingerprint changed across SaveConfig/LoadConfig: %q vs %q", got, fpBeforeSave)
	}
	sealedCopy, err := SealBundledUpstream(cfg.Upstream)
	if err != nil {
		t.Fatalf("SealBundledUpstream: %v", err)
	}
	cfgDiskLike := cfg
	cfgDiskLike.Upstream = sealedCopy
	if got := ComputeUpstreamFingerprint(cfgDiskLike); got != fpBeforeSave {
		t.Fatalf("fingerprint changed for sealed UpstreamConfig: %q vs %q", got, fpBeforeSave)
	}

	rawIP := "192.0.2.88"
	exit := ExitInfo{
		Reachable:     true,
		RawIP:         rawIP,
		MaskedIP:      MaskIP(rawIP),
		CountryCode:   "US",
		CountryName:   "美国",
		Timezone:      "America/New_York",
		Org:           "AS7922 Residential Example",
		NodeType:      "isp",
		NodeLabel:     "ISP 住宅",
		Restricted:    false,
		Message:       "出口地区受支持",
		LatencyMillis: 128,
		Protocol:      ProtoMixed,
	}

	if err := SaveVerifiedExit(cfgLoaded, port, exit); err != nil {
		t.Fatalf("SaveVerifiedExit: %v", err)
	}

	st, err := os.Stat(VerifiedExitPath())
	if err != nil {
		t.Fatalf("stat verified_exit.json: %v", err)
	}
	if runtime.GOOS != "windows" && st.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 permissions on verified_exit.json, got %o", st.Mode().Perm())
	}

	rawBytes, err := os.ReadFile(VerifiedExitPath())
	if err != nil {
		t.Fatalf("read verified_exit.json: %v", err)
	}
	diskStr := string(rawBytes)
	for _, secret := range []string{u1, p1, u2, p2, "198.51.100.10", "203.0.113.20", rawIP} {
		if strings.Contains(diskStr, secret) {
			t.Fatalf("verified_exit.json leaked sensitive string %q: %s", secret, diskStr)
		}
	}

	// Fresh within 60s and local port open -> fast hit.
	now = baseTime.Add(59 * time.Second)
	got, ok := LoadFreshVerifiedExit(cfgLoaded, port, "", DefaultVerifiedExitMaxAge)
	if !ok {
		t.Fatal("expected fresh verified exit hit at 59s")
	}
	if got.CountryCode != "US" || got.Timezone != "America/New_York" || got.NodeLabel != "ISP 住宅" || got.RawIP != "" {
		t.Fatalf("unexpected loaded ExitInfo: %+v", got)
	}

	// Lightweight trace refresh without Org preserves richer Org & city Timezone for same IP/country.
	now = baseTime.Add(60 * time.Second)
	traceRefresh := ExitInfo{
		Reachable:   true,
		MaskedIP:    MaskIP(rawIP),
		CountryCode: "US",
		CountryName: "美国",
		Timezone:    "America/Los_Angeles",
		Protocol:    ProtoMixed,
	}
	if err := SaveVerifiedExit(cfgLoaded, port, traceRefresh); err != nil {
		t.Fatalf("SaveVerifiedExit(traceRefresh): %v", err)
	}
	gotPreserved, ok := LoadFreshVerifiedExit(cfgLoaded, port, "", DefaultVerifiedExitMaxAge)
	if !ok || gotPreserved.Timezone != "America/New_York" || gotPreserved.Org != "AS7922 Residential Example" {
		t.Fatalf("expected preserved city TZ and ASN Org, got %+v (ok=%v)", gotPreserved, ok)
	}

	// Stale (>60s) -> miss.
	now = baseTime.Add(121 * time.Second)
	if _, ok := LoadFreshVerifiedExit(cfgLoaded, port, "", DefaultVerifiedExitMaxAge); ok {
		t.Fatal("expected stale verified exit at >60s to miss")
	}

	// Re-save at current time, then test mismatches.
	if err := SaveVerifiedExit(cfgLoaded, port, exit); err != nil {
		t.Fatalf("SaveVerifiedExit: %v", err)
	}
	if _, ok := LoadFreshVerifiedExit(cfgLoaded, port+1, "", DefaultVerifiedExitMaxAge); ok {
		t.Fatal("expected port mismatch to miss")
	}
	cfgLocal := cfgLoaded
	cfgLocal.ChannelMode = ChannelLocal
	if _, ok := LoadFreshVerifiedExit(cfgLocal, port, "", DefaultVerifiedExitMaxAge); ok {
		t.Fatal("expected ChannelMode mismatch to miss")
	}
	cfgChangedPass := cfgLoaded
	cfgChangedPass.Upstream.Password = "rotated_" + randTestToken(t, 8)
	if _, ok := LoadFreshVerifiedExit(cfgChangedPass, port, "", DefaultVerifiedExitMaxAge); ok {
		t.Fatal("expected UpstreamFingerprint mismatch to miss")
	}

	// Closing the loopback port must invalidate instantaneously (<40ms) and remove verified_exit.json.
	_ = ln.Close()
	dialStart := time.Now()
	if _, ok := LoadFreshVerifiedExit(cfgLoaded, port, "", DefaultVerifiedExitMaxAge); ok {
		t.Fatal("expected closed loopback port to invalidate verified exit immediately")
	}
	if elapsed := time.Since(dialStart); elapsed > 200*time.Millisecond {
		t.Fatalf("closed port invalidation took too long: %v", elapsed)
	}
	if _, err := os.Stat(VerifiedExitPath()); !os.IsNotExist(err) {
		t.Fatal("expected closed port check to remove stale verified_exit.json")
	}
}

// The exit is that of the local proxy it was checked through, and of no other.
func TestVerifiedExitHoldsForOneLocalProxy(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port
	cfg := Config{ChannelMode: ChannelLocal}

	const clash, surge = "127.0.0.1:7890", "127.0.0.1:6152"
	for _, tc := range []struct {
		checked, now string
		holds        bool
	}{
		{clash, clash, true},
		{clash, surge, false},
		{clash, "", false},
		{"", clash, false}, // not known, or recorded before v1.5.3
		{"", "", false},
	} {
		exit := ExitInfo{Reachable: true, CountryCode: "US", Protocol: ProtoHTTP, Via: tc.checked}
		if err := SaveVerifiedExit(cfg, port, exit); err != nil {
			t.Fatal(err)
		}
		if _, ok := LoadFreshVerifiedExit(cfg, port, tc.now, DefaultVerifiedExitMaxAge); ok != tc.holds {
			t.Errorf("checked through %q, now %q: holds = %v, want %v", tc.checked, tc.now, ok, tc.holds)
		}
	}
}
