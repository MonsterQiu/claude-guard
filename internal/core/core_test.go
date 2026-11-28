package core

import (
	"os"
	"path/filepath"
	"testing"
)

func TestMaskIP(t *testing.T) {
	if got := MaskIP("179.253.240.206"); got != "179.253.*.*" {
		t.Fatalf("expected 179.253.*.*, got %q", got)
	}
	if got := MaskIP("240a:42a2:4e00:3279::1"); got != "240a:42a2:*:*::*" {
		t.Fatalf("expected 240a:42a2:*:*::*, got %q", got)
	}
	if got := MaskIP(""); got != "" {
		t.Fatalf("expected empty string, got %q", got)
	}
}

func TestIsRestrictedCountry(t *testing.T) {
	for _, cc := range []string{"CN", "hk", "MO", "RU"} {
		rest, name := IsRestrictedCountry(cc)
		if !rest || name == "" {
			t.Fatalf("expected %s to be restricted, got %v (%q)", cc, rest, name)
		}
	}
	for _, cc := range []string{"US", "JP", "SG", "TW", "GB"} {
		rest, _ := IsRestrictedCountry(cc)
		if rest {
			t.Fatalf("expected %s to be allowed", cc)
		}
	}
}

func TestConfigSaveAndLoad(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("CLAUDE_GUARD_HOME", tmp)

	cfg := DefaultConfig()
	cfg.Enabled = true
	cfg.AutoPort = false
	cfg.CustomPort = 7897
	cfg.TimezoneMode = "America/New_York"

	if err := SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}

	if _, err := os.Stat(filepath.Join(tmp, "config.json")); err != nil {
		t.Fatalf("config.json missing: %v", err)
	}

	loaded := LoadConfig()
	if !loaded.Enabled || loaded.AutoPort || loaded.CustomPort != 7897 || loaded.TimezoneMode != "America/New_York" {
		t.Fatalf("unexpected loaded config: %+v", loaded)
	}
}

func TestResolveEffectiveTimezone(t *testing.T) {
	nyExit := ExitInfo{Reachable: true, CountryCode: "US", Timezone: "America/New_York"}
	jpNoCity := ExitInfo{Reachable: true, CountryCode: "JP"}

	// 1. Auto mode uses exact ipinfo timezone when available
	cfg := DefaultConfig()
	if got := ResolveEffectiveTimezone(cfg, nyExit); got != "America/New_York" {
		t.Fatalf("expected America/New_York, got %q", got)
	}

	// 2. Auto mode falls back to country default when city timezone missing
	if got := ResolveEffectiveTimezone(cfg, jpNoCity); got != "Asia/Tokyo" {
		t.Fatalf("expected Asia/Tokyo, got %q", got)
	}

	// 3. Explicit manual preset overrides exit node timezone
	cfg.TimezoneMode = "Europe/London"
	if got := ResolveEffectiveTimezone(cfg, nyExit); got != "Europe/London" {
		t.Fatalf("expected Europe/London, got %q", got)
	}

	// 4. System mode leaves TZ empty (untouched)
	cfg.TimezoneMode = TimezoneSystem
	if got := ResolveEffectiveTimezone(cfg, nyExit); got != "" {
		t.Fatalf("expected empty TZ for system mode, got %q", got)
	}
}

func TestParseCdnCgiTrace(t *testing.T) {
	sample := "fl=1023f84\nh=1.1.1.1\nip=179.253.240.206\nloc=us\nvisit_scheme=https\n"
	ip, loc := parseCdnCgiTrace(sample)
	if ip != "179.253.240.206" || loc != "US" {
		t.Fatalf("unexpected trace parse: ip=%q loc=%q", ip, loc)
	}
}
