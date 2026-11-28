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

	if err := SaveConfig(cfg); err != nil {
		t.Fatalf("SaveConfig failed: %v", err)
	}

	if _, err := os.Stat(filepath.Join(tmp, "config.json")); err != nil {
		t.Fatalf("config.json missing: %v", err)
	}

	loaded := LoadConfig()
	if !loaded.Enabled || loaded.AutoPort || loaded.CustomPort != 7897 {
		t.Fatalf("unexpected loaded config: %+v", loaded)
	}
}

func TestParseCdnCgiTrace(t *testing.T) {
	sample := "fl=1023f84\nh=1.1.1.1\nip=179.253.240.206\nloc=us\nvisit_scheme=https\n"
	ip, loc := parseCdnCgiTrace(sample)
	if ip != "179.253.240.206" || loc != "US" {
		t.Fatalf("unexpected trace parse: ip=%q loc=%q", ip, loc)
	}
}
