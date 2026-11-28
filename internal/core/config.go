package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
)

// HomeDir resolves the state directory (~/.claude-guard by default, overridable via CLAUDE_GUARD_HOME).
func HomeDir() string {
	if env := os.Getenv("CLAUDE_GUARD_HOME"); env != "" {
		return env
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".claude-guard"
	}
	return filepath.Join(home, ".claude-guard")
}

func BinDir() string {
	return filepath.Join(HomeDir(), "bin")
}

func ConfigPath() string {
	return filepath.Join(HomeDir(), "config.json")
}

func RelayStatePath() string {
	return filepath.Join(HomeDir(), "relay.json")
}

func EventsPath() string {
	return filepath.Join(HomeDir(), "events.jsonl")
}

func normalizeConfig(cfg *Config) {
	if cfg.ChannelMode != ChannelUpstream {
		cfg.ChannelMode = ChannelLocal
	}
	if strings.TrimSpace(cfg.Upstream.Protocol) == "" {
		cfg.Upstream.Protocol = UpstreamProtoAuto
	}
	if strings.TrimSpace(cfg.Upstream.DialMode) == "" {
		cfg.Upstream.DialMode = DialAuto
	}
	if strings.TrimSpace(cfg.TimezoneMode) == "" {
		cfg.TimezoneMode = TimezoneAuto
	}
	if cfg.CustomPort <= 0 || cfg.CustomPort > 65535 || IsGuardRelayPort(cfg.CustomPort) {
		cfg.CustomPort = 7890
	}
}

func LoadConfig() Config {
	cfg := DefaultConfig()
	data, err := os.ReadFile(ConfigPath())
	if err != nil {
		return cfg
	}
	_ = json.Unmarshal(data, &cfg)
	normalizeConfig(&cfg)
	return cfg
}

func SaveConfig(cfg Config) error {
	dir := HomeDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	normalizeConfig(&cfg)
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := ConfigPath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, ConfigPath())
}

// RelayState tracks the active loopback relay port hosted by the resident tray app so CLI shims can reuse it.
type RelayState struct {
	Port        int    `json:"port"`
	PID         int    `json:"pid"`
	UpstreamKey string `json:"upstreamKey"`
}

func SaveRelayState(st RelayState) {
	_ = os.MkdirAll(HomeDir(), 0o755)
	data, err := json.Marshal(st)
	if err != nil {
		return
	}
	tmp := RelayStatePath() + ".tmp"
	if os.WriteFile(tmp, data, 0o600) == nil {
		_ = os.Rename(tmp, RelayStatePath())
	}
}

func LoadRelayState() (RelayState, bool) {
	var st RelayState
	data, err := os.ReadFile(RelayStatePath())
	if err != nil {
		return st, false
	}
	if json.Unmarshal(data, &st) != nil || st.Port <= 0 {
		return st, false
	}
	return st, true
}

func ClearRelayState() {
	_ = os.Remove(RelayStatePath())
}
