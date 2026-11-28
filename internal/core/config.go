package core

import (
	"encoding/json"
	"os"
	"path/filepath"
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

func LoadConfig() Config {
	cfg := DefaultConfig()
	data, err := os.ReadFile(ConfigPath())
	if err != nil {
		return cfg
	}
	_ = json.Unmarshal(data, &cfg)
	if cfg.SafeTimezone == "" {
		cfg.SafeTimezone = "Asia/Singapore"
	}
	if cfg.CustomPort <= 0 || cfg.CustomPort > 65535 {
		cfg.CustomPort = 7890
	}
	return cfg
}

func SaveConfig(cfg Config) error {
	dir := HomeDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if cfg.SafeTimezone == "" {
		cfg.SafeTimezone = "Asia/Singapore"
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	tmp := ConfigPath() + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, ConfigPath())
}
