package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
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

// ConfigCache returns the persisted config, re-reading the file only when its
// modification time or size changes, so hot loops cost a single stat. The
// CLI (`claude-guard on/off`) writes the same file from another process,
// which the stat picks up.
type ConfigCache struct {
	mu    sync.Mutex
	valid bool
	mod   time.Time
	size  int64
	cfg   Config
}

func (c *ConfigCache) Get() Config {
	st, err := os.Stat(ConfigPath())
	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.valid = false
		return LoadConfig()
	}
	if c.valid && st.ModTime().Equal(c.mod) && st.Size() == c.size {
		return c.cfg
	}
	c.cfg, c.mod, c.size, c.valid = LoadConfig(), st.ModTime(), st.Size(), true
	return c.cfg
}
