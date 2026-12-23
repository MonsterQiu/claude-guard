package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// HomeDir resolves the state directory (~/.furci by default, overridable via FURCI_HOME).
func HomeDir() string {
	if env := os.Getenv("FURCI_HOME"); env != "" {
		return env
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ".furci"
	}
	return filepath.Join(home, ".furci")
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
	unsealUpstreamInPlace(&cfg.Upstream)
	unsealUpstreamInPlace(&cfg.BackupUpstream)
	if strings.TrimSpace(cfg.Upstream.Protocol) == "" {
		cfg.Upstream.Protocol = UpstreamProtoAuto
	}
	if strings.TrimSpace(cfg.Upstream.DialMode) == "" {
		cfg.Upstream.DialMode = DialAuto
	}
	if strings.TrimSpace(cfg.BackupUpstream.Protocol) == "" {
		cfg.BackupUpstream.Protocol = UpstreamProtoAuto
	}
	if strings.TrimSpace(cfg.BackupUpstream.DialMode) == "" {
		cfg.BackupUpstream.DialMode = DialAuto
	}
	if len(cfg.UpstreamPool) > 0 {
		cleaned := make([]UpstreamConfig, 0, len(cfg.UpstreamPool))
		for _, item := range cfg.UpstreamPool {
			unsealUpstreamInPlace(&item)
			if strings.TrimSpace(item.Protocol) == "" {
				item.Protocol = UpstreamProtoAuto
			}
			if strings.TrimSpace(item.DialMode) == "" {
				item.DialMode = DialAuto
			}
			if item.IsValid() || strings.TrimSpace(item.SealedSecret) != "" {
				cleaned = append(cleaned, item)
			}
		}
		if len(cleaned) > 0 {
			cfg.UpstreamPool = cleaned
		} else {
			cfg.UpstreamPool = nil
		}
	}
	cfg.ExpiresAt = strings.TrimSpace(cfg.ExpiresAt)
	cfg.SubscriptionURL = strings.TrimSpace(cfg.SubscriptionURL)
	cfg.UpdateURL = strings.TrimSpace(cfg.UpdateURL)
	cfg.UpdatePublicKey = strings.TrimSpace(cfg.UpdatePublicKey)
	if strings.TrimSpace(cfg.TimezoneMode) == "" {
		cfg.TimezoneMode = TimezoneAuto
	}
	if cfg.CustomPort <= 0 || cfg.CustomPort > 65535 || IsGuardRelayPort(cfg.CustomPort) {
		cfg.CustomPort = 7890
	}
	if cfg.FastTerminalLaunch == nil {
		fastLaunch := true
		cfg.FastTerminalLaunch = &fastLaunch
	}
}

func LoadConfig() Config {
	cfg, _ := readConfig()
	return cfg
}

// readConfig returns the persisted config, or the default one and an error if it cannot be read.
// On Windows that happens for a moment while another process replaces or scans the file, so it
// tries again: taken for the user's own, the default config would turn protection off and, once
// saved, lose their nodes.
func readConfig() (Config, error) {
	data, err := os.ReadFile(ConfigPath())
	for range 5 {
		if err == nil || os.IsNotExist(err) {
			break
		}
		time.Sleep(40 * time.Millisecond)
		data, err = os.ReadFile(ConfigPath())
	}
	cfg := DefaultConfig()
	if err != nil {
		return cfg, err
	}
	err = json.Unmarshal(data, &cfg)
	normalizeConfig(&cfg)
	return cfg, err
}

func SaveConfig(cfg Config) error {
	dir := HomeDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	cfg.UpstreamPool = slices.Clone(cfg.UpstreamPool)
	normalizeConfig(&cfg)
	if err := sealUpstreamForDisk(&cfg.Upstream); err != nil {
		return err
	}
	if err := sealUpstreamForDisk(&cfg.BackupUpstream); err != nil {
		return err
	}
	for i := range cfg.UpstreamPool {
		if err := sealUpstreamForDisk(&cfg.UpstreamPool[i]); err != nil {
			return err
		}
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return WriteFileAtomic(ConfigPath(), data, 0o600)
}

// ConfigCache returns the persisted config, re-reading the file only when its
// modification time or size changes, so hot watchdog loops cost a single stat.
type ConfigCache struct {
	mu    sync.Mutex
	valid bool
	mod   time.Time
	size  int64
	cfg   Config
}

func (c *ConfigCache) Get() Config {
	cfg, _ := c.Read()
	return cfg
}

// Read is Get with an error if the config cannot be read right now. It then returns the last one
// that could, or the default one if there is none any more.
func (c *ConfigCache) Read() (Config, error) {
	st, err := os.Stat(ConfigPath())
	c.mu.Lock()
	defer c.mu.Unlock()
	if err == nil && c.valid && st.ModTime().Equal(c.mod) && st.Size() == c.size {
		return c.cfg, nil
	}
	cfg, readErr := readConfig()
	switch {
	case readErr == nil && err == nil:
		c.cfg, c.mod, c.size, c.valid = cfg, st.ModTime(), st.Size(), true
	case os.IsNotExist(readErr):
		c.valid = false
	case readErr != nil && c.valid:
		return c.cfg, readErr
	}
	return cfg, readErr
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
	_ = WriteFileAtomic(RelayStatePath(), data, 0o600)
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

// FrozenStatePath is where the guard notes that it froze Claude Desktop, so
// that a guard starting again after a crash or a forced quit knows Claude may
// still be stopped: no one else would ever resume it.
func FrozenStatePath() string {
	return filepath.Join(HomeDir(), "frozen")
}

// MarkClaudeFrozen records why the guard froze Claude Desktop. It never
// recreates ~/.furci after "还原并卸载" removed it.
func MarkClaudeFrozen(reason string) {
	markFrozen(FrozenStatePath(), reason)
}

func markFrozen(path, reason string) {
	if st, err := os.Stat(HomeDir()); err != nil || !st.IsDir() {
		return
	}
	_ = WriteFileAtomic(path, []byte(reason), 0o600)
}

// ClearClaudeFrozen records that Claude Desktop runs again.
func ClearClaudeFrozen() {
	_ = os.Remove(FrozenStatePath())
}

// ClaudeFrozenMark reports whether a freeze is on record, and its reason.
func ClaudeFrozenMark() (reason string, ok bool) {
	return readFrozenMark(FrozenStatePath())
}

func readFrozenMark(path string) (reason string, ok bool) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return string(data), true
}

// DuetFrozenStatePath is where the guard notes that it stopped Claude Duet, see FrozenStatePath.
func DuetFrozenStatePath() string {
	return filepath.Join(HomeDir(), "frozen-duet")
}

// MarkDuetFrozen records why the guard stopped Claude Duet.
func MarkDuetFrozen(reason string) {
	markFrozen(DuetFrozenStatePath(), reason)
}

// ClearDuetFrozen records that Claude Duet runs again.
func ClearDuetFrozen() {
	_ = os.Remove(DuetFrozenStatePath())
}

// DuetFrozenMark reports whether a stop of Claude Duet is on record, and its reason.
func DuetFrozenMark() (reason string, ok bool) {
	return readFrozenMark(DuetFrozenStatePath())
}
