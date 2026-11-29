package core

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	ProfileChannelDefault  = "default"
	ProfileChannelUpstream = "upstream"
)

// AccountProfile defines an isolated Claude Desktop browser/session profile
// with its own user-data directory, optional dedicated static IP, and timezone policy.
type AccountProfile struct {
	ID           string         `json:"id"`
	Name         string         `json:"name"`
	ChannelMode  string         `json:"channelMode"` // "default" | "upstream"
	Upstream     UpstreamConfig `json:"upstream"`
	TimezoneMode string         `json:"timezoneMode"`
	CreatedAt    string         `json:"createdAt"`
	LastUsedAt   string         `json:"lastUsedAt,omitempty"`
}

// ChannelSummary returns a redacted display label for the profile's network binding.
func (p AccountProfile) ChannelSummary() string {
	if p.ChannelMode == ProfileChannelUpstream && p.Upstream.IsValid() {
		return p.Upstream.MaskedSummary()
	}
	return "跟随主通道"
}

var profilesMu sync.Mutex

// ProfilesPath returns ~/.claude-guard/profiles.json (respecting CLAUDE_GUARD_HOME).
func ProfilesPath() string {
	return filepath.Join(HomeDir(), "profiles.json")
}

// ProfileDataDir returns ~/.claude-guard/profiles/<id>/user-data for a validated profile ID,
// or an empty string if id fails path-safety validation.
func ProfileDataDir(id string) string {
	id = strings.TrimSpace(id)
	if ValidateProfileID(id) != nil {
		return ""
	}
	return filepath.Join(HomeDir(), "profiles", id, "user-data")
}

// ValidateProfileID enforces strict alphanumeric/hyphen IDs so path traversal or flag injection is impossible.
func ValidateProfileID(id string) error {
	if id == "" || len(id) > 64 {
		return fmt.Errorf("分身 ID 长度无效")
	}
	for i := 0; i < len(id); i++ {
		ch := id[i]
		isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
		if isAlphaNum {
			continue
		}
		if ch == '-' && i > 0 && i < len(id)-1 {
			continue
		}
		return fmt.Errorf("分身 ID 包含非法字符或格式不安全: %q", id)
	}
	return nil
}

func generateProfileID() string {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("prof-%d", time.Now().UnixNano()%100000000)
	}
	return "prof-" + hex.EncodeToString(b[:])
}

func normalizeProfile(p *AccountProfile) {
	p.ID = strings.TrimSpace(p.ID)
	p.Name = strings.TrimSpace(p.Name)
	if p.Name == "" {
		p.Name = "账号分身"
	}
	if p.ChannelMode != ProfileChannelUpstream {
		p.ChannelMode = ProfileChannelDefault
	}
	unsealUpstreamInPlace(&p.Upstream)
	if strings.TrimSpace(p.Upstream.Protocol) == "" {
		p.Upstream.Protocol = UpstreamProtoAuto
	}
	if strings.TrimSpace(p.Upstream.DialMode) == "" {
		p.Upstream.DialMode = DialAuto
	}
	p.TimezoneMode = strings.TrimSpace(p.TimezoneMode)
	if p.TimezoneMode == "" {
		p.TimezoneMode = TimezoneAuto
	}
	p.CreatedAt = strings.TrimSpace(p.CreatedAt)
	if p.CreatedAt == "" {
		p.CreatedAt = time.Now().Format("2006-01-02 15:04")
	}
	p.LastUsedAt = strings.TrimSpace(p.LastUsedAt)
}

// LoadProfiles reads all persisted account profiles from profiles.json, skipping any malformed IDs.
func LoadProfiles() []AccountProfile {
	profilesMu.Lock()
	defer profilesMu.Unlock()
	return loadProfilesLocked()
}

func loadProfilesLocked() []AccountProfile {
	data, err := os.ReadFile(ProfilesPath())
	if err != nil || len(data) == 0 {
		return nil
	}
	var raw []AccountProfile
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil
	}
	out := make([]AccountProfile, 0, len(raw))
	for i := range raw {
		p := raw[i]
		normalizeProfile(&p)
		if ValidateProfileID(p.ID) != nil {
			continue
		}
		out = append(out, p)
	}
	return out
}

// SaveProfiles persists the profile list to profiles.json with 0600 permissions.
func SaveProfiles(list []AccountProfile) error {
	profilesMu.Lock()
	defer profilesMu.Unlock()
	return saveProfilesLocked(list)
}

func saveProfilesLocked(list []AccountProfile) error {
	cleaned := make([]AccountProfile, 0, len(list))
	for i := range list {
		p := list[i]
		normalizeProfile(&p)
		if err := ValidateProfileID(p.ID); err != nil {
			return err
		}
		if err := sealUpstreamForDisk(&p.Upstream); err != nil {
			return err
		}
		cleaned = append(cleaned, p)
	}

	if err := os.MkdirAll(HomeDir(), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(cleaned, "", "  ")
	if err != nil {
		return err
	}
	dst := ProfilesPath()
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Chmod(dst, 0o600)
}

// UpsertProfile inserts or updates an AccountProfile (auto-assigning a safe ID if empty)
// and returns the updated profile slice.
func UpsertProfile(p AccountProfile) ([]AccountProfile, error) {
	profilesMu.Lock()
	defer profilesMu.Unlock()

	p.ID = strings.TrimSpace(p.ID)
	if p.ID == "" {
		p.ID = generateProfileID()
	}
	if err := ValidateProfileID(p.ID); err != nil {
		return nil, err
	}

	existing := loadProfilesLocked()
	replaced := false
	for i := range existing {
		if existing[i].ID == p.ID {
			if strings.TrimSpace(p.CreatedAt) == "" {
				p.CreatedAt = existing[i].CreatedAt
			}
			if strings.TrimSpace(p.LastUsedAt) == "" {
				p.LastUsedAt = existing[i].LastUsedAt
			}
			normalizeProfile(&p)
			existing[i] = p
			replaced = true
			break
		}
	}
	if !replaced {
		normalizeProfile(&p)
		existing = append(existing, p)
	}

	if err := saveProfilesLocked(existing); err != nil {
		return nil, err
	}
	return existing, nil
}

// DeleteProfile removes the profile from profiles.json and deletes its ~/.claude-guard/profiles/<id> directory.
func DeleteProfile(id string) ([]AccountProfile, error) {
	profilesMu.Lock()
	defer profilesMu.Unlock()

	id = strings.TrimSpace(id)
	if err := ValidateProfileID(id); err != nil {
		return nil, err
	}

	profilesRoot := filepath.Clean(filepath.Join(HomeDir(), "profiles"))
	profDir := filepath.Clean(filepath.Join(profilesRoot, id))
	if filepath.Dir(profDir) != profilesRoot {
		return nil, fmt.Errorf("分身目录路径越界拦截: %q", id)
	}
	_ = os.RemoveAll(profDir)

	existing := loadProfilesLocked()
	kept := make([]AccountProfile, 0, len(existing))
	for _, item := range existing {
		if item.ID == id {
			continue
		}
		kept = append(kept, item)
	}
	if len(kept) == 0 {
		if _, err := os.Stat(ProfilesPath()); os.IsNotExist(err) {
			return kept, nil
		}
	}
	if err := saveProfilesLocked(kept); err != nil {
		return nil, err
	}
	return kept, nil
}
