package core

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const (
	PresetTrailerStart = "__CG_PRESET_START__"
	PresetTrailerEnd   = "__CG_PRESET_END__"
)

// IsValid reports whether the upstream configuration has a usable host, port, and safe credentials.
func (u UpstreamConfig) IsValid() bool {
	if u.Host == "" || hasUnsafeHostChars(u.Host) || strings.ContainsAny(u.Host, "@%") {
		return false
	}
	if u.Port <= 0 || u.Port > 65535 {
		return false
	}
	if hasUnsafeHostChars(u.Username) || hasUnsafeHostChars(u.Password) {
		return false
	}
	return true
}

// Key returns a deterministic hash of the upstream endpoint & credentials to detect config changes.
func (u UpstreamConfig) Key() string {
	if !u.IsValid() && strings.TrimSpace(u.SealedSecret) != "" {
		if unsealed, err := UnsealUpstreamSecret(u.SealedSecret); err == nil {
			u = unsealed
		}
	}
	raw := fmt.Sprintf("%s|%s|%d|%s|%s|%s",
		strings.ToLower(strings.TrimSpace(u.Protocol)),
		strings.ToLower(strings.TrimSpace(u.Host)),
		u.Port,
		u.Username,
		u.Password,
		strings.ToLower(strings.TrimSpace(u.DialMode)),
	)
	sni := strings.ToLower(strings.TrimSpace(u.SNI))
	spki := strings.TrimSpace(u.SPKIPin)
	if sni != "" || spki != "" {
		raw += "|" + sni + "|" + spki
	}
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:8])
}

// IsValidProtocol reports whether proto is one of ValidProtocols.
func IsValidProtocol(proto string) bool {
	p := strings.ToLower(strings.TrimSpace(proto))
	for _, v := range ValidProtocols {
		if p == v {
			return true
		}
	}
	return false
}

// MaskedSummary formats a screenshot-safe summary of the upstream node without exposing credentials.
// When u.Bundled is true, it hides the raw Host:Port and returns "<Label> · 预置加密节点".
func (u UpstreamConfig) MaskedSummary() string {
	if u.Bundled && (u.IsValid() || strings.TrimSpace(u.SealedSecret) != "") {
		lbl := strings.TrimSpace(u.Label)
		if lbl == "" && strings.TrimSpace(u.SealedSecret) != "" {
			if unsealed, err := UnsealUpstreamSecret(u.SealedSecret); err == nil {
				lbl = strings.TrimSpace(unsealed.Label)
			}
		}
		if lbl == "" {
			lbl = "专属节点"
		}
		return fmt.Sprintf("%s · 预置加密节点", lbl)
	}
	if !u.IsValid() {
		return "未配置专属 IP"
	}
	endpoint := net.JoinHostPort(strings.TrimSpace(u.Host), strconv.Itoa(u.Port))
	if label := strings.TrimSpace(u.Label); label != "" {
		return fmt.Sprintf("%s · %s", label, endpoint)
	}
	proto := strings.ToUpper(strings.TrimSpace(u.Protocol))
	if proto == "" || proto == "AUTO" {
		return "专属节点 · " + endpoint
	}
	return fmt.Sprintf("%s · %s", proto, endpoint)
}

// FormatRedactedLine formats the upstream for pre-filling non-password fields in the editor.
func (u UpstreamConfig) HostPortString() string {
	if !u.IsValid() {
		return ""
	}
	return net.JoinHostPort(u.Host, strconv.Itoa(u.Port))
}

// ParseProxyLine parses any mainstream proxy delivery string into UpstreamConfig:
//   - socks5://<user>:<pass>@<host>:<port>  /  http(s)://<user>:<pass>@<host>:<port>
//   - <user>:<pass>@<host>:<port>
//   - <host>:<port>:<user>:<pass>
//   - [<ipv6>]:<port>:<user>:<pass>
//   - <host>:<port>
func ParseProxyLine(raw string) (UpstreamConfig, error) {
	s := strings.TrimSpace(raw)
	if idx := strings.IndexAny(s, "\r\n"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if s == "" {
		return UpstreamConfig{}, fmt.Errorf("代理内容为空")
	}
	if strings.HasPrefix(strings.ToLower(s), ActivationTokenPrefix) {
		payload, err := DecodeActivationToken(s)
		if err != nil {
			return UpstreamConfig{}, err
		}
		u := payload.Upstream
		u.Bundled = true
		return u, nil
	}

	proto := UpstreamProtoAuto
	rest := s

	if schemeIdx := strings.Index(rest, "://"); schemeIdx > 0 {
		scheme := strings.ToLower(strings.TrimSpace(rest[:schemeIdx]))
		rest = strings.TrimSpace(rest[schemeIdx+3:])
		switch scheme {
		case "http":
			proto = UpstreamProtoHTTP
		case "https":
			proto = UpstreamProtoHTTPS
		case "socks5", "socks5h", "socks":
			proto = UpstreamProtoSOCKS5
		case "socks5s", "socks5+tls":
			proto = UpstreamProtoSOCKS5S
		default:
			return UpstreamConfig{}, fmt.Errorf("暂不支持的代理协议 %q（支持 HTTP / HTTPS / SOCKS5 / SOCKS5S）", scheme)
		}
	}

	// Case 1: Bracketed IPv6 [addr]:port or [addr]:port:user:pass (checked before '@' userinfo
	// so email usernames or '@' inside passwords like [2001:db8::1]:1080:alice@corp.com:12345
	// are not misinterpreted as user:pass@corp.com:12345).
	if strings.HasPrefix(rest, "[") {
		endBracket := strings.IndexByte(rest, ']')
		if endBracket <= 1 || endBracket+2 > len(rest) || rest[endBracket+1] != ':' {
			return UpstreamConfig{}, fmt.Errorf("IPv6 代理地址格式无效")
		}
		host := rest[1:endBracket]
		after := rest[endBracket+2:]
		parts := strings.SplitN(after, ":", 3)
		portStr := parts[0]
		if len(parts) == 1 {
			portStr = stripTrailingSlashPath(portStr)
		}
		port, err := parsePort(portStr)
		if err != nil {
			return UpstreamConfig{}, err
		}
		cfg := UpstreamConfig{Protocol: proto, Host: host, Port: port, DialMode: DialAuto}
		if len(parts) >= 2 {
			cfg.Username = parts[1]
		}
		if len(parts) == 3 {
			cfg.Password = parts[2]
		}
		return cfg, nil
	}

	// Case 2: Leading host:port:user:pass (checked before LastIndexByte('@') when leading host
	// contains no '@' and port is a valid 1..65535 integer, so email usernames or passwords
	// containing '@host:port' are never hijacked by Case 3).
	if parts := strings.SplitN(rest, ":", 4); len(parts) == 4 {
		leadHost := strings.TrimSpace(parts[0])
		if leadHost != "" && !strings.Contains(leadHost, "@") && !strings.Contains(parts[1], "@") {
			if port, err := parsePort(parts[1]); err == nil {
				return UpstreamConfig{
					Protocol: proto,
					Host:     leadHost,
					Port:     port,
					Username: parts[2],
					Password: parts[3],
					DialMode: DialAuto,
				}, nil
			}
		}
	}

	// Case 3: user:pass@host:port (strip trailing '/' ONLY from hostPort so passwords
	// containing '@' or '/' are preserved intact).
	if atIdx := strings.LastIndexByte(rest, '@'); atIdx > 0 {
		userInfo := rest[:atIdx]
		hostPort := stripTrailingSlashPath(rest[atIdx+1:])
		if host, port, err := splitHostPortStrict(hostPort); err == nil {
			var user, pass string
			if colon := strings.IndexByte(userInfo, ':'); colon >= 0 {
				uDec, errU := url.PathUnescape(userInfo[:colon])
				pDec, errP := url.PathUnescape(userInfo[colon+1:])
				if errU == nil {
					user = uDec
				} else {
					user = userInfo[:colon]
				}
				if errP == nil {
					pass = pDec
				} else {
					pass = userInfo[colon+1:]
				}
			} else {
				user = userInfo
			}
			return UpstreamConfig{
				Protocol: proto,
				Host:     host,
				Port:     port,
				Username: user,
				Password: pass,
				DialMode: DialAuto,
			}, nil
		}
	}

	// Case 4: host:port or reversed user:pass:host:port
	parts := strings.SplitN(rest, ":", 4)
	switch len(parts) {
	case 2:
		port, err := parsePort(stripTrailingSlashPath(parts[1]))
		if err != nil {
			return UpstreamConfig{}, err
		}
		host := strings.TrimSpace(parts[0])
		if host == "" {
			return UpstreamConfig{}, fmt.Errorf("代理主机地址不能为空")
		}
		return UpstreamConfig{
			Protocol: proto,
			Host:     host,
			Port:     port,
			DialMode: DialAuto,
		}, nil
	case 4:
		port, err := parsePort(parts[1])
		if err != nil {
			// Also handle user:pass:host:port if someone reversed the order
			if pAlt, errAlt := parsePort(stripTrailingSlashPath(parts[3])); errAlt == nil && strings.TrimSpace(parts[2]) != "" {
				return UpstreamConfig{
					Protocol: proto,
					Host:     strings.TrimSpace(parts[2]),
					Port:     pAlt,
					Username: parts[0],
					Password: parts[1],
					DialMode: DialAuto,
				}, nil
			}
			return UpstreamConfig{}, err
		}
		host := strings.TrimSpace(parts[0])
		if host == "" {
			return UpstreamConfig{}, fmt.Errorf("代理主机地址不能为空")
		}
		return UpstreamConfig{
			Protocol: proto,
			Host:     host,
			Port:     port,
			Username: parts[2],
			Password: parts[3],
			DialMode: DialAuto,
		}, nil
	default:
		return UpstreamConfig{}, fmt.Errorf("无法识别格式，支持 host:port:账号:密码 或 socks5://账号:密码@host:port")
	}
}

func stripTrailingSlashPath(s string) string {
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		return s[:idx]
	}
	return s
}

func splitHostPortStrict(hp string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(hp))
	if err != nil {
		return "", 0, fmt.Errorf("主机与端口格式无效: %s", hp)
	}
	port, err := parsePort(portStr)
	if err != nil {
		return "", 0, err
	}
	if strings.TrimSpace(host) == "" {
		return "", 0, fmt.Errorf("代理主机地址不能为空")
	}
	return strings.TrimSpace(host), port, nil
}

func parsePort(s string) (int, error) {
	p, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || p <= 0 || p > 65535 {
		return 0, fmt.Errorf("端口号无效 (%s)，需在 1~65535 之间", s)
	}
	return p, nil
}

// ApplyPresetIfNeeded checks for a distributor-packaged preset (inside ~/.furci/preset.json,
// macOS .app Resources, sibling preset.json, or appended binary trailer on Windows) and imports
// it once per BundleID.
//
// Once an installation is already configured (OnboardingDone, valid Upstream, SubscriptionURL,
// or AppliedBundleID), ONLY filepath.Join(HomeDir(), "preset.json") is consulted so an unsigned
// external sibling file can never hijack an initialized installation. When BuiltinUpdatePublicKey
// is compiled in, preset.json is never allowed to overwrite UpdatePublicKey or UpdateURL.
func ApplyPresetIfNeeded(selfExe string) (applied bool, preset PresetBundle) {
	cfg := LoadConfig()
	alreadyConfigured := cfg.OnboardingDone ||
		cfg.Upstream.IsValid() ||
		strings.TrimSpace(cfg.SubscriptionURL) != "" ||
		strings.TrimSpace(cfg.AppliedBundleID) != ""

	var ok bool
	if alreadyConfigured {
		preset, ok = loadHomePresetBundle()
	} else {
		if p, found := loadHomePresetBundle(); found {
			preset, ok = p, true
		} else {
			preset, ok = DiscoverPresetBundle(selfExe)
		}
	}
	if !ok || !preset.Upstream.IsValid() {
		return false, PresetBundle{}
	}
	if preset.BundleID == "" {
		preset.BundleID = preset.Upstream.Key()
	}

	if cfg.AppliedBundleID == preset.BundleID {
		return false, preset
	}

	cfg.AppliedBundleID = preset.BundleID
	cfg.ChannelMode = ChannelUpstream
	if preset.ChannelMode == ChannelLocal {
		cfg.ChannelMode = ChannelLocal
	}
	cfg.Upstream = preset.Upstream
	cfg.Upstream.Bundled = true
	if cfg.Upstream.Protocol == "" {
		cfg.Upstream.Protocol = UpstreamProtoAuto
	}
	if cfg.Upstream.DialMode == "" {
		cfg.Upstream.DialMode = DialAuto
	}
	if preset.BackupUpstream.IsValid() {
		cfg.BackupUpstream = preset.BackupUpstream
		cfg.BackupUpstream.Bundled = true
		if cfg.BackupUpstream.Protocol == "" {
			cfg.BackupUpstream.Protocol = UpstreamProtoAuto
		}
		if cfg.BackupUpstream.DialMode == "" {
			cfg.BackupUpstream.DialMode = DialAuto
		}
	}
	if len(preset.UpstreamPool) > 0 {
		pool := make([]UpstreamConfig, 0, len(preset.UpstreamPool))
		for _, item := range preset.UpstreamPool {
			unsealUpstreamInPlace(&item)
			if !item.IsValid() {
				continue
			}
			item.Bundled = true
			if item.Protocol == "" {
				item.Protocol = UpstreamProtoAuto
			}
			if item.DialMode == "" {
				item.DialMode = DialAuto
			}
			pool = append(pool, item)
		}
		cfg.UpstreamPool = pool
	}
	cfg.AllowClaudeOnly = preset.AllowClaudeOnly
	if preset.ExpiresAt != "" {
		cfg.ExpiresAt = strings.TrimSpace(preset.ExpiresAt)
	}
	if preset.SubscriptionURL != "" {
		cfg.SubscriptionURL = strings.TrimSpace(preset.SubscriptionURL)
	}
	if strings.TrimSpace(BuiltinUpdatePublicKey) == "" {
		if preset.UpdateURL != "" {
			cfg.UpdateURL = strings.TrimSpace(preset.UpdateURL)
		}
		if preset.UpdatePublicKey != "" {
			cfg.UpdatePublicKey = strings.TrimSpace(preset.UpdatePublicKey)
		}
	}
	if preset.AutoEnable {
		cfg.Enabled = true
	}
	if preset.TimezoneMode != "" {
		cfg.TimezoneMode = preset.TimezoneMode
	}
	if preset.LocaleAlign != nil {
		cfg.LocaleAlign = *preset.LocaleAlign
	}
	if preset.AutoStart != nil {
		cfg.AutoStart = *preset.AutoStart
	}
	if preset.GuardDesktopLaunch != nil {
		cfg.GuardDesktopLaunch = *preset.GuardDesktopLaunch
	}
	if preset.ProtectIDEExtensions != nil {
		cfg.ProtectIDEExtensions = *preset.ProtectIDEExtensions
	}
	_ = SaveConfig(cfg)
	return true, preset
}

func loadHomePresetBundle() (PresetBundle, bool) {
	p := filepath.Join(HomeDir(), "preset.json")
	data, err := os.ReadFile(p)
	if err != nil {
		return PresetBundle{}, false
	}
	return unmarshalPresetBundle(data)
}

func isUntrustedExternalPresetDir(dir string) bool {
	cleaned := filepath.Clean(dir)
	for _, seg := range strings.Split(filepath.ToSlash(cleaned), "/") {
		if strings.EqualFold(seg, "downloads") {
			return true
		}
	}
	st, err := os.Stat(cleaned)
	if err != nil || !st.IsDir() {
		return true
	}
	// On Windows, os.Stat synthesizes POSIX mode 0777 for every writable directory
	// regardless of NTFS ACLs, so the world-writable permission bit check only applies on Unix.
	if runtime.GOOS != "windows" && st.Mode().Perm()&0o002 != 0 {
		return true
	}
	return false
}

// DiscoverPresetBundle locates a distributor preset from Resources/preset.json, sibling preset.json, or executable trailer.
func DiscoverPresetBundle(selfExe string) (PresetBundle, bool) {
	if selfExe == "" {
		selfExe, _ = os.Executable()
	}
	if selfExe == "" {
		return PresetBundle{}, false
	}
	realExe, err := filepath.EvalSymlinks(selfExe)
	if err == nil && realExe != "" {
		selfExe = realExe
	}
	exeDir := filepath.Dir(selfExe)

	// 1. Inside macOS .app bundle Resources (trusted bundle interior)
	resPath := filepath.Join(exeDir, "..", "Resources", "preset.json")
	if data, err := os.ReadFile(resPath); err == nil {
		if b, ok := unmarshalPresetBundle(data); ok {
			return b, true
		}
	}

	// 2. External sibling preset.json paths (skip Downloads or world-writable directories)
	externalCandidates := []string{
		filepath.Join(exeDir, "preset.json"),
		filepath.Join(exeDir, "..", "..", "..", "preset.json"), // Sibling to "Furci.app"
	}
	for _, p := range externalCandidates {
		if isUntrustedExternalPresetDir(filepath.Dir(p)) {
			continue
		}
		if data, err := os.ReadFile(p); err == nil {
			if b, ok := unmarshalPresetBundle(data); ok {
				return b, true
			}
		}
	}

	// 3. Fallback: inspect last 16 KB of selfExe for single-file Windows .exe trailer
	if b, ok := readTrailerPreset(selfExe); ok {
		return b, true
	}
	return PresetBundle{}, false
}

func unmarshalPresetBundle(data []byte) (PresetBundle, bool) {
	b := PresetBundle{AllowClaudeOnly: true}
	if json.Unmarshal(data, &b) != nil {
		return PresetBundle{}, false
	}
	unsealUpstreamInPlace(&b.Upstream)
	unsealUpstreamInPlace(&b.BackupUpstream)
	for i := range b.UpstreamPool {
		unsealUpstreamInPlace(&b.UpstreamPool[i])
	}
	if !b.Upstream.IsValid() && len(b.UpstreamPool) > 0 && b.UpstreamPool[0].IsValid() {
		b.Upstream = b.UpstreamPool[0]
	}
	if !b.Upstream.IsValid() {
		return PresetBundle{}, false
	}
	return b, true
}

func readTrailerPreset(exePath string) (PresetBundle, bool) {
	f, err := os.Open(exePath)
	if err != nil {
		return PresetBundle{}, false
	}
	defer f.Close()

	st, err := f.Stat()
	if err != nil || st.Size() < int64(len(PresetTrailerStart)+len(PresetTrailerEnd)+2) {
		return PresetBundle{}, false
	}
	readSize := int64(16384)
	if st.Size() < readSize {
		readSize = st.Size()
	}
	buf := make([]byte, readSize)
	if _, err := f.ReadAt(buf, st.Size()-readSize); err != nil && err != io.EOF {
		return PresetBundle{}, false
	}

	startIdx := bytes.LastIndex(buf, []byte(PresetTrailerStart))
	endIdx := bytes.LastIndex(buf, []byte(PresetTrailerEnd))
	if startIdx < 0 || endIdx <= startIdx {
		return PresetBundle{}, false
	}
	payload := bytes.TrimSpace(buf[startIdx+len(PresetTrailerStart) : endIdx])
	return unmarshalPresetBundle(payload)
}
