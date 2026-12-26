package core

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// MaxUpdateManifestBytes caps manifest responses at 1 MiB (matching mygo's MaxManifestSize).
	MaxUpdateManifestBytes = 1 << 20
	// MaxUpdateAssetBytes caps update archive/binary downloads at 512 MiB.
	MaxUpdateAssetBytes = 512 << 20

	updateAssetSigDomain    = "furci-update-asset:v1"
	updateManifestSigDomain = "furci-update-manifest:v1"

	EnvUpdateURL     = "FURCI_UPDATE_URL"
	EnvUpdatePubKey  = "FURCI_UPDATE_PUBKEY"
	EnvUpdatePrivKey = "FURCI_UPDATE_PRIVKEY"
)

// BuiltinUpdateURL and BuiltinUpdatePublicKey can be injected at release build time via -ldflags -X.
var (
	BuiltinUpdateURL       = ""
	BuiltinUpdatePublicKey = ""
)

// UpdateAsset describes a single platform release package in UpdateManifest.
//
// Canonical Signature Format (UpdateAsset.Signature):
//
//	Standard Base64 (RFC 4648, matching mygo's Ed25519 key/signature encoding) over:
//	  "furci-update-asset:v1\n<normalized_version>\n<platform>\n<lower_sha256>\n<size_decimal>\n<url>"
type UpdateAsset struct {
	URL       string `json:"url"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
	Signature string `json:"signature"`
}

// UpdateManifest describes a signed multi-platform release manifest (latest.json) suitable for
// static hosting on S3, Cloudflare R2, OSS, Nginx, or GitHub Releases.
//
// Canonical Signature Format (UpdateManifest.Signature):
//
//	Standard Base64 (RFC 4648) Ed25519 signature over:
//	  "furci-update-manifest:v1\n"
//	  "version=<normalized_version>\n"
//	  "publishedAt=<trimmed_rfc3339>\n"
//	  "notes_sha256=<sha256_hex_of_notes>\n"
//	  followed by one line per sorted platform key:
//	  "platform=<platform>\t<lower_sha256>\t<size_decimal>\t<url>\n"
type UpdateManifest struct {
	Version     string                 `json:"version"`
	PublishedAt string                 `json:"publishedAt"`
	Notes       string                 `json:"notes,omitempty"`
	Platforms   map[string]UpdateAsset `json:"platforms"`
	Signature   string                 `json:"signature"`
}

// UpdateCheckResult summarizes the result of CheckForUpdate for CLI and UI presentation.
type UpdateCheckResult struct {
	Available      bool   `json:"available"`
	CurrentVersion string `json:"currentVersion"`
	LatestVersion  string `json:"latestVersion"`
	Notes          string `json:"notes,omitempty"`
	AssetURL       string `json:"assetUrl,omitempty"`
	AssetSHA256    string `json:"assetSha256,omitempty"`
	Verified       bool   `json:"verified"`
	Summary        string `json:"summary"`
}

// UpdateRoute is the way update requests take to the update host: through the local proxy on
// LocalProxyPort when it is open, else through Dial when it is set, which reaches an address
// through the dedicated IP (RelayServer.DialUpstream), else directly. A request that the proxy or
// the dedicated IP fails, or answers with a status a proxy refuses with, is sent again directly.
type UpdateRoute struct {
	LocalProxyPort int
	Dial           func(ctx context.Context, network, addr string) (net.Conn, error)
}

// UpdateStageResult describes the outcome of StageOrApplyUpdate.
type UpdateStageResult struct {
	Applied      bool   `json:"applied"`
	StagedPath   string `json:"stagedPath"`
	TargetPath   string `json:"targetPath,omitempty"`
	NeedsRestart bool   `json:"needsRestart"`
	Summary      string `json:"summary"`
}

// GenerateUpdateKeypair generates a fresh Ed25519 keypair encoded in standard Base64
// (32-byte public key, 64-byte private key, compatible with mygo's update key format).
func GenerateUpdateKeypair() (pubKey string, privKey string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", fmt.Errorf("生成 Ed25519 更新密钥对失败: %w", err)
	}
	return base64.StdEncoding.EncodeToString(pub), base64.StdEncoding.EncodeToString(priv), nil
}

// ParseUpdatePublicKey parses a Base64 (std/raw/url) or hex-encoded 32-byte Ed25519 public key.
func ParseUpdatePublicKey(raw string) (ed25519.PublicKey, error) {
	b, err := decodeFlexibleKeyBytes(raw)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("更新公钥格式无效（需为 32 字节 Ed25519 Base64 或 Hex 公钥）")
	}
	return ed25519.PublicKey(b), nil
}

// ParseUpdatePrivateKey parses a Base64 (std/raw/url) or hex-encoded 64-byte Ed25519 private key
// (or 32-byte Ed25519 seed).
func ParseUpdatePrivateKey(raw string) (ed25519.PrivateKey, error) {
	b, err := decodeFlexibleKeyBytes(raw)
	if err != nil {
		return nil, errors.New("更新私钥格式无效")
	}
	switch len(b) {
	case ed25519.PrivateKeySize:
		priv := ed25519.PrivateKey(b)
		// Sanity-check that embedded public half matches derived seed public half.
		derived := ed25519.NewKeyFromSeed(priv.Seed())
		if subtle.ConstantTimeCompare(derived, priv) != 1 {
			return nil, errors.New("更新私钥校验失败（公私钥分量不匹配）")
		}
		return priv, nil
	case ed25519.SeedSize:
		return ed25519.NewKeyFromSeed(b), nil
	default:
		return nil, errors.New("更新私钥长度无效（需为 64 字节 Ed25519 私钥或 32 字节种子）")
	}
}

func decodeFlexibleKeyBytes(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty key")
	}
	if len(s) == 64 || len(s) == 128 {
		if b, err := hex.DecodeString(s); err == nil {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("invalid encoding")
}

// NormalizeSemver trims whitespace and strips a leading "v" or "V" prefix.
func NormalizeSemver(v string) string {
	s := strings.TrimSpace(v)
	if len(s) > 0 && (s[0] == 'v' || s[0] == 'V') {
		s = strings.TrimSpace(s[1:])
	}
	return s
}

func isSafeSemverString(norm string) bool {
	if norm == "" || len(norm) > 64 {
		return false
	}
	if norm[0] == '.' || norm[0] == '-' || norm[len(norm)-1] == '.' || norm[len(norm)-1] == '-' {
		return false
	}
	if strings.Contains(norm, "..") || strings.ContainsAny(norm, "/\\") {
		return false
	}
	for i := 0; i < len(norm); i++ {
		c := norm[i]
		isDigit := c >= '0' && c <= '9'
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if !isDigit && !isAlpha && c != '.' && c != '-' {
			return false
		}
	}
	return true
}

// CompareSemver compares semantic version strings a and b (stripping optional "v" prefixes and
// ignoring "+build" metadata), returning -1 if a < b, 0 if a == b, and +1 if a > b.
// Pre-release versions sort before their corresponding release (e.g. 1.4.0-beta.1 < 1.4.0).
func CompareSemver(a, b string) int {
	sa := NormalizeSemver(a)
	sb := NormalizeSemver(b)
	if idx := strings.IndexByte(sa, '+'); idx >= 0 {
		sa = sa[:idx]
	}
	if idx := strings.IndexByte(sb, '+'); idx >= 0 {
		sb = sb[:idx]
	}
	coreA, preA, hasPreA := strings.Cut(sa, "-")
	coreB, preB, hasPreB := strings.Cut(sb, "-")
	if c := compareCoreSemverFields(coreA, coreB); c != 0 {
		return c
	}
	switch {
	case !hasPreA && !hasPreB:
		return 0
	case !hasPreA && hasPreB:
		return 1
	case hasPreA && !hasPreB:
		return -1
	default:
		return comparePreSemverFields(preA, preB)
	}
}

func compareCoreSemverFields(a, b string) int {
	af := strings.Split(a, ".")
	bf := strings.Split(b, ".")
	n := max(len(af), len(bf))
	for i := range n {
		xa := "0"
		if i < len(af) && af[i] != "" {
			xa = af[i]
		}
		xb := "0"
		if i < len(bf) && bf[i] != "" {
			xb = bf[i]
		}
		na, errA := strconv.Atoi(xa)
		nb, errB := strconv.Atoi(xb)
		switch {
		case errA == nil && errB == nil:
			if na < nb {
				return -1
			}
			if na > nb {
				return 1
			}
		default:
			if c := strings.Compare(xa, xb); c != 0 {
				return c
			}
		}
	}
	return 0
}

func comparePreSemverFields(a, b string) int {
	af := strings.Split(a, ".")
	bf := strings.Split(b, ".")
	n := max(len(af), len(bf))
	for i := range n {
		if i >= len(af) {
			return -1
		}
		if i >= len(bf) {
			return 1
		}
		xa, xb := af[i], bf[i]
		if xa == xb {
			continue
		}
		na, errA := strconv.Atoi(xa)
		nb, errB := strconv.Atoi(xb)
		switch {
		case errA == nil && errB == nil:
			if na < nb {
				return -1
			}
			if na > nb {
				return 1
			}
		case errA == nil:
			return -1 // numeric pre-release identifiers sort before non-numeric
		case errB == nil:
			return 1
		default:
			return strings.Compare(xa, xb)
		}
	}
	return 0
}

func isValidSemverCore(v string) bool {
	norm := NormalizeSemver(v)
	if !isSafeSemverString(norm) {
		return false
	}
	corePart, prePart, hasPre := strings.Cut(norm, "-")
	parts := strings.Split(corePart, ".")
	if len(parts) < 2 || len(parts) > 4 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return false
			}
		}
	}
	if hasPre {
		if prePart == "" || strings.HasPrefix(prePart, ".") || strings.HasSuffix(prePart, ".") {
			return false
		}
		for _, id := range strings.Split(prePart, ".") {
			if id == "" || strings.HasPrefix(id, "-") || strings.HasSuffix(id, "-") {
				return false
			}
		}
	}
	return true
}

func isValidHexSHA256(s string) bool {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) != 64 {
		return false
	}
	_, err := hex.DecodeString(trimmed)
	return err == nil
}

func isLoopbackUpdateHost(host string) bool {
	h := strings.TrimSpace(host)
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func validateUpdateURL(rawURL string) (*url.URL, error) {
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return nil, errors.New("更新地址为空")
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Hostname() == "" {
		return nil, fmt.Errorf("更新地址格式无效: %q", rawURL)
	}
	if u.User != nil {
		return nil, errors.New("更新地址不允许内嵌账号密码凭据")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopbackUpdateHost(u.Hostname())) {
		return nil, fmt.Errorf("更新地址必须使用 HTTPS 协议: %q", rawURL)
	}
	return u, nil
}

// CanonicalAssetPayload constructs the deterministic byte payload signed for a single UpdateAsset.
func CanonicalAssetPayload(version, platform string, asset UpdateAsset) []byte {
	var b strings.Builder
	b.WriteString(updateAssetSigDomain)
	b.WriteByte('\n')
	b.WriteString(NormalizeSemver(version))
	b.WriteByte('\n')
	b.WriteString(strings.ToLower(strings.TrimSpace(platform)))
	b.WriteByte('\n')
	b.WriteString(strings.ToLower(strings.TrimSpace(asset.SHA256)))
	b.WriteByte('\n')
	b.WriteString(strconv.FormatInt(asset.Size, 10))
	b.WriteByte('\n')
	b.WriteString(strings.TrimSpace(asset.URL))
	return []byte(b.String())
}

// CanonicalManifestPayload constructs the deterministic byte payload signed for an UpdateManifest.
func CanonicalManifestPayload(m UpdateManifest) []byte {
	notesSum := sha256.Sum256([]byte(m.Notes))
	keys := make([]string, 0, len(m.Platforms))
	for k := range m.Platforms {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var b strings.Builder
	b.WriteString(updateManifestSigDomain)
	b.WriteByte('\n')
	b.WriteString("version=")
	b.WriteString(NormalizeSemver(m.Version))
	b.WriteByte('\n')
	b.WriteString("publishedAt=")
	b.WriteString(strings.TrimSpace(m.PublishedAt))
	b.WriteByte('\n')
	b.WriteString("notes_sha256=")
	b.WriteString(hex.EncodeToString(notesSum[:]))
	b.WriteByte('\n')
	for _, k := range keys {
		a := m.Platforms[k]
		b.WriteString("platform=")
		b.WriteString(strings.ToLower(strings.TrimSpace(k)))
		b.WriteByte('\t')
		b.WriteString(strings.ToLower(strings.TrimSpace(a.SHA256)))
		b.WriteByte('\t')
		b.WriteString(strconv.FormatInt(a.Size, 10))
		b.WriteByte('\t')
		b.WriteString(strings.TrimSpace(a.URL))
		b.WriteByte('\n')
	}
	return []byte(b.String())
}

func signEd25519Base64(priv ed25519.PrivateKey, payload []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, payload))
}

func verifyEd25519Flexible(pub ed25519.PublicKey, payload []byte, sigRaw string) bool {
	s := strings.TrimSpace(sigRaw)
	if s == "" {
		return false
	}
	var sig []byte
	var err error
	if len(s) == 128 {
		sig, err = hex.DecodeString(s)
	}
	if len(sig) != ed25519.SignatureSize || err != nil {
		for _, enc := range []*base64.Encoding{
			base64.StdEncoding,
			base64.RawStdEncoding,
			base64.URLEncoding,
			base64.RawURLEncoding,
		} {
			if decoded, decErr := enc.DecodeString(s); decErr == nil && len(decoded) == ed25519.SignatureSize {
				sig = decoded
				break
			}
		}
	}
	if len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(pub, payload, sig)
}

// VerifyUpdateManifest verifies the Ed25519 cryptographic signatures and structural integrity
// of an UpdateManifest and all of its platform UpdateAssets against pubKey.
func VerifyUpdateManifest(m UpdateManifest, pubKey string) error {
	pub, err := ParseUpdatePublicKey(pubKey)
	if err != nil {
		return err
	}
	if err := validateManifestStructure(m); err != nil {
		return err
	}
	if !verifyEd25519Flexible(pub, CanonicalManifestPayload(m), m.Signature) {
		return errors.New("更新清单 Ed25519 主签名校验失败（清单可能被篡改或公钥不匹配）")
	}

	keys := make([]string, 0, len(m.Platforms))
	for k := range m.Platforms {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, plat := range keys {
		asset := m.Platforms[plat]
		if !verifyEd25519Flexible(pub, CanonicalAssetPayload(m.Version, plat, asset), asset.Signature) {
			return fmt.Errorf("平台 %s 安装包签名校验失败", plat)
		}
	}
	return nil
}

func isCanonicalPlatformKey(plat string) bool {
	if plat == "" || strings.TrimSpace(plat) != plat {
		return false
	}
	osPart, archPart, ok := strings.Cut(plat, "/")
	if !ok || osPart == "" || archPart == "" || strings.ContainsRune(archPart, '/') {
		return false
	}
	isLowerAlnum := func(s string) bool {
		for i := 0; i < len(s); i++ {
			c := s[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
				return false
			}
		}
		return true
	}
	return isLowerAlnum(osPart) && isLowerAlnum(archPart)
}

func validateManifestStructure(m UpdateManifest) error {
	if !isValidSemverCore(m.Version) {
		return fmt.Errorf("更新清单版本号无效: %q", m.Version)
	}
	if strings.TrimSpace(m.Signature) == "" {
		return errors.New("更新清单缺少 Ed25519 签名")
	}
	if len(m.Platforms) == 0 {
		return errors.New("更新清单未包含任何平台安装包")
	}
	for plat, asset := range m.Platforms {
		if !isCanonicalPlatformKey(plat) {
			return fmt.Errorf("更新清单平台标识无效: %q", plat)
		}
		if _, err := validateUpdateURL(asset.URL); err != nil {
			return fmt.Errorf("平台 %s 下载地址无效: %w", plat, err)
		}
		if !isValidHexSHA256(asset.SHA256) {
			return fmt.Errorf("平台 %s SHA-256 摘要格式无效", plat)
		}
		if asset.Size <= 0 || asset.Size > MaxUpdateAssetBytes {
			return fmt.Errorf("平台 %s 安装包大小无效 (%d)", plat, asset.Size)
		}
		if strings.TrimSpace(asset.Signature) == "" {
			return fmt.Errorf("平台 %s 安装包缺少 Ed25519 签名", plat)
		}
	}
	return nil
}

// BuildSignedManifest scans distDir for release artifacts, computes SHA-256 digests and byte sizes,
// and signs both per-platform UpdateAssets and the top-level UpdateManifest with privKey.
func BuildSignedManifest(version string, distDir string, baseURL string, notes string, privKey string) (UpdateManifest, error) {
	normVer := NormalizeSemver(version)
	if !isValidSemverCore(normVer) {
		return UpdateManifest{}, fmt.Errorf("无效的发布版本号 %q（示例: 1.4.0）", version)
	}
	priv, err := ParseUpdatePrivateKey(privKey)
	if err != nil {
		return UpdateManifest{}, err
	}
	cleanBase := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if _, err := validateUpdateURL(cleanBase); err != nil {
		return UpdateManifest{}, err
	}

	discovered, err := discoverDistPlatformFiles(distDir)
	if err != nil {
		return UpdateManifest{}, err
	}
	if len(discovered) == 0 {
		return UpdateManifest{}, fmt.Errorf("未在目录 %s 中找到可签名的发布包产物", distDir)
	}

	type fileMeta struct {
		sha256 string
		size   int64
		url    string
	}
	metaCache := make(map[string]fileMeta)
	platforms := make(map[string]UpdateAsset, len(discovered))

	platKeys := make([]string, 0, len(discovered))
	for k := range discovered {
		platKeys = append(platKeys, k)
	}
	sort.Strings(platKeys)

	for _, plat := range platKeys {
		fileName := discovered[plat]
		fullPath := filepath.Join(distDir, fileName)
		meta, ok := metaCache[fullPath]
		if !ok {
			sumHex, sz, hErr := hashAndSizeFile(fullPath)
			if hErr != nil {
				return UpdateManifest{}, fmt.Errorf("读取产物 %s 失败: %w", fileName, hErr)
			}
			if sz <= 0 {
				return UpdateManifest{}, fmt.Errorf("产物 %s 文件为空", fileName)
			}
			assetURL := cleanBase + "/" + url.PathEscape(fileName)
			meta = fileMeta{sha256: sumHex, size: sz, url: assetURL}
			metaCache[fullPath] = meta
		}
		asset := UpdateAsset{
			URL:    meta.url,
			SHA256: meta.sha256,
			Size:   meta.size,
		}
		asset.Signature = signEd25519Base64(priv, CanonicalAssetPayload(normVer, plat, asset))
		platforms[plat] = asset
	}

	manifest := UpdateManifest{
		Version:     normVer,
		PublishedAt: time.Now().UTC().Format(time.RFC3339),
		Notes:       strings.TrimSpace(notes),
		Platforms:   platforms,
	}
	manifest.Signature = signEd25519Base64(priv, CanonicalManifestPayload(manifest))

	pubKeyB64 := base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
	if err := VerifyUpdateManifest(manifest, pubKeyB64); err != nil {
		return UpdateManifest{}, fmt.Errorf("生成签名清单自检失败: %w", err)
	}
	return manifest, nil
}

func discoverDistPlatformFiles(distDir string) (map[string]string, error) {
	entries, err := os.ReadDir(distDir)
	if err != nil {
		return nil, fmt.Errorf("无法读取构建目录 %s: %w", distDir, err)
	}

	regularByLower := make(map[string]string, len(entries))
	var regularNames []string
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, iErr := e.Info()
		if iErr != nil || !info.Mode().IsRegular() || info.Size() <= 0 {
			continue
		}
		name := e.Name()
		if shouldIgnoreDistFile(name) {
			continue
		}
		regularByLower[strings.ToLower(name)] = name
		regularNames = append(regularNames, name)
	}
	sort.Strings(regularNames)

	pickFirst := func(candidates ...string) string {
		for _, c := range candidates {
			if actual, ok := regularByLower[strings.ToLower(c)]; ok {
				return actual
			}
		}
		return ""
	}

	out := make(map[string]string)

	// 1. macOS Universal (.zip preferred for seamless .app bundle extraction, fallback to .tar.gz / .dmg)
	if u := pickFirst(
		"Furci-macOS-Universal.zip",
		"Furci-darwin-universal.zip",
		"Furci-macOS-Universal.tar.gz",
		"Furci-darwin-universal.tar.gz",
		"Furci-macOS-Universal.dmg",
	); u != "" {
		out["darwin/universal"] = u
	}

	// 2. macOS arm64 & amd64 (prefer packaged archives; if Universal archive exists, map arm64/amd64 to it
	// rather than unarchived intermediate Mach-O binaries that aren't uploaded to release buckets)
	if arm := pickFirst(
		"Furci-macOS-arm64.zip",
		"Furci-darwin-arm64.zip",
		"Furci-darwin-arm64.tar.gz",
		"furci-darwin-arm64.zip",
		"furci-darwin-arm64.tar.gz",
		"Furci-macOS-arm64.dmg",
	); arm != "" {
		out["darwin/arm64"] = arm
	} else if u, ok := out["darwin/universal"]; ok {
		out["darwin/arm64"] = u
	} else if bare := pickFirst("furci-darwin-arm64"); bare != "" {
		out["darwin/arm64"] = bare
	}

	if amd := pickFirst(
		"Furci-macOS-amd64.zip",
		"Furci-macOS-x64.zip",
		"Furci-darwin-amd64.zip",
		"Furci-darwin-amd64.tar.gz",
		"furci-darwin-amd64.zip",
		"furci-darwin-amd64.tar.gz",
		"Furci-macOS-amd64.dmg",
	); amd != "" {
		out["darwin/amd64"] = amd
	} else if u, ok := out["darwin/universal"]; ok {
		out["darwin/amd64"] = u
	} else if bare := pickFirst("furci-darwin-amd64"); bare != "" {
		out["darwin/amd64"] = bare
	}

	// 3. Windows amd64 (.zip preferred, fallback to standalone .exe)
	if win := pickFirst(
		"Furci-Windows-x64.zip",
		"Furci-windows-amd64.zip",
		"Furci-windows-amd64.tar.gz",
		"furci-windows-amd64.zip",
		"Furci.exe",
		"furci.exe",
		"Furci-windows-amd64.exe",
	); win != "" {
		out["windows/amd64"] = win
	}

	// 4. Heuristic scan for custom-named archives in distDir (e.g. CI/E2E custom artifacts)
	for _, name := range regularNames {
		low := strings.ToLower(name)
		switch {
		case strings.Contains(low, "darwin") || strings.Contains(low, "macos") || strings.HasSuffix(low, ".dmg"):
			if strings.Contains(low, "universal") {
				if _, exists := out["darwin/universal"]; !exists {
					out["darwin/universal"] = name
				}
			} else if strings.Contains(low, "arm64") || strings.Contains(low, "aarch64") {
				if _, exists := out["darwin/arm64"]; !exists {
					out["darwin/arm64"] = name
				}
			} else if strings.Contains(low, "amd64") || strings.Contains(low, "x86_64") || strings.Contains(low, "x64") {
				if _, exists := out["darwin/amd64"]; !exists {
					out["darwin/amd64"] = name
				}
			} else if _, exists := out["darwin/universal"]; !exists {
				out["darwin/universal"] = name
			}
		case strings.Contains(low, "windows") || strings.Contains(low, "win64") || strings.Contains(low, "win-x64") || strings.HasSuffix(low, ".exe"):
			if _, exists := out["windows/amd64"]; !exists {
				out["windows/amd64"] = name
			}
		case strings.Contains(low, "linux"):
			if strings.Contains(low, "arm64") || strings.Contains(low, "aarch64") {
				if _, exists := out["linux/arm64"]; !exists {
					out["linux/arm64"] = name
				}
			} else if _, exists := out["linux/amd64"]; !exists {
				out["linux/amd64"] = name
			}
		}
	}

	// Propagate darwin/universal to darwin/arm64 & darwin/amd64 if heuristic scan discovered a universal package
	if u, ok := out["darwin/universal"]; ok {
		if _, hasArm := out["darwin/arm64"]; !hasArm {
			out["darwin/arm64"] = u
		}
		if _, hasAmd := out["darwin/amd64"]; !hasAmd {
			out["darwin/amd64"] = u
		}
	}

	return out, nil
}

func shouldIgnoreDistFile(name string) bool {
	if strings.HasPrefix(name, ".") {
		return true
	}
	low := strings.ToLower(name)
	if strings.HasPrefix(low, "sha256sums") || strings.HasPrefix(low, "icon") {
		return true
	}
	for _, ext := range []string{".json", ".txt", ".md", ".sig", ".asc", ".sha256", ".icns", ".png", ".syso", ".part", ".tmp"} {
		if strings.HasSuffix(low, ext) {
			return true
		}
	}
	return false
}

// MatchesUpdateFile checks a previously verified manual download again before
// offering it to the user. A symlink or replacement must not inherit its badge.
func MatchesUpdateFile(path string, size int64, digest string) bool {
	st, err := os.Lstat(path)
	if err != nil || !st.Mode().IsRegular() || st.Size() != size || size <= 0 || size > MaxUpdateAssetBytes {
		return false
	}
	sum, n, err := hashAndSizeFile(path)
	return err == nil && n == size && strings.EqualFold(sum, digest)
}

func hashAndSizeFile(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// SignRelease signs the packages in distDir into the update manifest of version, whose package
// URLs start with baseURL, and writes it to outPath unless that is empty. With expectedPub, the
// public key built into the apps, it refuses a private key that does not match it: installed apps
// would reject that release, and nothing else would tell.
func SignRelease(version, distDir, baseURL, notes, privKey, expectedPub, outPath string) (UpdateManifest, error) {
	m, err := BuildSignedManifest(version, distDir, baseURL, notes, privKey)
	if err != nil {
		return UpdateManifest{}, fmt.Errorf("生成签名更新清单失败: %w", err)
	}
	if strings.TrimSpace(expectedPub) != "" {
		if err := VerifyUpdateManifest(m, expectedPub); err != nil {
			return UpdateManifest{}, fmt.Errorf("签名私钥与应用内置的更新公钥不匹配，已停止: %w", err)
		}
	}
	if strings.TrimSpace(outPath) != "" {
		if err := WriteSignedManifestFile(outPath, m); err != nil {
			return UpdateManifest{}, fmt.Errorf("写入签名更新清单失败: %w", err)
		}
	}
	return m, nil
}

// WriteSignedManifestFile writes an UpdateManifest atomically to outPath as formatted JSON.
func WriteSignedManifestFile(outPath string, m UpdateManifest) error {
	if strings.TrimSpace(outPath) == "" {
		return errors.New("输出路径为空")
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return WriteFileAtomic(outPath, data, 0o644)
}

// ReadUpdateManifestFile reads and parses an UpdateManifest JSON file from disk.
func ReadUpdateManifestFile(path string) (UpdateManifest, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return UpdateManifest{}, err
	}
	var m UpdateManifest
	if err := json.Unmarshal(data, &m); err != nil {
		return UpdateManifest{}, fmt.Errorf("解析更新清单失败: %w", err)
	}
	return m, nil
}

// NormalizeManifestURL appends "/latest.json" if rawURL points to a directory root (ending in "/" or empty path).
func NormalizeManifestURL(rawURL string) string {
	s := strings.TrimSpace(rawURL)
	if s == "" {
		return ""
	}
	u, err := url.Parse(s)
	if err != nil {
		return s
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/latest.json"
		return u.String()
	}
	if strings.HasSuffix(u.Path, "/") {
		u.Path += "latest.json"
		return u.String()
	}
	return s
}

// ResolveEffectiveUpdateSettings resolves the active manifest URL and Ed25519 public key using
// environment overrides (FURCI_UPDATE_URL / FURCI_UPDATE_PUBKEY), persisted config,
// and build-time defaults.
//
// The URL may come from the config, so a mirror can serve the same signed releases. The key may
// not, when the build has one: the config takes an activation code's update key, and a code must
// not be able to change whose signatures the app installs. Builds without a key (development and
// v1.4.x releases) still take the config's.
func ResolveEffectiveUpdateSettings(cfgURL, cfgPubKey string) (manifestURL, pubKey string) {
	pinnedBuiltinKey := strings.TrimSpace(BuiltinUpdatePublicKey) != ""
	if !pinnedBuiltinKey {
		manifestURL = strings.TrimSpace(os.Getenv(EnvUpdateURL))
	}
	if manifestURL == "" {
		manifestURL = strings.TrimSpace(cfgURL)
	}
	if manifestURL == "" {
		manifestURL = strings.TrimSpace(BuiltinUpdateURL)
	}
	manifestURL = NormalizeManifestURL(manifestURL)

	if pinnedBuiltinKey {
		pubKey = strings.TrimSpace(BuiltinUpdatePublicKey)
	} else {
		pubKey = strings.TrimSpace(os.Getenv(EnvUpdatePubKey))
		if pubKey == "" {
			pubKey = strings.TrimSpace(cfgPubKey)
		}
	}
	return manifestURL, pubKey
}

// ErrUpdateKeyMissing is returned by CheckForUpdate when no public key is configured: without
// one nothing can tell a genuine release from one an attacker put on the update host.
var ErrUpdateKeyMissing = errors.New("未配置更新签名公钥，无法验证更新包，已停止检查")

// ResolvePlatformAsset selects the matching UpdateAsset from m.Platforms for goos/goarch.
func ResolvePlatformAsset(m UpdateManifest, goos, goarch string) (string, UpdateAsset, bool) {
	if len(m.Platforms) == 0 {
		return "", UpdateAsset{}, false
	}
	exact := goos + "/" + goarch
	if a, ok := m.Platforms[exact]; ok {
		return exact, a, true
	}
	switch goos {
	case "darwin":
		candidates := []string{"darwin/universal"}
		if goarch != "" {
			candidates = append(candidates, "darwin/"+goarch)
		}
		for _, candidate := range candidates {
			if a, ok := m.Platforms[candidate]; ok {
				return candidate, a, true
			}
		}
	case "windows":
		if a, ok := m.Platforms["windows/amd64"]; ok {
			return "windows/amd64", a, true
		}
	default:
		// Non-desktop OS (e.g. headless Linux CI): check linux/amd64 first, then deterministic desktop target
		for _, candidate := range []string{"linux/amd64", "darwin/universal", "darwin/arm64", "windows/amd64"} {
			if a, ok := m.Platforms[candidate]; ok {
				return candidate, a, true
			}
		}
	}
	return "", UpdateAsset{}, false
}

// CheckForUpdate fetches and validates a remote UpdateManifest, the way route says, with automatic
// direct fallback. Unsigned or tampered manifests are strictly rejected.
func CheckForUpdate(ctx context.Context, manifestURL string, currentVersion string, pubKey string, route UpdateRoute) (UpdateCheckResult, *UpdateManifest, error) {
	normCurrent := NormalizeSemver(currentVersion)
	if normCurrent == "" {
		normCurrent = NormalizeSemver(Version)
	}
	if _, err := validateUpdateURL(manifestURL); err != nil {
		return UpdateCheckResult{CurrentVersion: normCurrent}, nil, err
	}

	reqCtx := ctx
	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		reqCtx, cancel = context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
	}

	resp, err := doUpdateHTTPGet(reqCtx, strings.TrimSpace(manifestURL), route, 6*time.Second)
	if err != nil {
		return UpdateCheckResult{CurrentVersion: normCurrent}, nil, fmt.Errorf("拉取更新清单失败: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return UpdateCheckResult{CurrentVersion: normCurrent}, nil, fmt.Errorf("更新源返回异常状态码 (%d)", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxUpdateManifestBytes+1))
	if err != nil {
		return UpdateCheckResult{CurrentVersion: normCurrent}, nil, fmt.Errorf("读取更新清单失败: %w", err)
	}
	if len(body) > MaxUpdateManifestBytes {
		return UpdateCheckResult{CurrentVersion: normCurrent}, nil, errors.New("更新清单体积超出安全上限 (1 MiB)")
	}

	var m UpdateManifest
	if err := json.Unmarshal(body, &m); err != nil {
		return UpdateCheckResult{CurrentVersion: normCurrent}, nil, fmt.Errorf("解析更新清单 JSON 失败: %w", err)
	}

	// Always enforce structural & signature presence, and the signatures themselves: an update
	// that cannot be verified is never offered, let alone installed.
	if err := validateManifestStructure(m); err != nil {
		return UpdateCheckResult{CurrentVersion: normCurrent}, nil, err
	}
	trimmedPub := strings.TrimSpace(pubKey)
	if trimmedPub == "" {
		return UpdateCheckResult{CurrentVersion: normCurrent}, nil, ErrUpdateKeyMissing
	}
	if err := VerifyUpdateManifest(m, trimmedPub); err != nil {
		return UpdateCheckResult{CurrentVersion: normCurrent}, nil, err
	}
	verified := true

	normLatest := NormalizeSemver(m.Version)
	if CompareSemver(normLatest, normCurrent) <= 0 {
		return UpdateCheckResult{
			Available:      false,
			CurrentVersion: normCurrent,
			LatestVersion:  normLatest,
			Notes:          m.Notes,
			Verified:       verified,
			Summary:        fmt.Sprintf("当前已是最新版本 (v%s)", normCurrent),
		}, &m, nil
	}

	_, asset, ok := ResolvePlatformAsset(m, runtime.GOOS, runtime.GOARCH)
	if !ok {
		return UpdateCheckResult{
			Available:      false,
			CurrentVersion: normCurrent,
			LatestVersion:  normLatest,
			Notes:          m.Notes,
			Verified:       verified,
			Summary:        fmt.Sprintf("发现新版本 v%s，但暂无当前平台 (%s/%s) 安装包", normLatest, runtime.GOOS, runtime.GOARCH),
		}, &m, nil
	}

	summary := fmt.Sprintf("发现新版本 v%s（当前 v%s）", normLatest, normCurrent)
	if verified {
		summary = fmt.Sprintf("发现签名认证新版本 v%s（当前 v%s）", normLatest, normCurrent)
	}

	return UpdateCheckResult{
		Available:      true,
		CurrentVersion: normCurrent,
		LatestVersion:  normLatest,
		Notes:          m.Notes,
		AssetURL:       asset.URL,
		AssetSHA256:    strings.ToLower(strings.TrimSpace(asset.SHA256)),
		Verified:       verified,
		Summary:        summary,
	}, &m, nil
}

// DownloadVerifiedAsset streams asset.URL to a temporary file next to destPath (the way route says,
// with direct fallback), verifies exact SHA-256 and byte size, and atomically renames into destPath.
// Any size/hash/network mismatch deletes the temporary file.
func DownloadVerifiedAsset(ctx context.Context, asset UpdateAsset, destPath string, route UpdateRoute) error {
	return downloadVerifiedAsset(ctx, asset, destPath, route, nil)
}

type progressWriter struct {
	written, total int64
	report         func(int64)
}

func (w *progressWriter) Write(p []byte) (int, error) {
	w.written += int64(len(p))
	// The signed size may arrive before a chunked response has ended. The
	// transfer stays cancelable while waiting for EOF or an oversized byte.
	if w.written < w.total {
		w.report(w.written)
	}
	return len(p), nil
}

func downloadVerifiedAsset(ctx context.Context, asset UpdateAsset, destPath string, route UpdateRoute, report func(int64)) error {
	cleanDest := strings.TrimSpace(destPath)
	if cleanDest == "" {
		return errors.New("目标保存路径为空")
	}
	if _, err := validateUpdateURL(asset.URL); err != nil {
		return err
	}
	if !isValidHexSHA256(asset.SHA256) {
		return errors.New("安装包预期 SHA-256 摘要无效")
	}
	if asset.Size < 0 || asset.Size > MaxUpdateAssetBytes {
		return fmt.Errorf("安装包预期大小无效 (%d)", asset.Size)
	}

	if err := os.MkdirAll(filepath.Dir(cleanDest), 0o755); err != nil {
		return fmt.Errorf("创建下载目录失败: %w", err)
	}

	resp, err := doUpdateHTTPGet(ctx, strings.TrimSpace(asset.URL), route, 15*time.Second)
	if err != nil {
		return fmt.Errorf("下载更新包失败: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("服务器暂时无法提供安装包（HTTP %d），请稍后重试。", resp.StatusCode)
	}

	tmpFile, err := os.CreateTemp(filepath.Dir(cleanDest), ".cg-update-*.part")
	if err != nil {
		return fmt.Errorf("创建临时下载文件失败: %w", err)
	}
	tmpPath := tmpFile.Name()
	committed := false
	defer func() {
		if !committed {
			_ = tmpFile.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	maxRead := int64(MaxUpdateAssetBytes)
	if asset.Size > 0 {
		maxRead = asset.Size
	}
	hasher := sha256.New()
	writers := []io.Writer{tmpFile, hasher}
	if report != nil {
		writers = append(writers, &progressWriter{total: asset.Size, report: report})
	}
	written, copyErr := io.Copy(io.MultiWriter(writers...), io.LimitReader(resp.Body, maxRead+1))
	if report != nil && copyErr == nil && written == asset.Size {
		report(written)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	syncErr := tmpFile.Sync()
	closeErr := tmpFile.Close()
	if copyErr != nil {
		return fmt.Errorf("写入更新包流失败: %w", copyErr)
	}
	if syncErr != nil {
		return fmt.Errorf("刷盘更新包失败: %w", syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("关闭临时文件失败: %w", closeErr)
	}

	if asset.Size > 0 && written != asset.Size {
		return fmt.Errorf("更新包大小校验失败（实际 %d 字节，预期 %d 字节）", written, asset.Size)
	}
	if written <= 0 || written > MaxUpdateAssetBytes {
		return fmt.Errorf("更新包体积异常 (%d 字节)", written)
	}

	gotSum := hex.EncodeToString(hasher.Sum(nil))
	wantSum := strings.ToLower(strings.TrimSpace(asset.SHA256))
	if subtle.ConstantTimeCompare([]byte(gotSum), []byte(wantSum)) != 1 {
		return fmt.Errorf("更新包 SHA-256 校验失败（已拦截并清理损坏文件）")
	}

	if err := ctx.Err(); err != nil {
		return err
	}
	_ = os.Chmod(tmpPath, 0o644)
	if err := renameWithRetry(tmpPath, cleanDest); err != nil {
		return fmt.Errorf("原子替换目标文件失败: %w", err)
	}
	committed = true
	return nil
}

type transportBoundBody struct {
	io.ReadCloser
	tr *http.Transport
}

func (b *transportBoundBody) Close() error {
	err := b.ReadCloser.Close()
	if b.tr != nil {
		b.tr.CloseIdleConnections()
	}
	return err
}

func doUpdateHTTPGet(ctx context.Context, rawURL string, route UpdateRoute, headerTimeout time.Duration) (*http.Response, error) {
	var via func(*http.Transport)
	if route.LocalProxyPort > 0 && IsLocalPortOpen(route.LocalProxyPort, 250*time.Millisecond) {
		proto := DetectProxyProtocol(route.LocalProxyPort)
		if proxyURL, pErr := url.Parse(ProxyURL(route.LocalProxyPort, proto)); pErr == nil {
			via = func(tr *http.Transport) { tr.Proxy = http.ProxyURL(proxyURL) }
		}
	} else if route.Dial != nil {
		// TLS to the update host runs through the tunnel the dedicated IP opens, redirects too.
		via = func(tr *http.Transport) { tr.DialContext = route.Dial }
	}
	if via != nil {
		resp, err := doSingleUpdateGet(ctx, rawURL, via, headerTimeout)
		if err == nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return resp, nil
		}
		if resp != nil {
			shouldFallback := slices.Contains([]int{
				http.StatusForbidden,
				http.StatusProxyAuthRequired,
				http.StatusBadGateway,
				http.StatusServiceUnavailable,
				http.StatusGatewayTimeout,
			}, resp.StatusCode)
			if !shouldFallback {
				return resp, nil
			}
			_ = resp.Body.Close()
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return doSingleUpdateGet(ctx, rawURL, nil, headerTimeout)
}

// doSingleUpdateGet sends one GET over a fresh transport, which via (when not nil) points at a
// proxy or a tunnel; a nil via goes directly.
func doSingleUpdateGet(ctx context.Context, rawURL string, via func(*http.Transport), headerTimeout time.Duration) (*http.Response, error) {
	tr := &http.Transport{
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: headerTimeout,
	}
	if via != nil {
		via(tr)
	}
	client := &http.Client{
		Transport: tr,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("更新请求重定向次数过多")
			}
			if req.URL == nil {
				return errors.New("更新重定向目标无效")
			}
			if _, err := validateUpdateURL(req.URL.String()); err != nil {
				return err
			}
			for _, prev := range via {
				if prev.URL != nil && prev.URL.Scheme == "https" && req.URL.Scheme != "https" {
					return errors.New("更新请求禁止从 HTTPS 降级重定向至 HTTP")
				}
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		tr.CloseIdleConnections()
		return nil, err
	}
	// ASCII-only User-Agent avoids CDN 400 errors on non-ASCII bytes (same safeguard as mygo-updater).
	req.Header.Set("User-Agent", "Furci-Updater/"+NormalizeSemver(Version))
	req.Header.Set("Cache-Control", "no-cache")

	resp, err := client.Do(req)
	if err != nil {
		tr.CloseIdleConnections()
		return nil, err
	}
	resp.Body = &transportBoundBody{ReadCloser: resp.Body, tr: tr}
	return resp, nil
}

// UpdateStagingDir returns ~/.furci/updates/v<version> for downloaded release packages.
func UpdateStagingDir(version string) string {
	v := NormalizeSemver(version)
	if !isValidSemverCore(v) {
		v = "latest"
	}
	return filepath.Join(HomeDir(), "updates", "v"+v)
}

func sanitizeUpdateDownloadFilename(rawPath string) string {
	normalized := strings.ReplaceAll(rawPath, "\\", "/")
	name := filepath.Base(path.Base(normalized))
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." || name == "/" || strings.ContainsAny(name, "/\\:") {
		return "Furci-update.zip"
	}
	return name
}

// DownloadAndStageUpdate performs end-to-end signed manifest verification, verified asset download,
// and safe bundle/executable staging or replacement.
func DownloadAndStageUpdate(ctx context.Context, manifestURL, currentVersion, pubKey string, route UpdateRoute, currentExePath string) (UpdateStageResult, error) {
	checkRes, manifest, err := CheckForUpdate(ctx, manifestURL, currentVersion, pubKey, route)
	if err != nil {
		return UpdateStageResult{}, err
	}
	if !checkRes.Available || manifest == nil {
		return UpdateStageResult{
			Applied: false,
			Summary: checkRes.Summary,
		}, nil
	}
	return InstallUpdate(ctx, *manifest, pubKey, route, currentExePath)
}

// InstallUpdate downloads the running platform's package of m, checks its size and SHA-256
// against the manifest, whose signatures it checks again with pubKey, and installs it with
// StageOrApplyUpdate. The download is deleted once installed; a package that could not be
// installed in place stays where the result's StagedPath says, for the user to open.
func InstallUpdate(ctx context.Context, m UpdateManifest, pubKey string, route UpdateRoute, currentExePath string) (UpdateStageResult, error) {
	return InstallUpdateWithProgress(ctx, m, pubKey, route, currentExePath, nil)
}

// InstallUpdateWithProgress reports cumulative bytes written to the temporary file.
// Reaching the signed size ends the cancelable transfer, not the subsequent verification.
func InstallUpdateWithProgress(ctx context.Context, m UpdateManifest, pubKey string, route UpdateRoute, currentExePath string, report func(int64)) (UpdateStageResult, error) {
	if strings.TrimSpace(pubKey) == "" {
		return UpdateStageResult{}, ErrUpdateKeyMissing
	}
	if err := VerifyUpdateManifest(m, pubKey); err != nil {
		return UpdateStageResult{}, err
	}
	if CompareSemver(m.Version, Version) <= 0 {
		return UpdateStageResult{}, fmt.Errorf("拒绝降级或重复安装旧版本 (目标 v%s <= 当前 v%s)", NormalizeSemver(m.Version), NormalizeSemver(Version))
	}
	_, asset, ok := ResolvePlatformAsset(m, runtime.GOOS, runtime.GOARCH)
	if !ok {
		return UpdateStageResult{}, fmt.Errorf("未找到适用于 %s/%s 的更新安装包", runtime.GOOS, runtime.GOARCH)
	}
	u, err := url.Parse(asset.URL)
	if err != nil {
		return UpdateStageResult{}, err
	}
	fileName := sanitizeUpdateDownloadFilename(u.Path)
	destPath := filepath.Join(UpdateStagingDir(m.Version), fileName)
	if err := downloadVerifiedAsset(ctx, asset, destPath, route, report); err != nil {
		return UpdateStageResult{}, err
	}
	if err := ctx.Err(); err != nil {
		_ = os.Remove(destPath)
		return UpdateStageResult{}, err
	}
	res, err := StageOrApplyUpdate(destPath, m.Version, currentExePath)
	if err == nil && res.Applied {
		// The package was unpacked into place (or next to the app, for a swap at exit).
		_ = os.Remove(destPath)
		_ = os.Remove(filepath.Dir(destPath))
		res.StagedPath = ""
	}
	return res, err
}

// CleanupUpdateDownloads removes the packages downloaded for versions up to current, which are
// installed or were passed over, and the updates directory once it is empty.
func CleanupUpdateDownloads(current string) {
	dir := filepath.Join(HomeDir(), "updates")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cur := NormalizeSemver(current)
	for _, e := range entries {
		v := NormalizeSemver(strings.TrimPrefix(e.Name(), "v"))
		if !e.IsDir() || !isValidSemverCore(v) || cur == "" || CompareSemver(v, cur) <= 0 {
			_ = os.RemoveAll(filepath.Join(dir, e.Name()))
		}
	}
	_ = os.Remove(dir) // only succeeds when empty
}

// NoteRunningVersion records current as the version that ran last and returns the version that
// ran before it when that one was older, that is when the app has been updated since it last
// started. It never creates ~/.furci, which "还原并卸载" removes.
func NoteRunningVersion(current string) (previous string) {
	home := HomeDir()
	if st, err := os.Stat(home); err != nil || !st.IsDir() {
		return ""
	}
	p := filepath.Join(home, "version")
	data, _ := os.ReadFile(p)
	prev := NormalizeSemver(string(data))
	cur := NormalizeSemver(current)
	if prev != cur {
		_ = WriteFileAtomic(p, []byte(cur+"\n"), 0o644)
	}
	if isValidSemverCore(prev) && CompareSemver(cur, prev) > 0 {
		return prev
	}
	return ""
}

// CleanupStaleUpdateFiles removes leftover ".<exe>.old-<pid>" files left from prior Windows updates
// (matching mygo's cleanUpdateLeftovers behavior).
func CleanupStaleUpdateFiles(exePath string) {
	cleanExe := strings.TrimSpace(exePath)
	if cleanExe == "" {
		cleanExe, _ = os.Executable()
	}
	if cleanExe == "" {
		return
	}
	pattern := filepath.Join(filepath.Dir(cleanExe), ".*.old-*")
	matches, _ := filepath.Glob(pattern)
	for _, m := range matches {
		_ = os.RemoveAll(m)
	}
}

// postExitBundleSwapScript mirrors mygo's installAfterExit helper: waits for the running PID to exit,
// atomically swaps the macOS .app bundle with rollback on failure, and opens the app again (with
// opener, /usr/bin/open) when RequestUpdateRelaunch asked for it by creating work/relaunch. The app
// reopens even when the swap failed, as the old version.
//
// The old version stays in the work directory, marked by work/swapped, for the new one to delete
// (CleanupStaleBundleSwaps). From macOS 13 on only programs of the same developer may change or
// delete a notarized app, and the user is told when another one tries: rm would be one. Renaming
// the bundle as a whole is no such change.
const postExitBundleSwapScript = `pid=$1 target=$2 new=$3 work=$4 opener=$5
trap '' HUP TERM
while kill -0 "$pid" 2>/dev/null; do sleep 0.05; done
verify_ok=1
if [ -d "$target/Contents/_CodeSignature" ]; then
	if ! /usr/bin/codesign --verify --deep --strict "$new" >/dev/null 2>&1; then
		verify_ok=0
	fi
fi
if [ "$verify_ok" -eq 1 ]; then
	if mv "$target" "$work/old"; then
		mv "$new" "$target" || mv "$work/old" "$target"
	fi
fi
relaunch=
if [ -e "$work/relaunch" ]; then relaunch=1; fi
if [ -e "$work/old" ]; then : > "$work/swapped"; else rm -rf "$work"; fi
if [ -n "$relaunch" ]; then exec "$opener" "$target"; fi
`

// pendingBundleSwap is the macOS update staged in this process: the helper running
// postExitBundleSwapScript and its work directory. Staging a newer update replaces it.
var pendingBundleSwap struct {
	sync.Mutex
	helper *os.Process
	cmd    *exec.Cmd
	work   string
}

// startBundleSwapHelper starts the helper that swaps target for newApp once pid has exited,
// in place of any helper started before, whose work directory it removes.
func startBundleSwapHelper(pid int, target, newApp, work, opener string) error {
	if pid > 0 {
		_ = os.WriteFile(filepath.Join(work, "parent.pid"), []byte(strconv.Itoa(pid)+"\n"), 0o644)
	}
	cmd := exec.Command("/bin/sh", "-c", postExitBundleSwapScript, "cg-update", strconv.Itoa(pid), target, newApp, work, opener)
	detachSwapCmd(cmd)
	if err := cmd.Start(); err != nil {
		return err
	}
	pendingBundleSwap.Lock()
	oldHelper, oldWork := pendingBundleSwap.helper, pendingBundleSwap.work
	pendingBundleSwap.helper, pendingBundleSwap.cmd, pendingBundleSwap.work = cmd.Process, cmd, work
	pendingBundleSwap.Unlock()
	if oldHelper != nil {
		_ = oldHelper.Kill()
		_, _ = oldHelper.Wait()
		_ = os.RemoveAll(oldWork)
	}
	return nil
}

// RequestUpdateRelaunch asks the helper of a staged macOS update to open the app again once it
// has swapped the bundle, and reports whether there is one: the caller then quits the app, and
// must not relaunch it (mygo's Relaunch would open the old bundle before the swap). Without one,
// as on Windows, where the new executable is already in place, the caller relaunches the app.
func RequestUpdateRelaunch() bool {
	pendingBundleSwap.Lock()
	defer pendingBundleSwap.Unlock()
	if pendingBundleSwap.helper == nil || pendingBundleSwap.work == "" {
		return false
	}
	if pendingBundleSwap.cmd != nil && pendingBundleSwap.cmd.ProcessState != nil {
		return false
	}
	if !isProcessAlive(pendingBundleSwap.helper.Pid) || isChildExited(pendingBundleSwap.helper.Pid) {
		return false
	}
	st, err := os.Stat(pendingBundleSwap.work)
	if err != nil || !st.IsDir() {
		return false
	}
	if err := os.WriteFile(filepath.Join(pendingBundleSwap.work, "relaunch"), nil, 0o644); err != nil {
		return false
	}
	return true
}

// CleanupStaleBundleSwaps removes the work directories of macOS updates next to the app bundle that
// exePath runs from: those whose swap is done, with the version it replaced, and those whose helper
// never ran (the session ended first, say), once they are older than a few minutes and so belong
// to no swap in progress.
func cleanupBundleSwapPattern(pattern string, now time.Time) {
	matches, _ := filepath.Glob(pattern)
	for _, m := range matches {
		st, err := os.Stat(m)
		if err != nil || !st.IsDir() {
			continue
		}
		_, swapErr := os.Stat(filepath.Join(m, "swapped"))
		if swapErr == nil {
			_ = os.RemoveAll(m)
			continue
		}
		if now.Sub(st.ModTime()) <= 10*time.Minute {
			continue
		}
		if pidBytes, pErr := os.ReadFile(filepath.Join(m, "parent.pid")); pErr == nil {
			if pid, convErr := strconv.Atoi(strings.TrimSpace(string(pidBytes))); convErr == nil && isProcessAlive(pid) {
				continue
			}
		}
		_ = os.RemoveAll(m)
	}
}

func CleanupStaleBundleSwaps(exePath string, now time.Time) {
	resolved := exePath
	if real, err := filepath.EvalSymlinks(exePath); err == nil {
		resolved = real
	}
	bundle, ok := detectMacAppBundlePath(resolved)
	if !ok {
		return
	}
	cleanupBundleSwapPattern(filepath.Join(filepath.Dir(bundle), "."+filepath.Base(bundle)+".update-*"), now)
	cleanupBundleSwapPattern(filepath.Join(HomeDir(), "updates", "."+filepath.Base(bundle)+".update-*"), now)
}

// StageOrApplyUpdate unpacks and safely applies (or stages) a verified update package for macOS/Windows:
//   - macOS (.app bundle): extracts .zip/.tar.gz next to the .app bundle, validates code signature if
//     present, and schedules a post-exit atomic swap when updating the live process (or swaps immediately
//     when targeting an external bundle path).
//   - Windows (.exe): extracts .exe from .zip/.tar.gz (or uses direct .exe), renames the target .exe
//     aside to ".<name>.old-<pid>" (allowed on running Windows binaries), and moves the new .exe into
//     place with automatic rollback on failure.
//   - Fallback (DMG images, non-bundle dev builds, or read-only install directories): keeps the verified
//     artifact staged at downloadedPath and returns Applied=false with a clear user-facing summary.
func StageOrApplyUpdate(downloadedPath string, targetVersion string, currentExePath string) (UpdateStageResult, error) {
	cleanDownload := strings.TrimSpace(downloadedPath)
	st, err := os.Stat(cleanDownload)
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 {
		return UpdateStageResult{}, fmt.Errorf("待应用的更新包不存在或为空: %s", downloadedPath)
	}

	normVer := NormalizeSemver(targetVersion)
	exePath := strings.TrimSpace(currentExePath)
	selfExe, _ := os.Executable()
	if exePath == "" {
		exePath = selfExe
	}
	resolvedExe := exePath
	if real, rErr := filepath.EvalSymlinks(exePath); rErr == nil {
		resolvedExe = real
	}
	resolvedSelf := selfExe
	if selfExe != "" {
		if real, rErr := filepath.EvalSymlinks(selfExe); rErr == nil {
			resolvedSelf = real
		}
	}
	isSelfRunning := sameExecutablePath(resolvedExe, resolvedSelf, runtime.GOOS)

	if bundlePath, ok := detectMacAppBundlePath(resolvedExe); ok {
		return stageOrApplyMacBundle(cleanDownload, normVer, bundlePath, isSelfRunning)
	}
	if strings.HasSuffix(strings.ToLower(resolvedExe), ".exe") {
		return stageOrApplyWindowsExe(cleanDownload, normVer, resolvedExe, isSelfRunning)
	}

	return UpdateStageResult{
		Applied:      false,
		StagedPath:   cleanDownload,
		TargetPath:   resolvedExe,
		NeedsRestart: false,
		Summary:      fmt.Sprintf("新版本 v%s 已通过校验并下载至 %s", normVer, cleanDownload),
	}, nil
}

func sameExecutablePath(a, b, goos string) bool {
	if a == "" || b == "" {
		return false
	}
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if goos == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func detectMacAppBundlePath(exePath string) (string, bool) {
	if exePath == "" {
		return "", false
	}
	macOSDir := filepath.Dir(exePath)
	contentsDir := filepath.Dir(macOSDir)
	bundleDir := filepath.Dir(contentsDir)
	if filepath.Base(macOSDir) == "MacOS" &&
		filepath.Base(contentsDir) == "Contents" &&
		strings.HasSuffix(bundleDir, ".app") {
		return bundleDir, true
	}
	return "", false
}

func isSharedTempDir(dir string) bool {
	cleaned := filepath.Clean(dir)
	if real, err := filepath.EvalSymlinks(cleaned); err == nil {
		cleaned = real
	}
	tmpDir := filepath.Clean(os.TempDir())
	if realTmp, err := filepath.EvalSymlinks(tmpDir); err == nil {
		tmpDir = realTmp
	}
	for _, shared := range []string{"/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", tmpDir} {
		if cleaned == shared {
			return true
		}
	}
	if st, err := os.Stat(cleaned); err == nil && st.Mode().Perm()&0o002 != 0 {
		return true
	}
	return false
}

func createMacBundleWorkDir(bundlePath string) (string, error) {
	prefix := "." + filepath.Base(bundlePath) + ".update-"
	bundleParent := filepath.Dir(bundlePath)
	// Prefer a user-only 0700 staging dir inside ~/.furci/updates when the bundle lives in a
	// shared/world-writable directory (e.g. /tmp), or as primary when same-volume rename works.
	if isSharedTempDir(bundleParent) {
		updatesRoot := filepath.Join(HomeDir(), "updates")
		if err := os.MkdirAll(updatesRoot, 0o700); err == nil {
			_ = os.Chmod(updatesRoot, 0o700)
			if wd, err := os.MkdirTemp(updatesRoot, prefix); err == nil {
				_ = os.Chmod(wd, 0o700)
				return wd, nil
			}
		}
	}
	wd, err := os.MkdirTemp(bundleParent, prefix)
	if err != nil {
		updatesRoot := filepath.Join(HomeDir(), "updates")
		if mkErr := os.MkdirAll(updatesRoot, 0o700); mkErr == nil {
			_ = os.Chmod(updatesRoot, 0o700)
			if fallbackWD, fErr := os.MkdirTemp(updatesRoot, prefix); fErr == nil {
				_ = os.Chmod(fallbackWD, 0o700)
				return fallbackWD, nil
			}
		}
		return "", err
	}
	_ = os.Chmod(wd, 0o700)
	return wd, nil
}

func verifyMacBundleIdentifier(appPath string) error {
	plistPath := filepath.Join(appPath, "Contents", "Info.plist")
	data, err := os.ReadFile(plistPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("读取新版本 Info.plist 失败: %w", err)
	}
	text := string(data)
	keyMarker := "<key>CFBundleIdentifier</key>"
	idx := strings.Index(text, keyMarker)
	if idx < 0 {
		return nil
	}
	rest := text[idx+len(keyMarker):]
	start := strings.Index(rest, "<string>")
	end := strings.Index(rest, "</string>")
	if start < 0 || end <= start+len("<string>") {
		return errors.New("新版本 Info.plist 缺少有效的 CFBundleIdentifier")
	}
	bundleID := strings.TrimSpace(rest[start+len("<string>") : end])
	if bundleID != "com.furci.desktop" {
		return fmt.Errorf("新版本应用包 CFBundleIdentifier 不匹配: %q", bundleID)
	}
	return nil
}

func stageOrApplyMacBundle(downloadedPath, normVer, bundlePath string, isSelfRunning bool) (UpdateStageResult, error) {
	low := strings.ToLower(downloadedPath)
	if strings.HasSuffix(low, ".dmg") {
		return UpdateStageResult{
			Applied:      false,
			StagedPath:   downloadedPath,
			TargetPath:   bundlePath,
			NeedsRestart: false,
			Summary:      fmt.Sprintf("v%s 安装镜像已验证并保存至 %s，请双击镜像完成更新", normVer, downloadedPath),
		}, nil
	}
	if !strings.HasSuffix(low, ".zip") && !strings.HasSuffix(low, ".tar.gz") && !strings.HasSuffix(low, ".tgz") {
		return UpdateStageResult{
			Applied:      false,
			StagedPath:   downloadedPath,
			TargetPath:   bundlePath,
			NeedsRestart: false,
			Summary:      fmt.Sprintf("v%s 更新包已验证并保存至 %s", normVer, downloadedPath),
		}, nil
	}

	// Ensure bundle parent is writable before staging, so read-only /Applications degrades gracefully.
	if probeTmp, wErr := os.CreateTemp(filepath.Dir(bundlePath), ".furci-write-probe-*"); wErr != nil {
		return UpdateStageResult{
			Applied:      false,
			StagedPath:   downloadedPath,
			TargetPath:   bundlePath,
			NeedsRestart: false,
			Summary:      fmt.Sprintf("应用所在目录无写入权限，已将验证通过的 v%s 更新包保存至 %s", normVer, downloadedPath),
		}, nil
	} else {
		probeName := probeTmp.Name()
		_ = probeTmp.Close()
		_ = os.Remove(probeName)
	}

	workDir, err := createMacBundleWorkDir(bundlePath)
	if err != nil {
		return UpdateStageResult{
			Applied:      false,
			StagedPath:   downloadedPath,
			TargetPath:   bundlePath,
			NeedsRestart: false,
			Summary:      fmt.Sprintf("应用所在目录无写入权限，已将验证通过的 v%s 更新包保存至 %s", normVer, downloadedPath),
		}, nil
	}
	keepWork := false
	defer func() {
		if !keepWork {
			_ = os.RemoveAll(workDir)
		}
	}()

	unpackedDir := filepath.Join(workDir, "unpacked")
	if err := os.MkdirAll(unpackedDir, 0o700); err != nil {
		return UpdateStageResult{}, err
	}
	if strings.HasSuffix(low, ".zip") {
		if err := extractBundleZip(downloadedPath, unpackedDir); err != nil {
			return UpdateStageResult{}, fmt.Errorf("解压 macOS 更新包失败: %w", err)
		}
	} else {
		if err := extractTarGzSafe(downloadedPath, unpackedDir); err != nil {
			return UpdateStageResult{}, fmt.Errorf("解压 macOS tar.gz 更新包失败: %w", err)
		}
	}

	newAppPath, err := findAppBundleInDir(unpackedDir)
	if err != nil {
		return UpdateStageResult{}, err
	}
	if err := verifyMacBundleIdentifier(newAppPath); err != nil {
		return UpdateStageResult{}, err
	}

	// Verify Apple code signature whenever the new bundle OR existing target bundle is signed on darwin.
	if runtime.GOOS == "darwin" {
		_, newSignedErr := os.Stat(filepath.Join(newAppPath, "Contents", "_CodeSignature"))
		_, targetSignedErr := os.Stat(filepath.Join(bundlePath, "Contents", "_CodeSignature"))
		if newSignedErr == nil || targetSignedErr == nil {
			if out, vErr := exec.Command("/usr/bin/codesign", "--verify", "--deep", "--strict", newAppPath).CombinedOutput(); vErr != nil {
				return UpdateStageResult{}, fmt.Errorf("新版本应用代码签名校验未通过: %s", strings.TrimSpace(string(out)))
			}
		}
	}

	if isSelfRunning && runtime.GOOS == "darwin" {
		if err := startBundleSwapHelper(os.Getpid(), bundlePath, newAppPath, workDir, "/usr/bin/open"); err != nil {
			return UpdateStageResult{}, fmt.Errorf("启动退出后自动替换助手失败: %w", err)
		}
		keepWork = true
		return UpdateStageResult{
			Applied:      true,
			StagedPath:   downloadedPath,
			TargetPath:   bundlePath,
			NeedsRestart: true,
			Summary:      fmt.Sprintf("v%s 已完成签名验证并就绪，重启 Furci 后自动生效", normVer),
		}, nil
	}

	oldPath := filepath.Join(workDir, "old.app")
	if _, statErr := os.Lstat(bundlePath); statErr == nil {
		if err := os.Rename(bundlePath, oldPath); err != nil {
			return UpdateStageResult{}, fmt.Errorf("移动旧版应用包失败: %w", err)
		}
	}
	if err := os.Rename(newAppPath, bundlePath); err != nil {
		if _, oldErr := os.Lstat(oldPath); oldErr == nil {
			_ = os.Rename(oldPath, bundlePath)
		}
		return UpdateStageResult{}, fmt.Errorf("替换新版应用包失败: %w", err)
	}
	return UpdateStageResult{
		Applied:      true,
		StagedPath:   downloadedPath,
		TargetPath:   bundlePath,
		NeedsRestart: false,
		Summary:      fmt.Sprintf("已将 %s 更新至 v%s", filepath.Base(bundlePath), normVer),
	}, nil
}

func stageOrApplyWindowsExe(downloadedPath, normVer, exePath string, isSelfRunning bool) (UpdateStageResult, error) {
	workDir, err := os.MkdirTemp(filepath.Dir(exePath), ".cg-win-update-")
	if err != nil {
		return UpdateStageResult{
			Applied:      false,
			StagedPath:   downloadedPath,
			TargetPath:   exePath,
			NeedsRestart: false,
			Summary:      fmt.Sprintf("程序目录无写入权限，已将验证通过的 v%s 更新包保存至 %s", normVer, downloadedPath),
		}, nil
	}
	defer func() { _ = os.RemoveAll(workDir) }()

	low := strings.ToLower(downloadedPath)
	var stagedExe string
	switch {
	case strings.HasSuffix(low, ".zip"):
		unpackedDir := filepath.Join(workDir, "unpacked")
		if err := extractZipSafe(downloadedPath, unpackedDir); err != nil {
			return UpdateStageResult{}, fmt.Errorf("解压 Windows 更新包失败: %w", err)
		}
		found, fErr := findExeInDir(unpackedDir)
		if fErr != nil {
			return UpdateStageResult{}, fErr
		}
		stagedExe = found
	case strings.HasSuffix(low, ".tar.gz") || strings.HasSuffix(low, ".tgz"):
		unpackedDir := filepath.Join(workDir, "unpacked")
		if err := extractTarGzSafe(downloadedPath, unpackedDir); err != nil {
			return UpdateStageResult{}, fmt.Errorf("解压 Windows tar.gz 更新包失败: %w", err)
		}
		found, fErr := findExeInDir(unpackedDir)
		if fErr != nil {
			return UpdateStageResult{}, fErr
		}
		stagedExe = found
	case strings.HasSuffix(low, ".exe"):
		stagedExe = filepath.Join(workDir, "new.exe")
		if err := copyRegularFile(downloadedPath, stagedExe, 0o755); err != nil {
			return UpdateStageResult{}, fmt.Errorf("准备新版可执行文件失败: %w", err)
		}
	default:
		return UpdateStageResult{
			Applied:      false,
			StagedPath:   downloadedPath,
			TargetPath:   exePath,
			NeedsRestart: false,
			Summary:      fmt.Sprintf("v%s 更新包已验证并保存至 %s", normVer, downloadedPath),
		}, nil
	}

	// A second update in the same run finds the first one's aside file, which is the running
	// image and cannot be removed on Windows: it moves this one aside under another name.
	asideBase := filepath.Join(filepath.Dir(exePath), fmt.Sprintf(".%s.old-%d", filepath.Base(exePath), os.Getpid()))
	asidePath := asideBase
	for n := 2; n <= 9; n++ {
		if os.RemoveAll(asidePath) == nil { // nil when absent, too
			break
		}
		asidePath = fmt.Sprintf("%s-%d", asideBase, n)
	}

	hadExisting := false
	if _, statErr := os.Lstat(exePath); statErr == nil {
		if err := renameWithRetry(exePath, asidePath); err != nil {
			return UpdateStageResult{}, fmt.Errorf("重命名当前可执行文件失败: %w", err)
		}
		hadExisting = true
	}

	if err := renameWithRetry(stagedExe, exePath); err != nil {
		if hadExisting {
			_ = renameWithRetry(asidePath, exePath)
		}
		return UpdateStageResult{}, fmt.Errorf("写入新版可执行文件失败: %w", err)
	}

	if !isSelfRunning && hadExisting {
		_ = os.RemoveAll(asidePath)
	}

	summary := fmt.Sprintf("已将 %s 更新至 v%s", filepath.Base(exePath), normVer)
	if isSelfRunning {
		summary = fmt.Sprintf("v%s 已就地替换完成，重启 Furci 后生效", normVer)
	}
	return UpdateStageResult{
		Applied:      true,
		StagedPath:   downloadedPath,
		TargetPath:   exePath,
		NeedsRestart: isSelfRunning,
		Summary:      summary,
	}, nil
}

func extractBundleZip(zipPath, destDir string) error {
	if err := validateZipSafe(zipPath); err != nil {
		return err
	}
	if runtime.GOOS == "darwin" {
		if _, err := os.Stat("/usr/bin/ditto"); err == nil {
			if out, dErr := exec.Command("/usr/bin/ditto", "-x", "-k", zipPath, destDir).CombinedOutput(); dErr == nil {
				return nil
			} else {
				_ = out
			}
		}
	}
	return extractZipSafe(zipPath, destDir)
}

func ensureNoSymlinkPathComponent(destDir, cleanRel string) error {
	cur := destDir
	if st, err := os.Lstat(cur); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("目标解压目录本身为符号链接: %q", destDir)
	}
	for _, seg := range strings.Split(cleanRel, "/") {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		st, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return err
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("解压路径包含符号链接组件: %q", cleanRel)
		}
	}
	return nil
}

func validateZipSafe(zipPath string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()
	const maxTotal = uint64(MaxUpdateAssetBytes * 2)
	var totalUncompressed uint64
	for _, f := range zr.File {
		if f.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("压缩包禁止包含符号链接: %q", f.Name)
		}
		clean := path.Clean(strings.ReplaceAll(f.Name, "\\", "/"))
		if clean == "." || strings.HasPrefix(clean, "/") || !fs.ValidPath(clean) {
			return fmt.Errorf("压缩包包含非法路径 %q", f.Name)
		}
		if f.UncompressedSize64 > maxTotal || totalUncompressed > maxTotal-f.UncompressedSize64 {
			return errors.New("压缩包解压体积超出安全上限")
		}
		totalUncompressed += f.UncompressedSize64
	}
	return nil
}

func extractZipSafe(zipPath, destDir string) error {
	if err := validateZipSafe(zipPath); err != nil {
		return err
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()

	var totalWritten int64
	for _, f := range zr.File {
		if f.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("压缩包禁止包含符号链接: %q", f.Name)
		}
		clean := path.Clean(strings.ReplaceAll(f.Name, "\\", "/"))
		if clean == "." || strings.HasPrefix(clean, "/") || !fs.ValidPath(clean) {
			return fmt.Errorf("压缩包包含非法路径 %q", f.Name)
		}
		if err := ensureNoSymlinkPathComponent(destDir, clean); err != nil {
			return err
		}
		target := filepath.Join(destDir, filepath.FromSlash(clean))
		mode := f.Mode()
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			return err
		}
		if err := ensureNoSymlinkPathComponent(destDir, clean); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		perm := mode.Perm()
		if perm == 0 {
			perm = 0o644
		}
		outFile, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm|0o200)
		if err != nil {
			_ = rc.Close()
			return err
		}
		remain := int64(MaxUpdateAssetBytes*2) - totalWritten
		n, copyErr := io.Copy(outFile, io.LimitReader(rc, remain+1))
		_ = rc.Close()
		closeErr := outFile.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		totalWritten += n
		if totalWritten > MaxUpdateAssetBytes*2 {
			return errors.New("解压后总大小超出安全上限")
		}
		_ = os.Chmod(target, perm)
	}
	return nil
}

func extractTarGzSafe(archivePath, destDir string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	var totalWritten int64
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			return fmt.Errorf("tar 归档禁止包含符号链接或硬链接: %q", hdr.Name)
		}
		clean := path.Clean(strings.ReplaceAll(hdr.Name, "\\", "/"))
		if clean == "." || strings.HasPrefix(clean, "/") || !fs.ValidPath(clean) {
			return fmt.Errorf("tar 归档包含非法路径 %q", hdr.Name)
		}
		if err := ensureNoSymlinkPathComponent(destDir, clean); err != nil {
			return err
		}
		target := filepath.Join(destDir, filepath.FromSlash(clean))
		perm := fs.FileMode(hdr.Mode).Perm()
		if perm == 0 {
			perm = 0o644
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return err
			}
			if err := ensureNoSymlinkPathComponent(destDir, clean); err != nil {
				return err
			}
			outFile, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm|0o200)
			if err != nil {
				return err
			}
			remain := int64(MaxUpdateAssetBytes*2) - totalWritten
			n, copyErr := io.Copy(outFile, io.LimitReader(tr, remain+1))
			closeErr := outFile.Close()
			if copyErr != nil {
				return copyErr
			}
			if closeErr != nil {
				return closeErr
			}
			totalWritten += n
			if totalWritten > MaxUpdateAssetBytes*2 {
				return errors.New("tar 解压体积超出安全上限")
			}
			_ = os.Chmod(target, perm)
		default:
			return fmt.Errorf("不支持的 tar 条目类型: %q", hdr.Name)
		}
	}
}

func findAppBundleInDir(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	for _, e := range entries {
		if e.IsDir() && strings.HasSuffix(e.Name(), ".app") {
			candidate := filepath.Join(dir, e.Name())
			macOSDir := filepath.Join(candidate, "Contents", "MacOS")
			if bins, bErr := os.ReadDir(macOSDir); bErr == nil && len(bins) > 0 {
				return candidate, nil
			}
		}
	}
	return "", errors.New("更新压缩包中未找到有效的 macOS .app 应用包")
}

func findExeInDir(dir string) (string, error) {
	var bestPath string
	bestRank := 99
	bestDepth := 999
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		name := d.Name()
		low := strings.ToLower(name)
		if !strings.HasSuffix(low, ".exe") || strings.HasPrefix(name, ".") {
			return nil
		}
		rank := 2
		switch low {
		case "furci.exe":
			rank = 0
		case "furci-windows-amd64.exe":
			rank = 1
		}
		rel, _ := filepath.Rel(dir, p)
		depth := strings.Count(filepath.ToSlash(rel), "/")
		if bestPath == "" || rank < bestRank || (rank == bestRank && depth < bestDepth) {
			bestPath = p
			bestRank = rank
			bestDepth = depth
		}
		return nil
	})
	if bestPath == "" {
		return "", errors.New("更新压缩包中未找到 Windows .exe 可执行文件")
	}
	return bestPath, nil
}

func copyRegularFile(src, dst string, mode fs.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, copyErr := io.Copy(out, in)
	syncErr := out.Sync()
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if syncErr != nil {
		return syncErr
	}
	return closeErr
}
