package core

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
)

const (
	ActivationTokenPrefix = "cg1://"
	SealedSecretPrefix    = "enc1:"

	tokenKeyDomain = "furci/v1.3/activation-token"
	sealKeyDomain  = "furci/v1.3/at-rest-upstream"
)

// TokenPayload represents the decrypted payload of a cg1:// commercial activation token.
type TokenPayload struct {
	Upstream        UpstreamConfig   `json:"upstream"`
	BackupUpstream  *UpstreamConfig  `json:"backupUpstream,omitempty"`
	UpstreamPool    []UpstreamConfig `json:"upstreamPool,omitempty"`
	Label           string           `json:"label,omitempty"`
	ExpiresAt       string           `json:"expiresAt,omitempty"`
	SubscriptionURL string           `json:"subscriptionUrl,omitempty"`
	AllowClaudeOnly bool             `json:"allowClaudeOnly"`
}

type sealedUpstreamPayload struct {
	Protocol string `json:"p,omitempty"`
	Host     string `json:"h"`
	Port     int    `json:"pt"`
	Username string `json:"u,omitempty"`
	Password string `json:"pw,omitempty"`
	SNI      string `json:"sni,omitempty"`
	SPKIPin  string `json:"spki,omitempty"`
	Label    string `json:"l,omitempty"`
	DialMode string `json:"d,omitempty"`
}

// cryptoKeys memoizes deriveCryptoKey: a key depends on its domain alone, and
// deriving it takes 4096 SHA-256 rounds, which every config load, watchdog
// tick and relay update would otherwise pay again for each sealed node.
var cryptoKeys sync.Map // domain → [32]byte

// deriveCryptoKey deterministically derives a 32-byte AES-256 key for a given domain
// without embedding high-entropy secret strings in source binaries.
func deriveCryptoKey(domain string) [32]byte {
	if k, ok := cryptoKeys.Load(domain); ok {
		return k.([32]byte)
	}
	k := computeCryptoKey(domain)
	cryptoKeys.Store(domain, k)
	return k
}

func computeCryptoKey(domain string) [32]byte {
	var seed [32]byte
	binary.LittleEndian.PutUint64(seed[0:8], 0x43475f4445534b31)
	binary.LittleEndian.PutUint64(seed[8:16], 0x9e3779b97f4a7c15)
	binary.LittleEndian.PutUint64(seed[16:24], 0xbf58476d1ce4e5b9)
	binary.LittleEndian.PutUint64(seed[24:32], 0x94d049bb133111eb)

	h := sha256.New()
	h.Write(seed[:])
	h.Write([]byte("::"))
	h.Write([]byte(domain))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	for i := 0; i < 4096; i++ {
		round := sha256.New()
		round.Write(out[:])
		var idx [4]byte
		binary.LittleEndian.PutUint32(idx[:], uint32(i))
		round.Write(idx[:])
		round.Write([]byte(domain))
		copy(out[:], round.Sum(nil))
	}
	return out
}

func encryptAESGCM(key [32]byte, plain, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plain, aad), nil
}

func decryptAESGCM(key [32]byte, sealed, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(sealed) < ns+gcm.Overhead() {
		return nil, fmt.Errorf("加密数据长度不足或已损坏")
	}
	return gcm.Open(nil, sealed[:ns], sealed[ns:], aad)
}

// EncodeActivationToken encrypts a TokenPayload using AES-256-GCM and encodes it as "cg1://<base64url>".
func EncodeActivationToken(p TokenPayload) (string, error) {
	unsealUpstreamInPlace(&p.Upstream)
	p.Upstream.SealedSecret = ""
	if !p.Upstream.IsValid() {
		return "", fmt.Errorf("激活码主节点配置无效")
	}
	if strings.TrimSpace(p.Upstream.Protocol) == "" {
		p.Upstream.Protocol = UpstreamProtoAuto
	}
	if strings.TrimSpace(p.Upstream.DialMode) == "" {
		p.Upstream.DialMode = DialAuto
	}
	p.Upstream.Bundled = true

	if lbl := strings.TrimSpace(p.Label); lbl != "" && strings.TrimSpace(p.Upstream.Label) == "" {
		p.Upstream.Label = lbl
	} else if lbl == "" && strings.TrimSpace(p.Upstream.Label) != "" {
		p.Label = strings.TrimSpace(p.Upstream.Label)
	}

	if p.BackupUpstream != nil {
		b := *p.BackupUpstream
		unsealUpstreamInPlace(&b)
		b.SealedSecret = ""
		if b.IsValid() {
			if strings.TrimSpace(b.Protocol) == "" {
				b.Protocol = UpstreamProtoAuto
			}
			if strings.TrimSpace(b.DialMode) == "" {
				b.DialMode = DialAuto
			}
			b.Bundled = true
			p.BackupUpstream = &b
		} else {
			p.BackupUpstream = nil
		}
	}

	if len(p.UpstreamPool) > 0 {
		pool := make([]UpstreamConfig, 0, len(p.UpstreamPool))
		for _, item := range p.UpstreamPool {
			unsealUpstreamInPlace(&item)
			item.SealedSecret = ""
			if !item.IsValid() {
				continue
			}
			if strings.TrimSpace(item.Protocol) == "" {
				item.Protocol = UpstreamProtoAuto
			}
			if strings.TrimSpace(item.DialMode) == "" {
				item.DialMode = DialAuto
			}
			item.Bundled = true
			pool = append(pool, item)
		}
		p.UpstreamPool = pool
	}

	p.ExpiresAt = strings.TrimSpace(p.ExpiresAt)
	p.SubscriptionURL = strings.TrimSpace(p.SubscriptionURL)

	plain, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	cipherBlob, err := encryptAESGCM(deriveCryptoKey(tokenKeyDomain), plain, []byte("cg1-v1"))
	if err != nil {
		return "", err
	}
	return ActivationTokenPrefix + base64.RawURLEncoding.EncodeToString(cipherBlob), nil
}

// DecodeActivationToken parses and decrypts a "cg1://..." encrypted activation token.
func DecodeActivationToken(token string) (TokenPayload, error) {
	s := strings.TrimSpace(token)
	if idx := strings.IndexAny(s, "\r\n"); idx >= 0 {
		s = strings.TrimSpace(s[:idx])
	}
	if len(s) <= len(ActivationTokenPrefix) || !strings.EqualFold(s[:len(ActivationTokenPrefix)], ActivationTokenPrefix) {
		return TokenPayload{}, fmt.Errorf("激活码格式错误（需以 cg1:// 开头）")
	}
	rawB64 := strings.TrimRight(strings.TrimSpace(s[len(ActivationTokenPrefix):]), "=")
	cipherBlob, err := base64.RawURLEncoding.DecodeString(rawB64)
	if err != nil {
		return TokenPayload{}, fmt.Errorf("激活码 Base64 解码失败: %w", err)
	}

	plain, err := decryptAESGCM(deriveCryptoKey(tokenKeyDomain), cipherBlob, []byte("cg1-v1"))
	if err != nil {
		return TokenPayload{}, fmt.Errorf("激活码校验失败或已损坏")
	}

	var p TokenPayload
	if err := json.Unmarshal(plain, &p); err != nil {
		return TokenPayload{}, fmt.Errorf("激活码负载解析失败: %w", err)
	}

	unsealUpstreamInPlace(&p.Upstream)
	if !p.Upstream.IsValid() {
		return TokenPayload{}, fmt.Errorf("激活码中缺少有效的专属节点地址")
	}
	p.Upstream.Bundled = true
	if strings.TrimSpace(p.Upstream.Protocol) == "" {
		p.Upstream.Protocol = UpstreamProtoAuto
	}
	if strings.TrimSpace(p.Upstream.DialMode) == "" {
		p.Upstream.DialMode = DialAuto
	}
	if lbl := strings.TrimSpace(p.Label); lbl != "" && strings.TrimSpace(p.Upstream.Label) == "" {
		p.Upstream.Label = lbl
	} else if lbl == "" && strings.TrimSpace(p.Upstream.Label) != "" {
		p.Label = strings.TrimSpace(p.Upstream.Label)
	}

	if p.BackupUpstream != nil {
		unsealUpstreamInPlace(p.BackupUpstream)
		if p.BackupUpstream.IsValid() {
			p.BackupUpstream.Bundled = true
			if strings.TrimSpace(p.BackupUpstream.Protocol) == "" {
				p.BackupUpstream.Protocol = UpstreamProtoAuto
			}
			if strings.TrimSpace(p.BackupUpstream.DialMode) == "" {
				p.BackupUpstream.DialMode = DialAuto
			}
		} else {
			p.BackupUpstream = nil
		}
	}

	if len(p.UpstreamPool) > 0 {
		pool := make([]UpstreamConfig, 0, len(p.UpstreamPool))
		for _, item := range p.UpstreamPool {
			unsealUpstreamInPlace(&item)
			item.SealedSecret = ""
			if !item.IsValid() {
				continue
			}
			if strings.TrimSpace(item.Protocol) == "" {
				item.Protocol = UpstreamProtoAuto
			}
			if strings.TrimSpace(item.DialMode) == "" {
				item.DialMode = DialAuto
			}
			item.Bundled = true
			pool = append(pool, item)
		}
		p.UpstreamPool = pool
	}

	p.ExpiresAt = strings.TrimSpace(p.ExpiresAt)
	p.SubscriptionURL = strings.TrimSpace(p.SubscriptionURL)
	return p, nil
}

// SealUpstreamSecret encrypts UpstreamConfig endpoint & credentials into an "enc1:<base64url>" blob.
func SealUpstreamSecret(u UpstreamConfig) (string, error) {
	if !u.IsValid() && strings.TrimSpace(u.SealedSecret) != "" {
		unsealed, err := UnsealUpstreamSecret(u.SealedSecret)
		if err != nil {
			return "", err
		}
		u = unsealed
	}
	if !u.IsValid() {
		return "", fmt.Errorf("节点地址无效，无法加密保存")
	}
	payload := sealedUpstreamPayload{
		Protocol: strings.TrimSpace(u.Protocol),
		Host:     strings.TrimSpace(u.Host),
		Port:     u.Port,
		Username: u.Username,
		Password: u.Password,
		SNI:      strings.TrimSpace(u.SNI),
		SPKIPin:  strings.TrimSpace(u.SPKIPin),
		Label:    strings.TrimSpace(u.Label),
		DialMode: strings.TrimSpace(u.DialMode),
	}
	plain, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	cipherBlob, err := encryptAESGCM(deriveCryptoKey(sealKeyDomain), plain, []byte("enc1-v1"))
	if err != nil {
		return "", err
	}
	return SealedSecretPrefix + base64.RawURLEncoding.EncodeToString(cipherBlob), nil
}

// UnsealUpstreamSecret decrypts an "enc1:<base64url>" blob back into an in-memory UpstreamConfig.
func UnsealUpstreamSecret(sealed string) (UpstreamConfig, error) {
	s := strings.TrimSpace(sealed)
	if !strings.HasPrefix(s, SealedSecretPrefix) {
		return UpstreamConfig{}, fmt.Errorf("无效的加密节点标识")
	}
	rawB64 := strings.TrimRight(strings.TrimSpace(s[len(SealedSecretPrefix):]), "=")
	cipherBlob, err := base64.RawURLEncoding.DecodeString(rawB64)
	if err != nil {
		return UpstreamConfig{}, fmt.Errorf("加密节点解码失败: %w", err)
	}
	plain, err := decryptAESGCM(deriveCryptoKey(sealKeyDomain), cipherBlob, []byte("enc1-v1"))
	if err != nil {
		return UpstreamConfig{}, fmt.Errorf("加密节点解密失败: %w", err)
	}
	var payload sealedUpstreamPayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		return UpstreamConfig{}, fmt.Errorf("加密节点数据解析失败: %w", err)
	}
	proto := strings.TrimSpace(payload.Protocol)
	if proto == "" {
		proto = UpstreamProtoAuto
	}
	dial := strings.TrimSpace(payload.DialMode)
	if dial == "" {
		dial = DialAuto
	}
	u := UpstreamConfig{
		Protocol:     proto,
		Host:         strings.TrimSpace(payload.Host),
		Port:         payload.Port,
		Username:     payload.Username,
		Password:     payload.Password,
		SNI:          strings.TrimSpace(payload.SNI),
		SPKIPin:      strings.TrimSpace(payload.SPKIPin),
		Label:        strings.TrimSpace(payload.Label),
		DialMode:     dial,
		Bundled:      true,
		SealedSecret: s,
	}
	if !u.IsValid() {
		return UpstreamConfig{}, fmt.Errorf("加密节点内容缺少有效主机或端口")
	}
	return u, nil
}

// SealBundledUpstream returns a disk-safe copy of u with SealedSecret populated and plaintext credentials cleared.
func SealBundledUpstream(u UpstreamConfig) (UpstreamConfig, error) {
	sealed, err := SealUpstreamSecret(u)
	if err != nil {
		return UpstreamConfig{}, err
	}
	u.Bundled = true
	u.SealedSecret = sealed
	u.Host = ""
	u.Port = 0
	u.Username = ""
	u.Password = ""
	u.SNI = ""
	u.SPKIPin = ""
	return u, nil
}

// SealBundledUpstreamPool returns disk-safe copies of all valid pool entries with SealedSecret populated and plaintext fields cleared.
func SealBundledUpstreamPool(pool []UpstreamConfig) ([]UpstreamConfig, error) {
	if len(pool) == 0 {
		return nil, nil
	}
	out := make([]UpstreamConfig, 0, len(pool))
	for _, u := range pool {
		sealed, err := SealBundledUpstream(u)
		if err != nil {
			return nil, err
		}
		out = append(out, sealed)
	}
	return out, nil
}

func sealUpstreamForDisk(u *UpstreamConfig) error {
	if u == nil || !u.Bundled {
		if u != nil && !u.Bundled {
			u.SealedSecret = ""
		}
		return nil
	}
	if u.IsValid() {
		sealed, err := SealUpstreamSecret(*u)
		if err != nil {
			return err
		}
		u.SealedSecret = sealed
	}
	if u.SealedSecret != "" {
		u.Host = ""
		u.Port = 0
		u.Username = ""
		u.Password = ""
		u.SNI = ""
		u.SPKIPin = ""
	}
	return nil
}

func unsealUpstreamInPlace(u *UpstreamConfig) {
	if u == nil || strings.TrimSpace(u.SealedSecret) == "" {
		return
	}
	restored, err := UnsealUpstreamSecret(u.SealedSecret)
	if err != nil {
		return
	}
	if lbl := strings.TrimSpace(u.Label); lbl != "" {
		restored.Label = lbl
	}
	if dm := strings.TrimSpace(u.DialMode); dm != "" {
		restored.DialMode = dm
	}
	if pr := strings.TrimSpace(u.Protocol); pr != "" && pr != UpstreamProtoAuto {
		restored.Protocol = pr
	}
	if sni := strings.TrimSpace(u.SNI); sni != "" {
		restored.SNI = sni
	}
	if pin := strings.TrimSpace(u.SPKIPin); pin != "" {
		restored.SPKIPin = pin
	}
	*u = restored
}
