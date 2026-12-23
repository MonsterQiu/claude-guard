package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	ExpiryStatusNone    = ""
	ExpiryStatusActive  = "active"
	ExpiryStatusSoon    = "soon"
	ExpiryStatusExpired = "expired"
)

// EvaluateExpiry evaluates a "YYYY-MM-DD" expiration date relative to now.
// Returns status:
//   - "" when expiresAt is empty or unparseable
//   - "active" when daysLeft > 3
//   - "soon" when 0 <= daysLeft <= 3
//   - "expired" when daysLeft < 0
func EvaluateExpiry(expiresAt string, now time.Time) (daysLeft int, status string, note string) {
	s := strings.TrimSpace(expiresAt)
	if s == "" {
		return 0, ExpiryStatusNone, ""
	}
	datePart := s
	if len(datePart) > 10 {
		datePart = datePart[:10]
	}
	parsed, err := time.Parse("2006-01-02", datePart)
	if err != nil {
		return 0, ExpiryStatusNone, ""
	}

	y, m, d := now.Date()
	todayUTC := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	expUTC := time.Date(parsed.Year(), parsed.Month(), parsed.Day(), 0, 0, 0, 0, time.UTC)
	daysLeft = int(expUTC.Sub(todayUTC) / (24 * time.Hour))

	formatted := expUTC.Format("2006-01-02")
	switch {
	case daysLeft < 0:
		return daysLeft, ExpiryStatusExpired, fmt.Sprintf("专属节点已于 %s 到期（逾期 %d 天）", formatted, -daysLeft)
	case daysLeft == 0:
		return 0, ExpiryStatusSoon, fmt.Sprintf("专属节点今日到期 (%s)", formatted)
	case daysLeft <= 3:
		return daysLeft, ExpiryStatusSoon, fmt.Sprintf("专属节点将于 %d 天后到期 (%s)", daysLeft, formatted)
	default:
		return daysLeft, ExpiryStatusActive, fmt.Sprintf("有效期至 %s（剩余 %d 天）", formatted, daysLeft)
	}
}

type remoteSubscriptionEnvelope struct {
	Token string `json:"token"`
}

// FetchRemoteSubscription fetches a remote activation payload ("cg1://..." plain text or {"token":"cg1://..."} JSON)
// using 127.0.0.1:localProxyPort when localProxyPort > 0 (or direct when <= 0) with a 5-second timeout.
func FetchRemoteSubscription(ctx context.Context, subURL string, localProxyPort int) (TokenPayload, error) {
	rawURL := strings.TrimSpace(subURL)
	if rawURL == "" {
		return TokenPayload{}, fmt.Errorf("远程订阅地址为空")
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return TokenPayload{}, fmt.Errorf("远程订阅地址无效（需为 HTTPS 链接）")
	}

	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	tr := &http.Transport{
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   4 * time.Second,
		ResponseHeaderTimeout: 4500 * time.Millisecond,
	}
	if localProxyPort > 0 {
		proto := DetectProxyProtocol(localProxyPort)
		proxyURL, pErr := url.Parse(ProxyURL(localProxyPort, proto))
		if pErr != nil {
			return TokenPayload{}, fmt.Errorf("本地代理端口格式无效: %w", pErr)
		}
		tr.Proxy = http.ProxyURL(proxyURL)
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Transport: tr,
		Timeout:   5 * time.Second,
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
	if err != nil {
		return TokenPayload{}, err
	}
	req.Header.Set("Accept", "application/json, text/plain;q=0.9")
	req.Header.Set("User-Agent", "Furci/"+Version)

	resp, err := client.Do(req)
	if err != nil {
		return TokenPayload{}, fmt.Errorf("拉取远程订阅失败: %w", redactSubscriptionURLError(err, u))
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return TokenPayload{}, fmt.Errorf("远程订阅返回异常状态码 (%d)", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	if err != nil {
		return TokenPayload{}, fmt.Errorf("读取远程订阅响应失败: %w", err)
	}

	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return TokenPayload{}, fmt.Errorf("远程订阅返回内容为空")
	}
	if len(trimmed) > len(ActivationTokenPrefix) && strings.EqualFold(trimmed[:len(ActivationTokenPrefix)], ActivationTokenPrefix) {
		return DecodeActivationToken(trimmed)
	}

	var env remoteSubscriptionEnvelope
	if err := json.Unmarshal(body, &env); err == nil && strings.TrimSpace(env.Token) != "" {
		return DecodeActivationToken(env.Token)
	}
	return TokenPayload{}, fmt.Errorf("远程订阅内容未包含有效的 cg1:// 激活码")
}

// redactSubscriptionURLError strips userinfo, query parameters, fragments, and token-bearing paths
// from url.Error instances returned by http.Client.Do so subscription secrets are never echoed.
func redactSubscriptionURLError(err error, fallback *url.URL) error {
	if err == nil {
		return nil
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		safeURL := ""
		if parsed, pErr := url.Parse(ue.URL); pErr == nil && parsed.Host != "" {
			safeURL = parsed.Scheme + "://" + parsed.Host + "/[REDACTED]"
		} else if fallback != nil && fallback.Host != "" {
			safeURL = fallback.Scheme + "://" + fallback.Host + "/[REDACTED]"
		} else {
			safeURL = "[REDACTED]"
		}
		return &url.Error{Op: ue.Op, URL: safeURL, Err: ue.Err}
	}
	return err
}
