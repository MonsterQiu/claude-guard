package core

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	_ "time/tzdata"
)

// macOS lets no program in a sandbox, as Claude Code is, hand switches to an app that it opens: the
// protected browser would come up as the user's everyday one. So it is the gateway, outside of the
// sandbox, that opens the pages Claude Code wants the user to see.

const (
	openLinkPath = "/furci/open-link"
	// openLinkHeader is there for websites. One in the user's browser can send requests to this
	// computer, too, but not with a header of its own.
	openLinkHeader      = "X-Furci-Open-Link"
	openLinkTokenHeader = "X-Furci-Open-Token"
	envOpenLinkToken    = "FURCI_OPEN_LINK_TOKEN"
)

var (
	openLinkTokenMu       sync.Mutex
	fallbackOpenLinkToken string
)

func openLinkTokenPath() string {
	return filepath.Join(HomeDir(), "open-link.token")
}

func generateOpenLinkToken() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return fmt.Sprintf("%032x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b[:])
}

func isValidOpenLinkTokenValue(tok string) bool {
	if len(tok) < 16 || len(tok) > 128 {
		return false
	}
	return !hasUnsafeHostChars(tok)
}

func loadOrCreateOpenLinkToken() string {
	if env := strings.TrimSpace(os.Getenv(envOpenLinkToken)); isValidOpenLinkTokenValue(env) {
		return env
	}

	openLinkTokenMu.Lock()
	defer openLinkTokenMu.Unlock()

	p := openLinkTokenPath()
	if data, err := os.ReadFile(p); err == nil {
		if tok := strings.TrimSpace(string(data)); isValidOpenLinkTokenValue(tok) {
			return tok
		}
	}

	dir := HomeDir()
	tok := generateOpenLinkToken()
	if err := os.MkdirAll(dir, 0o700); err == nil {
		_ = os.Chmod(dir, 0o700)
		if err := WriteFileAtomic(p, []byte(tok+"\n"), 0o600); err == nil {
			return tok
		}
	}

	if fallbackOpenLinkToken == "" {
		fallbackOpenLinkToken = tok
	}
	return fallbackOpenLinkToken
}

func isValidOpenLinkTimezone(tz string) bool {
	if tz == "" {
		return true
	}
	if len(tz) > 64 || hasUnsafeHostChars(tz) || strings.HasPrefix(tz, "/") || strings.Contains(tz, "..") {
		return false
	}
	_, err := time.LoadLocation(tz)
	return err == nil
}

// LinkOpener opens link in the protected browser, which goes online through the gateway on port.
type LinkOpener func(port int, link, timezone string) error

// WithLinkOpener has the gateway open the links that RequestOpenLink asks for.
func WithLinkOpener(open LinkOpener) RelayOption {
	return func(r *RelayServer) {
		r.openLink = open
	}
}

type openLinkRequest struct {
	Link     string `json:"link"`
	Timezone string `json:"timezone"`
}

func (r *RelayServer) handleOpenLink(w http.ResponseWriter, req *http.Request) {
	port := r.Port()
	if r.openLink == nil {
		http.NotFound(w, req)
		return
	}
	// Reject non-POST (including OPTIONS preflight), browser Origin headers, missing custom header,
	// or non-loopback Host header (DNS rebinding / CSRF defense).
	if req.Method != http.MethodPost ||
		req.Header.Get("Origin") != "" ||
		req.Header.Get(openLinkHeader) == "" ||
		req.Host != fmt.Sprintf("127.0.0.1:%d", port) {
		http.Error(w, "Furci: not allowed", http.StatusForbidden)
		return
	}
	wantToken := loadOrCreateOpenLinkToken()
	gotToken := req.Header.Get(openLinkTokenHeader)
	if wantToken == "" || len(gotToken) != len(wantToken) || subtle.ConstantTimeCompare([]byte(gotToken), []byte(wantToken)) != 1 {
		http.Error(w, "Furci: not allowed", http.StatusForbidden)
		return
	}
	if blocked, reason := r.IsSoftBlocked(); blocked {
		msg := "Furci Gateway Fail-Closed"
		if reason != "" {
			msg += ": " + reason
		}
		http.Error(w, msg, http.StatusServiceUnavailable)
		return
	}
	var ask openLinkRequest
	if err := json.NewDecoder(io.LimitReader(req.Body, 32<<10)).Decode(&ask); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	link := ClaudeLink(ask.Link)
	if link == "" {
		http.Error(w, "这不是 Claude 网站的链接", http.StatusBadRequest)
		return
	}
	if !isValidOpenLinkTimezone(ask.Timezone) {
		http.Error(w, "时区参数无效", http.StatusBadRequest)
		return
	}
	if err := r.openLink(port, link, ask.Timezone); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// LinkGatewayReady checks the local link opener before starting a browser
// outside the sandbox. An open TCP port alone may now belong to a different
// service. Never send the sign-in URL or token, follow redirects or use a proxy.
func LinkGatewayReady(port int) bool {
	if port < 1 || port > 65535 {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, fmt.Sprintf("http://127.0.0.1:%d/", port), nil)
	if err != nil {
		return false
	}
	tr := &http.Transport{DisableKeepAlives: true, MaxResponseHeaderBytes: 8 << 10}
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode == http.StatusOK && resp.Header.Get("X-Furci-Relay") == "1" && resp.Header.Get(openLinkHeader) == "1"
}

// RequestOpenLink has the gateway on port open link, one of Claude's, in the protected browser.
func RequestOpenLink(ctx context.Context, port int, link, timezone string) error {
	body, err := json.Marshal(openLinkRequest{Link: link, Timezone: timezone})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("http://127.0.0.1:%d%s", port, openLinkPath), bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set(openLinkHeader, "1")
	req.Header.Set(openLinkTokenHeader, loadOrCreateOpenLinkToken())
	tr := &http.Transport{DialContext: (&net.Dialer{Timeout: time.Second}).DialContext} // not by way of $HTTP_PROXY
	defer tr.CloseIdleConnections()
	resp, err := (&http.Client{Transport: tr}).Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return errors.New("浏览器一直没有打开，请再试一次")
		}
		return errors.New("Furci 的网关没有在运行")
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNoContent {
		return nil
	}
	why, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode == http.StatusOK { // what a gateway before v1.6.0 says to everything
		return errors.New("Furci 需要重启才能打开登录页，请退出后重新打开它")
	}
	return errors.New(strings.TrimSpace(string(why)))
}
