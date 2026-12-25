package core

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestRequestOpenLink(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	const signIn = "https://claude.com/cai/oauth/authorize?code=true&state=a"
	var opened []string
	var refuse error
	r := NewLocalGatewayRelay(nil, nil, WithLinkOpener(func(port int, link, timezone string) error {
		opened = append(opened, fmt.Sprint(port, " ", link, " ", timezone))
		return refuse
	}))
	port, err := r.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(r.Stop)
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")

	// When the gateway is soft-blocked (Fail-Closed), /furci/open-link must refuse with 503.
	r.SetSoftBlocked(true, "no exit")
	if err := RequestOpenLink(t.Context(), port, signIn, "America/New_York"); err == nil || !strings.Contains(err.Error(), "Fail-Closed") || len(opened) > 0 {
		t.Fatalf("soft-blocked open-link = %v, opened %q; want Fail-Closed error and no browser launch", err, opened)
	}
	r.SetSoftBlocked(false, "")

	if err := RequestOpenLink(t.Context(), port, signIn, "America/New_York"); err != nil {
		t.Fatal(err)
	}
	if want := fmt.Sprint(port, " ", signIn, " America/New_York"); len(opened) != 1 || opened[0] != want {
		t.Fatalf("opened %q, want %q", opened, want)
	}
	refuse = errors.New("Chrome 没有打开")
	if err := RequestOpenLink(t.Context(), port, signIn, ""); err == nil || err.Error() != "Chrome 没有打开" {
		t.Errorf("the gateway's reason came as %v", err)
	}
	refuse, opened = nil, nil
	if err := RequestOpenLink(t.Context(), port, "https://claude.ai.example.com/", ""); err == nil || len(opened) > 0 {
		t.Errorf("another site's link: %v, opened %q", err, opened)
	}

	// What a website or unauthenticated local process can send.
	at := fmt.Sprintf("http://127.0.0.1:%d%s", port, openLinkPath)
	validTok := loadOrCreateOpenLinkToken()
	for name, change := range map[string]func(*http.Request){
		"without the header": func(req *http.Request) { req.Header.Del(openLinkHeader) },
		"without the token":  func(req *http.Request) { req.Header.Del(openLinkTokenHeader) },
		"with wrong token":   func(req *http.Request) { req.Header.Set(openLinkTokenHeader, strings.Repeat("0", len(validTok))) },
		"with Origin header": func(req *http.Request) { req.Header.Set("Origin", "https://evil.example") },
		"by another name":    func(req *http.Request) { req.Host = fmt.Sprintf("example.com:%d", port) },
		"with GET":           func(req *http.Request) { req.Method = http.MethodGet },
		"asking first":       func(req *http.Request) { req.Method = http.MethodOptions },
	} {
		req, _ := http.NewRequest(http.MethodPost, at, strings.NewReader(`{"link":"`+signIn+`"}`))
		req.Header.Set(openLinkHeader, "1")
		req.Header.Set(openLinkTokenHeader, validTok)
		change(req)
		resp, err := (&http.Client{Transport: &http.Transport{}}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || resp.Header.Get("Access-Control-Allow-Origin") != "" || len(opened) > 0 {
			t.Errorf("%s: %s, opened %q", name, resp.Status, opened)
		}
	}

	former := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "Furci Local Relay Ready") }))
	var n int
	_, _ = fmt.Sscanf(former.Listener.Addr().String(), "127.0.0.1:%d", &n)
	if err := RequestOpenLink(t.Context(), n, signIn, ""); err == nil || !strings.Contains(err.Error(), "重启") {
		t.Errorf("a gateway of a former version: %v", err)
	}
	former.Close()
	if err := RequestOpenLink(t.Context(), n, signIn, ""); err == nil || !strings.Contains(err.Error(), "没有在运行") {
		t.Errorf("without a gateway: %v", err)
	}
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, req *http.Request) {
		_, _ = io.Copy(io.Discard, req.Body)
		<-req.Context().Done()
	}))
	defer slow.Close()
	_, _ = fmt.Sscanf(slow.Listener.Addr().String(), "127.0.0.1:%d", &n)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if err := RequestOpenLink(ctx, n, signIn, ""); err == nil || !strings.Contains(err.Error(), "再试一次") {
		t.Errorf("a browser that does not open: %v", err)
	}
}
