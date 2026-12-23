package core

import (
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// A program that goes online without a proxy is seen from where the computer's virtual network card
// leads, whatever proxy Furci's own environment names.
func TestV162_TraceWithoutProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("ALL_PROXY", "socks5://127.0.0.1:1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/blocked" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte("ip=203.0.113.10\nloc=HK\ncolo=HKG\n"))
	}))
	defer srv.Close()
	if got := ProbeDomainExitTraceWithoutProxy(t.Context(), srv.URL+"/trace"); !got.Reachable || got.Country != "HK" || got.RawIP != "203.0.113.10" {
		t.Errorf("%+v", got)
	}
	if got := ProbeDomainExitTraceWithoutProxy(t.Context(), srv.URL+"/blocked"); got.Reachable || !got.BlockedByEdge || got.StatusCode != http.StatusForbidden {
		t.Errorf("%+v", got)
	}
}

// The mark of a stopped Claude Duet is one of its own, and does not bring back ~/.furci.
func TestV162_DuetFrozenMark(t *testing.T) {
	home := t.TempDir()
	t.Setenv("FURCI_HOME", home)
	MarkDuetFrozen("没有代理")
	if reason, ok := DuetFrozenMark(); !ok || reason != "没有代理" {
		t.Errorf("%q %v", reason, ok)
	}
	if _, ok := ClaudeFrozenMark(); ok {
		t.Error("Claude is marked, too")
	}
	ClearDuetFrozen()
	if _, ok := DuetFrozenMark(); ok {
		t.Error("the mark is still there")
	}
	if err := os.RemoveAll(home); err != nil {
		t.Fatal(err)
	}
	MarkDuetFrozen("没有代理")
	if _, err := os.Stat(home); err == nil {
		t.Error("the mark brought back a removed ~/.furci")
	}
}

// CI came upon this by chance: what follows an @ in a password stayed in the exported event log, if
// the address of the proxy came right after other text.
func TestV162_PasswordsWithAnAtSignAreHidden(t *testing.T) {
	const user, pass = "uAAAA", "p:BBBB@CCCC"
	for _, text := range []string{
		"操作失败：socks5://" + user + ":" + pass + "@203.0.113.9:8000",
		"节点「socks5://" + user + ":" + pass + "@203.0.113.9:8000」连不上",
		"failed: socks5://" + user + ":" + pass + "@gate.isp.example:8000",
		"操作失败：socks5://" + user + ":p@BB/BB@CCCC@gate.isp.example:8000",
		"操作失败：socks5://AAAA@example.com:" + pass + "@gate.isp.example:8000",
		"操作失败：" + user + ":" + pass + "@gate.isp.example:8000",
		"操作失败：gate.isp.example:8000:" + user + ":" + pass,
		"节点[2001:db8::9]:10002:" + user + ":" + pass + "，请重试",
		"节点[2001:db8::9]:10002:" + user + ":" + pass + "!CC",
		"操作失败：socks5://gate.isp.example:8000:" + user + ":" + pass,
		"主用socks5://" + user + ":" + pass + "@203.0.113.9:8000、备用socks5://" + user + ":" + pass + "@203.0.113.8:8000",
	} {
		got := SanitizeDiagText(text)
		for _, secret := range []string{"AAAA", "BB", "CC", "113."} {
			if strings.Contains(got, secret) {
				t.Errorf("%q shows %q: %q", text, secret, got)
			}
		}
	}
	// What helps to understand the event stays.
	got := SanitizeDiagText("操作失败：socks5://" + user + ":" + pass + "@203.0.113.9:8000/，请重试")
	if want := "操作失败：socks5://[REDACTED]@203.0.*.*:8000/，请重试"; got != want {
		t.Errorf("%q, want %q", got, want)
	}
}
