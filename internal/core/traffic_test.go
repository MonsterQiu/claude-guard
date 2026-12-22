package core

import (
	"strings"
	"testing"
)

func TestClaudeLink(t *testing.T) {
	const signIn = "https://claude.com/cai/oauth/authorize?code=true&client_id=9d1c250a&response_type=code" +
		"&redirect_uri=https%3A%2F%2Fplatform.claude.com%2Foauth%2Fcode%2Fcallback&scope=user%3Aprofile+user%3Ainference&state=a-b_c"
	for text, want := range map[string]string{
		signIn: signIn,
		"https://claude.ai/magic-link#0a1b2c:dXNlckBleGFtcGxlLmNvbQ==":       "https://claude.ai/magic-link#0a1b2c:dXNlckBleGFtcGxlLmNvbQ==",
		"https://platform.claude.com/oauth/authorize?a=[1]&b='2'(3)*!$,;~@/": "https://platform.claude.com/oauth/authorize?a=[1]&b='2'(3)*!$,;~@/",
		"https://console.anthropic.com/login":                                "https://console.anthropic.com/login",
		"HTTPS://Claude.AI/login":                                            "HTTPS://Claude.AI/login",
		"  https://claude.ai\r\n":                                            "https://claude.ai",
		// Selected in a terminal, which broke it into lines.
		signIn[:80] + "\n" + signIn[80:160] + "\n  " + signIn[160:] + "\n": signIn,
	} {
		if got := ClaudeLink(text); got != want {
			t.Errorf("ClaudeLink(%q) = %q, want %q", text, got, want)
		}
	}
	for _, text := range []string{
		"", "claude.ai", "claude.ai/login", "//claude.ai/login", "hello", "https://", "https:claude.ai", "https:///claude.ai",
		"http://claude.ai/login", "claude://claude.ai/new", "javascript:alert('https://claude.ai')", "file:///claude.ai", "--proxy-server=https://claude.ai",
		"https://example.com/", "https://example.com/https://claude.ai", "https://example.com?u=https://claude.ai", "https://example.com#.claude.ai",
		"https://notclaude.ai/", "https://claude.ai.example.com/", "https://claude.aii/", "https://ai/", "https://claude.ai./",
		"https://accounts.google.com/", "https://claudeusercontent.com/", // other sites Claude needs are not its own
		"https://claude.ai@example.com/", "https://user:pass@claude.ai/", "https://@claude.ai/", "https://claude.ai:8443/",
		`https://example.com\.claude.ai/`, `https://example.com\@claude.ai/`, `https://claude.ai\@example.com/`, "https://example.com%2f.claude.ai/",
		"https://сlaude.ai/", "https://claude。ai/", "https://claude.ai/登录", "请打开 https://claude.ai/login", "https://claude.ai/\x00login", "https://claude.ai/\"login",
		"https://claude.ai/" + strings.Repeat("a", 8<<10),
	} {
		if got := ClaudeLink(text); got != "" {
			t.Errorf("ClaudeLink(%.80q) = %.80q, want none", text, got)
		}
	}
}
