package core

import (
	"context"
	"net"
	"strings"
	"testing"
)

// What goes to support must not lead anybody to a node: not by its name, nor by the link of a
// subscription, which hands out the node's account to whoever opens it.
func TestSanitizeDiagTextHidesNodes(t *testing.T) {
	user, half, rest, path := "u"+randomFixtureVal(t), randomFixtureVal(t), randomFixtureVal(t), randomFixtureVal(t)
	pass := "p:" + half + "@" + rest
	node := UpstreamConfig{Protocol: UpstreamProtoSOCKS5, Host: "gate.isp.example", Port: 10002, Username: user, Password: pass}
	labeled := node
	labeled.Label = "美西"
	line := strings.Join([]string{node.Host, "10002", user, pass}, ":")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closed := ln.Addr().String()
	ln.Close()
	_, subErr := FetchRemoteSubscription(context.Background(), "http://"+closed+"/v1/"+path+"?key="+path, 0)
	if subErr == nil {
		t.Fatal("expected an error from a closed port")
	}

	for _, text := range []string{
		node.MaskedSummary(),
		labeled.MaskedSummary(),
		poolCandidateLabel(node, 0),
		line,
		"节点「" + line + "」已保存",
		"socks5://" + user + ":" + pass + "@gate.isp.example:10002",
		"节点" + user + ":/" + pass + "@gate.isp.example:10002，请重试",
		"节点[2001:db8::9]:10002:" + user + ":" + pass + "，请重试",
		"dial tcp: lookup gate.isp.example on 192.0.2.53:53: no such host",
		"无法解析域名gate.isp.example，请检查",
		"x509: certificate is valid for *.isp.example, not gate.isp.example",
		"节点_gate.isp.example_备用",
		subErr.Error(),
		`Get "https://sub.isp.example/v1/` + path + `?key=` + path + `": dial tcp: lookup sub.isp.example: i/o timeout`,
		"订阅 https://sub.isp.example:8443/" + path + "，稍后再试",
	} {
		got := SanitizeDiagText(text)
		for _, secret := range []string{"gate", "isp.example", user, half, rest, path} {
			if strings.Contains(got, secret) {
				t.Errorf("%q shows %q: %q", text, secret, got)
			}
		}
	}
	for _, text := range []string{"203.0.113.9", "美国_203.0.113.9", "IP203.0.113.9", "出口203.0.113.9已连接", "(203.0.113.9 · ISP 住宅)"} {
		if got := SanitizeDiagText(text); strings.Contains(got, "113.9") || !strings.Contains(got, "203.0.*.*") {
			t.Errorf("%q became %q, want the lower half of the address hidden", text, got)
		}
	}
	for _, text := range []string{"(2001:db8:85a3::7334)", "出口 2001:db8:85a3::7334: timeout", "出口IP:2001:db8:85a3::7334"} {
		if got := SanitizeDiagText(text); strings.Contains(got, "85a3") || strings.Contains(got, "7334") {
			t.Errorf("%q became %q, want the lower part of the address hidden", text, got)
		}
	}
}

// Hiding names must leave what support needs to understand an event.
func TestSanitizeDiagTextKeepsTheRest(t *testing.T) {
	for _, text := range []string{
		"常规出口 US，claude.ai 独立走向 美国，虚拟时区已自动对齐",
		"api.anthropic.com:443 · www.cloudflare.com",
		"context deadline exceeded (Client.Timeout exceeded while awaiting headers)",
		`exec: "C:\Program Files\Claude\claude.exe": file does not exist`,
		"The application /Applications/Claude.app cannot be opened",
		"settings.json 缺少有效的根 JSON 对象",
		"已更新至 v1.5.3 · 上一版本 v1.5.2",
		"生效=America/Los_Angeles · 12-22 19:12:04 · net/http: HTTP/1.x transport connection broken",
		"经 Clash Verge (:7897) 转发 · 118ms / 抖动 9ms",
		"网络环境: TUN=已启用(Clash.Meta) · 内核锁=默认代理守护",
	} {
		if got := SanitizeDiagText(text); got != text {
			t.Errorf("%q became %q", text, got)
		}
	}
}
