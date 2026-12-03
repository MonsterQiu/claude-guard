package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestExplainUpstreamTestFailures(t *testing.T) {
	cases := []struct {
		name       string
		mode       string
		localProxy int
		err        error
		timedOut   bool
		want       string
	}{
		{"auth", DialAuto, 0, errHTTPProxyAuth, false, "账号或密码不对"},
		{"auth over port 4070", DialAuto, 0, errors.New("dial tcp 1.2.3.4:4070: i/o timeout"), false, "连不上节点，本机也没有打开代理软件"},
		{"chain without proxy", DialChain, 0, errors.New("未检测到运行中的本地代理软件，无法借道连接专属 IP"), false, "本机没有打开代理软件"},
		{"both routes", DialAuto, 7890, fmt.Errorf("借道本地代理 :7890 与直连均无法连接专属 IP（借道：x；直连：y）"), false, "借道 :7890 和直连都连不上节点"},
		{"chain only", DialChain, 7890, errors.New("eof"), false, "借道 :7890 连不上节点"},
		{"tls", DialAuto, 0, errors.New("专属代理 TLS 握手失败: eof"), false, "节点协议不匹配"},
		{"timeout no proxy", DialAuto, 0, context.DeadlineExceeded, true, "连不上节点，本机也没有打开代理软件"},
		{"direct timeout", DialDirect, 0, errors.New("i/o timeout"), false, "直连连不上节点"},
		{"refused", DialDirect, 0, errors.New("dial tcp 1.2.3.4:1: connect: connection refused"), false, "节点拒绝连接"},
		{"dial ok, probe failed", DialAuto, 0, nil, false, "连上了节点，但打不开外网"},
		{"unknown", DialDirect, 0, errors.New("weird"), false, "测试没有通过"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := UpstreamTestResult{DialMode: tc.mode, LocalProxy: tc.localProxy}
			ExplainUpstreamTest(&res, tc.err, tc.timedOut)
			if res.OK {
				t.Fatal("unreachable node reported OK")
			}
			if res.Problem != tc.want {
				t.Fatalf("Problem = %q, want %q", res.Problem, tc.want)
			}
			if res.Fix == "" {
				t.Fatal("no fix given")
			}
			if tc.err != nil && res.Detail != tc.err.Error() {
				t.Fatalf("Detail = %q, want the dial error", res.Detail)
			}
		})
	}
}

func TestExplainUpstreamTestReachable(t *testing.T) {
	res := UpstreamTestResult{Exit: ExitInfo{Reachable: true, CountryName: "美国", NodeType: "isp"}, Purity: PurityResult{Checked: true, Score: 92}}
	ExplainUpstreamTest(&res, nil, false)
	if !res.OK || res.Problem != "" {
		t.Fatalf("clean node: OK=%v Problem=%q", res.OK, res.Problem)
	}

	res = UpstreamTestResult{Exit: ExitInfo{Reachable: true, CountryName: "中国香港", Restricted: true}}
	ExplainUpstreamTest(&res, nil, false)
	if res.OK || !strings.Contains(res.Problem, "受限地区（中国香港）") {
		t.Fatalf("restricted node: OK=%v Problem=%q", res.OK, res.Problem)
	}

	res = UpstreamTestResult{Exit: ExitInfo{Reachable: true, NodeType: "hosting"}}
	ExplainUpstreamTest(&res, nil, false)
	if !res.OK || !strings.Contains(res.Problem, "机房 IP") {
		t.Fatalf("hosting node: OK=%v Problem=%q", res.OK, res.Problem)
	}

	res = UpstreamTestResult{Exit: ExitInfo{Reachable: true, NodeType: "isp"}, Purity: PurityResult{Checked: true, Score: 41}}
	ExplainUpstreamTest(&res, nil, false)
	if !res.OK || !strings.Contains(res.Problem, "41 分") {
		t.Fatalf("low purity: OK=%v Problem=%q", res.OK, res.Problem)
	}

	res = UpstreamTestResult{
		Exit:   ExitInfo{Reachable: true, NodeType: "isp"},
		Purity: PurityResult{Checked: true, Score: 72, RiskFlags: []string{"VPN", "代理"}},
	}
	ExplainUpstreamTest(&res, nil, false)
	if !res.OK || !strings.Contains(res.Problem, "VPN、代理") {
		t.Fatalf("risk flags on ISP: OK=%v Problem=%q", res.OK, res.Problem)
	}

	res = UpstreamTestResult{
		Exit:   ExitInfo{Reachable: true, CountryCode: "HK"},
		Purity: PurityResult{Checked: true, Score: 0, Grade: PurityGradeRestricted},
	}
	ExplainUpstreamTest(&res, nil, false)
	if res.OK || !strings.Contains(res.Problem, "受限地区") {
		t.Fatalf("restricted purity grade must fail: OK=%v Problem=%q", res.OK, res.Problem)
	}
}

func TestUpstreamTestRoute(t *testing.T) {
	r := UpstreamTestResult{OK: true, ChainPort: 7890, LocalProxy: 7890}
	if r.RouteText() != "借道 :7890" || r.RouteNote() != "" {
		t.Fatalf("chained: %q / %q", r.RouteText(), r.RouteNote())
	}
	r = UpstreamTestResult{OK: true, LocalProxy: 7890}
	if r.RouteText() != "直连" || r.RouteNote() != "借道 :7890 连不上节点，已自动改走直连" {
		t.Fatalf("fell back: %q / %q", r.RouteText(), r.RouteNote())
	}
	r.DialMode = DialDirect
	if r.RouteNote() != "" {
		t.Fatalf("direct mode should not explain the route: %q", r.RouteNote())
	}
}
