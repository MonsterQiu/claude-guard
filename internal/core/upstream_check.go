package core

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
)

// UpstreamTestResult is what testing a node found, for the result card of
// the node editor: where the node exits, how pure its IP is, which way the
// connection went and, when something is wrong, what in plain words and what
// to do about it.
type UpstreamTestResult struct {
	Exit   ExitInfo
	Purity PurityResult
	// ChainPort is the local proxy port the test reached the node through, 0 for direct.
	ChainPort int
	// LocalProxy is the local proxy port found on this machine, 0 for none.
	LocalProxy int
	DialMode   string
	// OK says the node can be used: it answered and does not exit in a restricted region.
	OK bool
	// Problem is a one-line headline: why the test failed, or, when OK, a warning (or "").
	Problem string
	// Fix says what to do about Problem.
	Fix string
	// Detail is the technical error behind a failure, for the curious and for support.
	Detail string
}

// RouteText names the way the test reached the node: "直连" or "借道 :7890".
func (r UpstreamTestResult) RouteText() string {
	if r.ChainPort > 0 {
		return fmt.Sprintf("借道 :%d", r.ChainPort)
	}
	return "直连"
}

// RouteNote explains a route the user might not expect: the smart mode found a
// local proxy but went direct, because the proxy could not reach the node.
func (r UpstreamTestResult) RouteNote() string {
	if r.OK && r.ChainPort == 0 && r.LocalProxy > 0 && normalizedDialMode(r.DialMode) == DialAuto {
		return fmt.Sprintf("借道 :%d 连不上节点，已自动改走直连", r.LocalProxy)
	}
	return ""
}

func normalizedDialMode(mode string) string {
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		return DialAuto
	}
	return mode
}

// ExplainUpstreamTest fills OK, Problem, Fix and Detail of res from its Exit
// and Purity, given the last error dialing the node (nil when the dial
// worked) and whether the test ran out of time.
func ExplainUpstreamTest(res *UpstreamTestResult, dialErr error, timedOut bool) {
	res.OK, res.Problem, res.Fix, res.Detail = false, "", "", ""
	exit := res.Exit
	if exit.Reachable {
		switch {
		case exit.Restricted || (res.Purity.Checked && res.Purity.Grade == PurityGradeRestricted):
			name := strings.TrimSpace(exit.CountryName)
			if name == "" {
				name = strings.ToUpper(exit.CountryCode)
			}
			if name == "" {
				name = "受限地区"
			}
			res.Problem = fmt.Sprintf("节点在受限地区（%s）", name)
			res.Fix = "Claude 不支持这个地区，请换美国、日本等地区的节点"
		case exit.NodeType == "hosting":
			res.OK = true
			if len(res.Purity.RiskFlags) > 0 {
				res.Problem = fmt.Sprintf("这是机房 IP，且检测到风险标记：%s", strings.Join(res.Purity.RiskFlags, "、"))
			} else {
				res.Problem = "这是机房 IP，比住宅 IP 更容易被 Claude 风控"
			}
			res.Fix = "长期使用建议换成住宅 IP"
		case len(res.Purity.RiskFlags) > 0:
			res.OK = true
			res.Problem = fmt.Sprintf("检测到风险标记：%s", strings.Join(res.Purity.RiskFlags, "、"))
			res.Fix = "可以使用，但更容易触发风控，建议换干净的住宅 IP"
		case res.Purity.Checked && res.Purity.Score > 0 && res.Purity.Score < 60:
			res.OK = true
			res.Problem = fmt.Sprintf("纯净度偏低（%d 分）", res.Purity.Score)
			res.Fix = "可以使用，但被风控的可能更大"
		default:
			res.OK = true
		}
		return
	}

	if dialErr != nil {
		res.Detail = dialErr.Error()
	} else {
		res.Detail = strings.TrimSpace(exit.Message)
	}
	mode := normalizedDialMode(res.DialMode)
	msg := ""
	if dialErr != nil {
		msg = dialErr.Error()
	}
	timeoutish := timedOut || isTimeoutish(dialErr)

	switch {
	case strings.Contains(msg, "账号或密码"):
		res.Problem = "账号或密码不对"
		res.Fix = "核对激活码或账号密码是否复制完整；刚续费的话点「更新订阅」"
	case strings.Contains(msg, "未检测到运行中的本地代理软件"):
		res.Problem = "本机没有打开代理软件"
		res.Fix = "「借道梯子」需要先打开 Clash、v2rayN、小火箭等代理软件；不用梯子可在高级设置里把拨号方式改成「智能」"
	case strings.Contains(msg, "与直连均无法连接"):
		res.Problem = fmt.Sprintf("借道 :%d 和直连都连不上节点", res.LocalProxy)
		res.Fix = "确认代理软件已连上可用的线路，再核对节点地址和端口；仍不行可能是节点已过期，请联系卖家"
	case mode == DialChain && res.LocalProxy > 0:
		res.Problem = fmt.Sprintf("借道 :%d 连不上节点", res.LocalProxy)
		res.Fix = "确认代理软件已连上可用的线路；或在高级设置里把拨号方式改成「智能」，借道不通时自动改走直连"
	case strings.Contains(msg, "TLS 握手失败"):
		res.Problem = "节点协议不匹配"
		res.Fix = "在高级设置里把协议改成「自动」或「HTTP」再试"
	case mode != DialDirect && res.LocalProxy == 0 && timeoutish:
		res.Problem = "连不上节点，本机也没有打开代理软件"
		res.Fix = "国内网络一般直连不了海外节点：先打开 Clash、v2rayN、小火箭等代理软件，再点「测试」"
	case mode == DialDirect && timeoutish:
		res.Problem = "直连连不上节点"
		res.Fix = "国内网络一般需要借道：打开代理软件后，在高级设置里把拨号方式改成「智能」"
	case isConnRefused(dialErr):
		res.Problem = "节点拒绝连接"
		res.Fix = "核对地址和端口是否正确；节点可能已停用，请联系卖家"
	case dialErr == nil:
		res.Problem = "连上了节点，但打不开外网"
		res.Fix = "节点可能已过期或被限速，稍后再试或联系卖家"
	default:
		res.Problem = "测试没有通过"
		res.Fix = "核对地址、端口和账号密码后再试"
	}
}

func isTimeoutish(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	s := strings.ToLower(err.Error())
	for _, kw := range []string{"timeout", "timed out", "deadline exceeded", "unreachable", "connection reset", "no route to host", "无法借道"} {
		if strings.Contains(s, kw) {
			return true
		}
	}
	return false
}

func isConnRefused(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "connection refused") || strings.Contains(s, "actively refused")
}
