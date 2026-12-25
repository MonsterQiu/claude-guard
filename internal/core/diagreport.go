package core

import (
	"fmt"
	"net"
	"regexp"
	"runtime"
	"strings"
	"unicode/utf8"
)

var (
	reDiagCGToken           = regexp.MustCompile(`(?i)cg1://[^\s,;'"` + "`" + `)\]}]+`)
	reDiagSealed            = regexp.MustCompile(`(?i)enc1:[^\s,;'"` + "`" + `)\]}]+`)
	reDiagSchemeAuth        = regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://)\S*@([^\s"'<>，。；、）」]*)`)
	reDiagBareAuth          = regexp.MustCompile(`()[^\s/@:]+:(?:/?[^\s/]\S*|/)@([^\s"'<>，。；、）」]*)`) // not a scheme, whose colon has // after it; also catches user:/@host
	reDiagAuthDigestHeader  = regexp.MustCompile(`(?i)(["']?(?:proxy-authorization|authorization)["']?\s*:\s*["']?)(digest)\s+(?:[a-z0-9_-]+=(?:"(?:\\.|[^"\\])*"|[^,\s;'"` + "`" + `)\]}]+)(?:\s*,\s*)?)+(["']?)`)
	reDiagAuthHeader        = regexp.MustCompile(`(?i)(["']?(?:proxy-authorization|authorization)["']?\s*:\s*["']?)(basic|bearer|token)\s+[^\s,;'"` + "`" + `)\]}]+(["']?)`)
	reDiagKVSecretDQuote    = regexp.MustCompile(`(?i)(["']?\b(?:password|passwd|pwd|pass|secret|token|api[_-]?key|proxy-authorization|authorization)\b["']?\s*[=:]\s*)"((?:\\.|[^"\\])*)"`)
	reDiagKVSecretSQuote    = regexp.MustCompile(`(?i)(["']?\b(?:password|passwd|pwd|pass|secret|token|api[_-]?key|proxy-authorization|authorization)\b["']?\s*[=:]\s*)'((?:\\.|[^'\\])*)'`)
	reDiagKVSecretTruncated = regexp.MustCompile(`(?i)(["']?\b(?:password|passwd|pwd|pass|secret|token|api[_-]?key|proxy-authorization|authorization)\b["']?\s*[=:]\s*)(["'])(?:\\.|[^\r\n])*$`)
	reDiagKVSecret          = regexp.MustCompile(`(?i)\b(password|passwd|pwd|pass|secret|token|api[_-]?key)\s*([=:])\s*([^\s,;'"` + "`" + `)\]}]+)`)
	reDiagQuerySecret       = regexp.MustCompile(`(?i)([?&](?:token|key|secret|password|passwd|pwd|auth|sig|api[_-]?key)=)([^&\s,;'"` + "`" + `)\]}]+)`)
	reDiagIPv4              = regexp.MustCompile(`\d{1,3}(?:\.\d{1,3}){3}`) // also within a node's name, as in "US_203.0.113.9"
	reDiagIPv6Cand          = regexp.MustCompile(`[0-9a-fA-F:]{2,}`)
	reDiagLink              = regexp.MustCompile(`(?i)((?:https?|wss?)://)[^\s"'<>，。；、）」]+`)
	reDiagSocksPathLink     = regexp.MustCompile(`(?i)((?:socks5h?|socks5s|socks)://)([^@\s"'<>，。；、）」]+/[^\s"'<>，。；、）」]+)`)
	// reDiagRevColonAuth matches reversed user:pass:host:port (IPv4, IPv6, or domain, including inside JSON strings/quoted text).
	reDiagRevColonAuth = regexp.MustCompile(`(^|[\s"'=:,({\[「（])[^\s"'=:,({\[「（]+:[^\s"']+:(?:\[[0-9a-fA-F:.]+\]|\d{1,3}(?:\.\d{1,3}){3}|(?:[a-zA-Z0-9_-]+\.)+[a-zA-Z][a-zA-Z0-9-]+)(:\d{2,5})\b`)
	// reDiagColonAuth matches the end of a host:port:user:pass (including empty-user host:port::pass) that runs into surrounding text.
	reDiagColonAuth = regexp.MustCompile(`(:\d{2,5}):[^\s:]*:[^\s"'<>，。；、）」}\]]+`)
	reDiagHost      = regexp.MustCompile(`^(?:\[[0-9a-fA-F:.]+\]|\d{1,3}(?:\.\d{1,3}){3}|(?:[a-zA-Z0-9_-]+\.)+[a-zA-Z][a-zA-Z0-9-]+|localhost)(?::\d{1,5})?(?:[/),;:\]}].*)?$`)
	reDiagDomain    = regexp.MustCompile(`(?i)(?:[a-z0-9_-]+\.)+[a-z][a-z0-9_-]+`)
	// reDiagNotDomain matches what only looks like a domain name: files, "Client.Timeout" in Go's
	// errors, and the network adapter of Clash.Meta.
	reDiagNotDomain = regexp.MustCompile(`(?i)\.(?:exe|dll|cmd|bat|ps1|js|jsonl?|log|txt|plist|dmg|timeout|meta)$|^(?:claude|furci)\.app$`)
)

// FormatSupportDiagReport builds a concise 8–12 line redacted plain-text diagnostic summary
// suitable for copying directly into customer support chats without leaking raw IPs or credentials.
func FormatSupportDiagReport(snap StatusSnapshot, purity *PurityResult, recentEvents []string) string {
	ver := strings.TrimSpace(snap.Version)
	if ver == "" {
		ver = Version
	}
	ver = strings.TrimPrefix(ver, "v")

	osName := strings.TrimSpace(snap.Platform)
	if osName == "" {
		osName = runtime.GOOS
	}
	osArch := fmt.Sprintf("%s/%s", osName, runtime.GOARCH)

	updated := strings.TrimSpace(snap.UpdatedAt)
	if updated == "" {
		updated = "-"
	}

	guardState := "未开启"
	if snap.Enabled {
		guardState = "已开启"
	}
	wdState := "未运行"
	if snap.WatchdogActive {
		wdState = "运行中"
	}
	appState := "未运行"
	if !snap.ClaudeAppInstalled && !snap.ClaudeAppRunning {
		appState = "未安装"
	} else if snap.ClaudeAppFrozen {
		appState = "已急停冻结"
	} else if snap.ClaudeAppRunning {
		appState = "运行中"
	}

	modeLabel := "本地代理"
	if snap.ChannelMode == ChannelUpstream {
		upSum := strings.TrimSpace(snap.UpstreamSummary)
		if upSum == "" {
			upSum = "未配置节点"
		}
		dial := strings.TrimSpace(snap.UpstreamDialMode)
		if dial == "" {
			dial = DialAuto
		}
		modeLabel = fmt.Sprintf("专属IP (%s, 拨号=%s)", SanitizeDiagText(upSum), dial)
	}

	proto := strings.TrimSpace(snap.ProxyProtocol)
	if proto == "" {
		proto = "auto"
	}
	portState := "未连通"
	if snap.ProxyPortOpen {
		portState = "已监听"
	}
	proxyDesc := "未分配"
	if snap.ProxyPort > 0 {
		proxyDesc = fmt.Sprintf(":%d (%s/%s)", snap.ProxyPort, proto, portState)
	}

	relayDesc := "关闭"
	if snap.RelayActive && snap.RelayPort > 0 {
		relayDesc = fmt.Sprintf(":%d", snap.RelayPort)
	}
	chainDesc := "直连/无"
	if snap.LocalChainPort > 0 {
		chainDesc = fmt.Sprintf(":%d", snap.LocalChainPort)
	}

	tunDesc := "未启用"
	if snap.TunActive {
		if iface := strings.TrimSpace(snap.TunInterface); iface != "" {
			tunDesc = fmt.Sprintf("已启用(%s)", iface)
		} else {
			tunDesc = "已启用"
		}
	} else if iface := strings.TrimSpace(snap.TunInterface); iface != "" {
		tunDesc = fmt.Sprintf("常规网卡(%s)", iface)
	}

	lockDesc := strings.TrimSpace(snap.KernelLockMode)
	if lockDesc == "" {
		lockDesc = "默认代理守护"
	}

	var exitLine string
	rawExitIPField := strings.TrimSpace(snap.ExitIPMasked)
	if rawExitIPField == "" {
		rawExitIPField = strings.TrimSpace(snap.ExitIP)
	}
	if !snap.ExitReachable && strings.TrimSpace(snap.ExitCountry) == "" && rawExitIPField == "" {
		note := strings.TrimSpace(snap.StatusNote)
		if note == "" {
			note = "出口不可达"
		}
		exitLine = fmt.Sprintf("出口特征: 不可达 · 备注=%s", SanitizeDiagText(note))
	} else {
		maskedIP := sanitizeMaskedIPField(rawExitIPField)
		cCode := strings.ToUpper(strings.TrimSpace(snap.ExitCountry))
		if cCode == "" {
			cCode = "--"
		}
		cName := strings.TrimSpace(snap.ExitCountryName)
		if cName == "" {
			cName = CountryDisplayName(cCode)
		}
		nodeLabel := strings.TrimSpace(snap.ExitNodeLabel)
		if nodeLabel == "" {
			if snap.ExitNodeType == "hosting" {
				nodeLabel = "机房节点"
			} else if snap.ExitNodeType == "isp" {
				nodeLabel = "ISP 住宅"
			} else {
				nodeLabel = "未分类"
			}
		}
		restFlag := "正常"
		if snap.ExitRestricted {
			restFlag = "受限高危"
		}
		exitLine = fmt.Sprintf("出口特征: %s(%s) · IP=%s · 类型=%s · 延迟=%dms · 状态=%s",
			cName, cCode, maskedIP, nodeLabel, snap.ExitLatencyMs, restFlag)
	}

	tzMode := strings.TrimSpace(snap.TimezoneMode)
	if tzMode == "" {
		tzMode = TimezoneAuto
	}
	effTZ := strings.TrimSpace(snap.EffectiveTimezone)
	if effTZ == "" {
		effTZ = "系统默认"
	}
	localeLabel := "关闭"
	if snap.LocaleAlign {
		localeLabel = "开启"
	}

	lines := make([]string, 0, 12)
	lines = append(lines,
		fmt.Sprintf("Furci 诊断摘要 (v%s · %s · %s)", ver, osArch, updated),
		fmt.Sprintf("防护状态: %s · 看门狗=%s · 桌面端=%s", guardState, wdState, appState),
		fmt.Sprintf("通道模式: %s", modeLabel),
		fmt.Sprintf("端口链路: 代理=%s · 中转=%s · 前置链=%s", proxyDesc, relayDesc, chainDesc),
		fmt.Sprintf("网络环境: TUN=%s · 内核锁=%s", tunDesc, lockDesc),
		exitLine,
		fmt.Sprintf("时区对齐: 生效=%s (策略=%s) · 语言对齐=%s", effTZ, tzMode, localeLabel),
	)

	if purity != nil && (purity.Checked || strings.TrimSpace(purity.Summary) != "" || strings.TrimSpace(purity.Grade) != "") {
		if sum := strings.TrimSpace(purity.Summary); sum != "" {
			lines = append(lines, fmt.Sprintf("纯净评级: %s", SanitizeDiagText(sum)))
		} else {
			lines = append(lines, fmt.Sprintf("纯净评级: %s (%d/100) · 抖动=%dms",
				SanitizeDiagText(purity.Grade), purity.Score, purity.JitterMs))
		}
	}

	var cleanEvents []string
	for _, ev := range recentEvents {
		s := SanitizeDiagText(ev)
		if s == "" {
			continue
		}
		cleanEvents = append(cleanEvents, truncateRunes(s, 120))
		if len(cleanEvents) == 3 {
			break
		}
	}

	if len(cleanEvents) == 0 {
		if last := SanitizeDiagText(snap.LastEventSummary); last != "" {
			lines = append(lines, fmt.Sprintf("近期事件: %s", truncateRunes(last, 120)))
		} else {
			lines = append(lines, "近期事件: 暂无拦截或异常记录")
		}
	} else {
		for i, ev := range cleanEvents {
			lines = append(lines, fmt.Sprintf("事件[%d]: %s", i+1, ev))
		}
	}

	// Ensure at least 8 lines even when purity is nil and there is only 1 event line (7 base + 1 = 8).
	for i := range lines {
		lines[i] = SanitizeDiagText(lines[i])
	}
	return strings.Join(lines, "\n")
}

// SanitizeDiagText scrubs raw IPv4/IPv6 addresses, proxy lines containing credentials,
// URL userinfo, cg1:// activation codes, enc1: sealed blobs, key-value secrets, links (that of
// a subscription hands out its node) and domain names, which may be a node's, but for the
// well-known ones of Claude and the exit probes.
func SanitizeDiagText(s string) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}

	// 1. Scrub activation tokens, sealed blobs, HTTP auth headers, and links first.
	// Also scrub quoted KV/JSON secrets (paired-quote with escape awareness + truncated quotes)
	// before generic colon/link regexes so passwords containing colons, quotes, or '@' cannot escape.
	s = reDiagCGToken.ReplaceAllString(s, "cg1://[REDACTED]")
	s = reDiagSealed.ReplaceAllString(s, "enc1:[REDACTED]")
	s = reDiagAuthDigestHeader.ReplaceAllString(s, "${1}${2} [REDACTED]${3}")
	s = reDiagAuthHeader.ReplaceAllString(s, "${1}${2} [REDACTED]${3}")
	s = reDiagKVSecretDQuote.ReplaceAllString(s, `${1}"[REDACTED]"`)
	s = reDiagKVSecretSQuote.ReplaceAllString(s, `${1}'[REDACTED]'`)
	s = reDiagKVSecretTruncated.ReplaceAllString(s, "${1}${2}[REDACTED]")
	s = reDiagLink.ReplaceAllString(s, "${1}[REDACTED]")
	s = reDiagSocksPathLink.ReplaceAllString(s, "${1}[REDACTED]")
	s = reDiagQuerySecret.ReplaceAllString(s, "${1}[REDACTED]")

	// 2. Scrub any proxy delivery token (host:port:user:pass, [ipv6]:port:user:pass, or scheme/bare auth@host:port)
	// before generic @ regexes so passwords containing '@' are wiped in full.
	fields := strings.Fields(s)
	for i, tok := range fields {
		lead, coreTok, trail := trimOuterPunct(tok)
		if coreTok == "" {
			continue
		}
		if u, err := ParseProxyLine(coreTok); err == nil && (u.Username != "" || u.Password != "") {
			host := u.Host
			if ip := net.ParseIP(host); ip != nil {
				host = maskAnyIP(ip)
			}
			fields[i] = fmt.Sprintf("%s%s:%d:[REDACTED]%s", lead, host, u.Port, trail)
		}
	}
	s = strings.Join(fields, " ")

	// 3. Scrub any remaining URL userinfo (e.g. non-proxy schemes or portless user:pass@host / user:/@host),
	// colon-delimited credentials (both host:port:user:pass and reversed user:pass:ip:port), and KV/JSON secrets.
	s = hideDiagAuth(reDiagSchemeAuth, s)
	s = hideDiagAuth(reDiagBareAuth, s)
	s = reDiagRevColonAuth.ReplaceAllString(s, "${1}[REDACTED]${2}")
	s = reDiagColonAuth.ReplaceAllString(s, "${1}:[REDACTED]")
	s = reDiagKVSecret.ReplaceAllString(s, "${1}${2}[REDACTED]")

	// 4. Hide the names of nodes
	s = reDiagDomain.ReplaceAllStringFunc(s, func(m string) string {
		if IsClaudeEcosystemHost(m) || reDiagNotDomain.MatchString(m) {
			return m
		}
		return "[REDACTED]"
	})

	// 5. Mask any remaining raw IPv4 addresses
	s = reDiagIPv4.ReplaceAllStringFunc(s, func(m string) string {
		ip := net.ParseIP(m)
		if ip == nil || ip.To4() == nil {
			return m
		}
		return maskAnyIP(ip)
	})

	// 6. Mask any remaining raw IPv6 addresses (without false-positiving on HH:MM:SS timestamps)
	s = reDiagIPv6Cand.ReplaceAllStringFunc(s, maskDiagIPv6Candidate)

	return s
}

func maskDiagIPv6Candidate(m string) string {
	if strings.Count(m, ":") < 2 || strings.Contains(m, "*") {
		return m
	}
	// Try the full candidate and colon-trimmed variants (covering leading+trailing colons such as
	// "proxy:2001:db8:abcd::1: refused").
	for _, addr := range []string{m, strings.TrimSuffix(m, ":"), strings.TrimPrefix(m, ":"), strings.Trim(m, ":")} {
		if addr != "" {
			if ip := net.ParseIP(addr); ip != nil && ip.To4() == nil {
				return strings.Replace(m, addr, maskAnyIP(ip), 1)
			}
		}
	}
	// Handle hex-letter prefixes attached with or without a colon before an unbracketed IPv6 address
	// (e.g. "deadbeef:2001:db8::1", "cafe:2001:db8::1:", or "deadbeef2001:db8::1").
	// If the first colon-delimited segment exceeds 4 hex digits (e.g. "deadbeef2001:db8:face::1"
	// where the prefix ran directly into the first IPv6 hextet without a colon), try splitting
	// the prefix off before scanning colon boundaries so we mask from "2001:db8:..." instead
	// of treating "db8:face::1" as the IPv6 start.
	if firstColon := strings.IndexByte(m, ':'); firstColon > 4 {
		splitAt := firstColon - 4
		tail := m[splitAt:]
		for _, cand := range []string{tail, strings.TrimSuffix(tail, ":")} {
			if cand != "" {
				if ip := net.ParseIP(cand); ip != nil && ip.To4() == nil {
					return m[:splitAt] + strings.Replace(tail, cand, maskAnyIP(ip), 1)
				}
			}
		}
	}
	for idx := 0; idx < len(m); idx++ {
		if m[idx] != ':' {
			continue
		}
		tail := m[idx+1:]
		if strings.Count(tail, ":") < 2 {
			break
		}
		for _, cand := range []string{tail, strings.TrimSuffix(tail, ":")} {
			if cand != "" {
				if ip := net.ParseIP(cand); ip != nil && ip.To4() == nil {
					return m[:idx+1] + strings.Replace(tail, cand, maskAnyIP(ip), 1)
				}
			}
		}
	}
	return m
}

// hideDiagAuth hides what comes before the last @ in the matches of re. What comes after it stays only
// if it is a host: it may also be the rest of a password that contains an @.
func hideDiagAuth(re *regexp.Regexp, s string) string {
	return re.ReplaceAllStringFunc(s, func(m string) string {
		parts := re.FindStringSubmatch(m)
		if reDiagHost.MatchString(parts[2]) {
			return parts[1] + "[REDACTED]@" + parts[2]
		}
		return parts[1] + "[REDACTED]"
	})
}

func sanitizeMaskedIPField(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return "未知"
	}
	if strings.Contains(v, "*") {
		return SanitizeDiagText(v)
	}
	if ip := net.ParseIP(v); ip != nil {
		return maskAnyIP(ip)
	}
	return SanitizeDiagText(v)
}

func maskAnyIP(ip net.IP) string {
	if ip.IsLoopback() {
		if ip.To4() != nil {
			return "loopback"
		}
		return "loopback6"
	}
	if v4 := ip.To4(); v4 != nil {
		return MaskIP(v4.String())
	}
	return MaskIP(ip.String())
}

func trimOuterPunct(tok string) (lead, mid, trail string) {
	const cut = "()<>\"'`,;"
	start := 0
	for start < len(tok) && strings.IndexByte(cut, tok[start]) >= 0 {
		start++
	}
	end := len(tok)
	for end > start && strings.IndexByte(cut, tok[end-1]) >= 0 {
		end--
	}
	return tok[:start], tok[start:end], tok[end:]
}

func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 || utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	runes := []rune(s)
	return string(runes[:maxRunes-1]) + "…"
}
