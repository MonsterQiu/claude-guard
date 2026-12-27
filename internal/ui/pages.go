package uiapp

import (
	"fmt"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"github.com/egoist/mygo"
	"github.com/egoist/mygo/ui"

	"furci/internal/core"
)

// ── 概览 Overview ────────────────────────────────────────────────────────────

func (d *DesktopUI) overviewPage(c *ui.Context, p palette) {
	if d.showOnboarding() {
		d.onboardingCard(c, p)
		d.recentActivity(c, p)
		return
	}
	d.heroCard(c, p)
	d.diagNoticeBar(c, p)

	ui.Row(c).Gap(12).Children(func() {
		v, cap, tn := d.channelTile()
		statTile(c, p, LinkSVG, "连接通道", v, cap, tn)
		v, cap, tn = d.exitTile()
		statTile(c, p, GlobeSVG, "出口节点", v, cap, tn)
	})
	ui.Row(c).Gap(12).Children(func() {
		v, cap := d.timezoneTile()
		statTile(c, p, ClockSVG, "运行时区", v, cap, toneNeutral)
		v, cap, tn := d.cliTile()
		statTile(c, p, PromptSVG, "终端与插件", v, cap, tn)
	})

	if d.snap.ChannelMode == core.ChannelUpstream || d.snap.TotalTrafficBytes > 0 || d.snap.ExpiresAt != "" {
		d.usageStrip(c, p)
	}
	d.recentActivity(c, p)
}

func (d *DesktopUI) localProxyDisplayName() string {
	if app := strings.TrimSpace(d.snap.ProxyAppName); app != "" {
		return app
	}
	return "本地代理"
}

// routeDiagBannerState derives a concise 1-line diagnostic notice and recovery action
// from StatusSnapshot. Returns ok=false when there is nothing actionable to report.
func (d *DesktopUI) routeDiagBannerState() (ok bool, tn tone, reason, tooltip, actionLabel, actionKind string) {
	s := d.snap
	ws := strings.ToLower(strings.TrimSpace(s.WatchdogState))
	freezeReason := strings.TrimSpace(s.FreezeReason)
	diagReason := strings.TrimSpace(s.RouteDiagReason)
	dialErr := strings.TrimSpace(s.LastDialError)
	probeWarn := strings.TrimSpace(s.ExitProbeWarning)
	rawAction := strings.TrimSpace(s.RouteDiagAction)
	lowerAction := strings.ToLower(rawAction)

	if lowerAction == "none" || rawAction == "无需操作" {
		diagReason = ""
	}

	switch {
	case freezeReason != "":
		reason = freezeReason
		tn = toneBad
	case diagReason != "":
		reason = diagReason
		if s.ClaudeAppFrozen || ws == "frozen" || s.ExitRestricted {
			tn = toneBad
		} else {
			tn = toneWarn
		}
	case !s.ExitReachable && dialErr != "":
		reason = dialErr
		tn = toneWarn
	case probeWarn != "":
		reason = probeWarn
		tn = toneWarn
	default:
		return false, toneNeutral, "", "", "", ""
	}

	tooltip = reason
	if dialErr != "" && dialErr != reason {
		tooltip = reason + "\n" + dialErr
	}

	switch {
	case lowerAction == "config" || lowerAction == "configure" || lowerAction == "upstream" ||
		lowerAction == "configure_upstream" || lowerAction == "edit_upstream" ||
		lowerAction == "open_upstream" || lowerAction == "switch_upstream" ||
		strings.Contains(rawAction, "配置") || strings.Contains(rawAction, "专属") || strings.Contains(rawAction, "核对"):
		actionKind = "config"
		actionLabel = "配置节点"
		if strings.Contains(rawAction, "改用专属") {
			actionLabel = "改用专属 IP"
		}
	case lowerAction == "selftest" || lowerAction == "self_test" || lowerAction == "diagnose" ||
		lowerAction == "diag" || lowerAction == "test" ||
		strings.Contains(rawAction, "自检") || strings.Contains(rawAction, "验证"):
		actionKind = "selftest"
		actionLabel = "运行自检"
	case lowerAction == "subscription" || lowerAction == "refresh_subscription" ||
		lowerAction == "update_subscription" || strings.Contains(rawAction, "订阅"):
		if s.SubscriptionURL != "" {
			actionKind = "subscription"
			actionLabel = "更新订阅"
		} else {
			actionKind = "config"
			actionLabel = "配置节点"
		}
	case lowerAction == "elevate" || lowerAction == "enable_wfp" || strings.Contains(rawAction, "管理员"):
		actionKind = "elevate"
		actionLabel = "以管理员启用"
	case lowerAction == "network" || lowerAction == "open_network" || strings.Contains(rawAction, "网络"):
		if d.page == pageNetwork {
			actionKind = "refresh"
			actionLabel = "刷新重测"
		} else {
			actionKind = "network"
			actionLabel = "查看网络"
		}
	case lowerAction == "refresh" || lowerAction == "retry" || lowerAction == "probe" ||
		lowerAction == "reprobe" || lowerAction == "unfreeze" ||
		strings.Contains(rawAction, "刷新") || strings.Contains(rawAction, "重试") ||
		strings.Contains(rawAction, "重测") || strings.Contains(rawAction, "探测"):
		actionKind = "refresh"
		actionLabel = "刷新重测"
	case s.ChannelMode == core.ChannelUpstream && !s.UpstreamConfigured:
		actionKind = "config"
		actionLabel = "配置节点"
	case probeWarn != "" && s.ExitReachable && freezeReason == "" && diagReason == "":
		actionKind = "selftest"
		actionLabel = "运行自检"
	default:
		actionKind = "refresh"
		actionLabel = "刷新重测"
	}
	return true, tn, reason, tooltip, actionLabel, actionKind
}

func (d *DesktopUI) runDiagAction(kind string) {
	switch kind {
	case "config":
		d.openUpstreamEditor()
	case "selftest":
		d.page = pageDiag
		d.triggerSelfTest()
	case "subscription":
		d.triggerRefreshSubscription()
	case "elevate":
		d.triggerElevate()
	case "network":
		d.page = pageNetwork
	default:
		d.triggerRefresh()
	}
}

func (d *DesktopUI) diagNoticeBar(c *ui.Context, p palette) {
	ok, tn, reason, tooltip, actionLabel, actionKind := d.routeDiagBannerState()
	if !ok {
		return
	}
	base, fg := p.tint(tn)
	icon := WarnSVG
	if tn == toneBad {
		icon = FailSVG
	}
	ui.Row(c).Key("diag-notice").Padding(10, 14).Gap(10).Radius(10).AlignItems(ui.Center).
		Background(p.card.MixOklab(base, 0.07)).Border(1, base.Alpha(0.28)).Children(func() {
		ui.Icon(c, icon).FontSize(16).TextColor(fg).Shrink(0)
		ui.Text(c, reason).FontSize(13).TextColor(p.label).SingleLine().Grow(1).Shrink(1).Tooltip(tooltip)
		if actionLabel != "" {
			if button(c, p, buttonPlain, nil, actionLabel, d.busy).Clicked() {
				d.runDiagAction(actionKind)
			}
		}
	})
}

func (d *DesktopUI) watchdogBadge() (tone, string) {
	switch strings.ToLower(strings.TrimSpace(d.snap.WatchdogState)) {
	case "frozen":
		return toneBad, "已急停暂停 Claude"
	case "degraded":
		return toneWarn, "通道暂不可用 · 网关已暂停新连"
	case "settling":
		return toneWarn, "网络切换过渡中"
	case "healthy":
		if d.snap.WatchdogActive {
			return toneGood, "运行中"
		}
	}
	if d.snap.ClaudeAppFrozen {
		return toneBad, "已急停暂停 Claude"
	}
	if d.snap.WatchdogActive {
		return toneGood, "运行中"
	}
	return toneNeutral, "未运行"
}

func guardDesktopTakeoverText(platform string) (label, tooltip string) {
	isWin := strings.EqualFold(strings.TrimSpace(platform), "windows") ||
		(strings.TrimSpace(platform) == "" && runtime.GOOS == "windows")
	if isWin {
		return "接管从开始菜单或桌面直接打开的 Claude", "从开始菜单或桌面直接打开 Claude 时自动加上保护"
	}
	return "接管从 Dock 或桌面直接打开的 Claude", "从 Dock 或桌面直接打开 Claude 时自动加上保护"
}

// isWindowsNpmClaudeCLI reports whether the claude in the terminal is still the script npm installed
// before Claude Code became a program, which the kernel filters cannot cover.
func isWindowsNpmClaudeCLI(s core.StatusSnapshot) bool {
	if s.Platform != "windows" && runtime.GOOS != "windows" {
		return false
	}
	p := strings.ToLower(strings.TrimSpace(s.ClaudeCLIPath))
	return strings.HasSuffix(p, ".cmd") || strings.HasSuffix(p, ".bat")
}

func (d *DesktopUI) routeCheckUnverified(res *core.SelfTestResult) bool {
	if res == nil {
		return false
	}
	if res.RouteConsistent {
		return false
	}
	if strings.Contains(res.RouteDetail, "未能核验") || strings.Contains(res.RouteDetail, "无法核验") || strings.Contains(res.RouteDetail, "未能完成分流核验") {
		return true
	}
	if res.ExitRestricted {
		return false
	}
	if !d.snap.RouteConsistentVerified && strings.TrimSpace(d.snap.ExitProbeWarning) != "" {
		return true
	}
	return false
}

// routeCheckVerdict resolves the honest 3-state verdict for split-routing:
// unverified probes and proxy-off/unreachable states warn ("未能核验" / "待确认")
// instead of falsely alerting red ("不一致") when RouteConsistent is false.
func (d *DesktopUI) routeCheckVerdict(res *core.SelfTestResult) (string, tone) {
	if res == nil {
		return "", toneNeutral
	}
	switch {
	case d.routeCheckUnverified(res):
		return "未能核验", toneWarn
	case !res.ProxyPassOK && !res.ExitRestricted:
		return "待确认", toneWarn
	case !res.RouteConsistent:
		return "不一致", toneBad
	case !res.ProxyPassOK:
		return "待确认", toneWarn
	default:
		return "通过", toneGood
	}
}

func (d *DesktopUI) recentActivity(c *ui.Context, p palette) {
	section(c, p, "最近活动", func() {
		if len(d.events) > 0 && linkButton(c, p, "全部") {
			d.page, d.eventKind = pageDiag, kindAll
		}
	}, func() {
		recent := d.events
		if len(recent) > 3 {
			recent = recent[len(recent)-3:]
		}
		if len(recent) == 0 {
			emptyState(c, p, "还没有活动记录")
		}
		for i := len(recent) - 1; i >= 0; i-- {
			if i < len(recent)-1 {
				rowSeparator(c, p)
			}
			eventRow(c, p, recent[i])
		}
	})
}

func (d *DesktopUI) channelTile() (value, caption string, tn tone) {
	s := d.snap
	pathSummary := strings.TrimSpace(s.RoutePathSummary)
	appName := strings.TrimSpace(s.ProxyAppName)
	ws := strings.ToLower(strings.TrimSpace(s.WatchdogState))
	if s.ChannelMode == core.ChannelUpstream {
		value = "专属 IP"
		switch {
		case !s.UpstreamConfigured:
			caption = "尚未配置节点"
			if s.Enabled {
				tn = toneWarn
			}
		case s.UsingBackupIP:
			caption, tn = "已切换到备用节点", toneWarn
			if pathSummary != "" {
				caption = "备用节点 · " + pathSummary
			}
		case s.RelayActive && pathSummary != "":
			caption, tn = pathSummary, toneGood
		case s.RelayActive && s.LocalChainPort > 0:
			if appName != "" {
				caption = fmt.Sprintf("借道 %s (:%d)", appName, s.LocalChainPort)
			} else {
				caption = fmt.Sprintf("借道本地 :%d", s.LocalChainPort)
			}
			tn = toneGood
		case s.RelayActive:
			caption, tn = "独立直连", toneGood
		default:
			caption = "中转未启动"
			if s.Enabled {
				tn = toneWarn
			}
		}
		if s.Enabled && (ws == "degraded" || ws == "settling") && tn == toneGood {
			tn = toneWarn
		}
		return value, caption, tn
	}
	value = d.localProxyDisplayName()
	switch {
	case s.ProxyPortOpen && s.ProxyPort > 0:
		if pathSummary != "" {
			caption, tn = pathSummary, toneGood
		} else {
			mode := "自动识别"
			if !s.AutoPort {
				mode = "手动指定"
			}
			port := displayLocalProxyPort(s)
			if port <= 0 {
				port = s.ProxyPort
			}
			caption, tn = fmt.Sprintf("端口 %d · %s", port, mode), toneGood
		}
	default:
		caption = "未检测到代理"
		if s.Enabled {
			tn = toneWarn
		}
	}
	if s.Enabled && (ws == "degraded" || ws == "settling") && tn == toneGood {
		tn = toneWarn
	}
	return value, caption, tn
}

func (d *DesktopUI) exitTile() (value, caption string, tn tone) {
	s := d.snap
	switch {
	case s.ExitReachable && s.ExitRestricted:
		if ip := s.DisplayExitIP(); ip != "" {
			return s.ExitCountryName, ip + " · 受限已阻止", toneBad
		}
		return s.ExitCountryName, "受限地区 · 已阻止", toneBad
	case s.ExitReachable:
		var parts []string
		if ip := s.DisplayExitIP(); ip != "" {
			parts = append(parts, ip)
		}
		if s.ExitNodeLabel != "" {
			parts = append(parts, s.ExitNodeLabel)
		}
		if s.ExitLatencyMs > 0 {
			parts = append(parts, fmt.Sprintf("%d ms", s.ExitLatencyMs))
		}
		return s.ExitCountryName, strings.Join(parts, " · "), toneGood
	case s.ProxyPortOpen:
		return "不可达", "出口探测失败", toneWarn
	}
	return "—", "代理未就绪", toneNeutral
}

func (d *DesktopUI) timezoneTile() (value, caption string) {
	value = d.snap.EffectiveTimezone
	if value == "" {
		value = "系统默认"
	}
	switch d.tzMode {
	case "", core.TimezoneAuto:
		caption = "自动跟随出口"
	case core.TimezoneSystem:
		caption = "保持系统时区"
	default:
		caption = "手动指定"
	}
	if d.snap.LocaleAlign {
		caption += " · 英文环境"
	}
	return value, caption
}

func (d *DesktopUI) cliTile() (value, caption string, tn tone) {
	s := d.snap
	switch {
	case s.ClaudeCLIPath == "":
		value, caption = "未安装", "未检测到 claude 命令"
		if s.Enabled {
			tn = toneWarn
		}
	case s.Enabled:
		value, caption, tn = "已保护", "终端", toneGood
		if len(s.ProtectedIDEs) > 0 && s.ProtectIDEExtensions {
			caption += " + " + strings.Join(s.ProtectedIDEs, "、")
		}
	default:
		value, caption = "未保护", "当前直连"
	}
	return value, caption, tn
}

func (d *DesktopUI) heroCard(c *ui.Context, p palette) {
	tn, _, title := d.statusTone()
	base, _ := p.tint(tn)
	icon := GuardOffSVG
	switch tn {
	case toneGood:
		icon = GuardOnSVG
	case toneWarn, toneBad:
		icon = GuardAlertSVG
	}
	hero := ui.Row(c).Key("hero").Padding(18, 20).Gap(16).AlignItems(ui.Center).Radius(14).Border(1, p.cardEdge)
	hero.Background(hero.AnimateColor("bg", p.card.MixOklab(base, 0.06), colorEase))
	hero.Children(func() {
		glyphTile(c, p, "hero-tile", icon, &base, 52, 14, 28)
		ui.Column(c).Grow(1).Shrink(1).Gap(4).Children(func() {
			ui.Text(c, title).FontSize(18).FontWeight(bold).TextColor(p.label).SingleLine()
			ui.Text(c, d.primarySubtitle()).FontSize(13).LineHeight(1.4).TextColor(d.subtitleColor(p)).MaxLines(2)
		})
		if toggleSwitch(c, p, &d.switchOn, "防直连保护", d.busy).Changed() {
			d.triggerToggle(d.switchOn)
		}
	})
}

func statTile(c *ui.Context, p palette, icon *ui.SVG, label, value, caption string, tn tone) {
	valCol := p.label
	switch tn {
	case toneWarn:
		valCol = p.orangeText
	case toneBad:
		valCol = p.redText
	}
	panel(c, p).Grow(1).Basis(0).Shrink(1).Padding(14, 16).Gap(6).Children(func() {
		ui.Row(c).Gap(7).AlignItems(ui.Center).Children(func() {
			ui.Icon(c, icon).FontSize(15).TextColor(p.tertiary)
			ui.Text(c, label).FontSize(textSmall).TextColor(p.secondary).SingleLine()
		})
		ui.Text(c, value).FontSize(textValue).FontWeight(bold).TextColor(valCol).SingleLine().TruncateMiddle()
		ui.Text(c, caption).FontSize(textSmall).TextColor(p.secondary).SingleLine().Shrink(1).Tooltip(caption)
	})
}

func emptyState(c *ui.Context, p palette, text string) {
	ui.Row(c).Padding(16, rowPadX).Children(func() {
		ui.Text(c, text).FontSize(13).TextColor(p.tertiary)
	})
}

func eventRow(c *ui.Context, p palette, e logEvent) {
	base, _ := p.tint(e.tone)
	ui.Row(c).MinHeight(42).Padding(8, rowPadX).Gap(10).AlignItems(ui.Center).Children(func() {
		ui.Box(c).Size(7, 7).Radius(4).Background(base).Shrink(0)
		ui.Text(c, e.text).FontSize(13).TextColor(p.label).SingleLine().Grow(1).Shrink(1).Tooltip(e.text)
		tabular(c, e.clock(), textSmall, p.tertiary).Shrink(0)
	})
}

func (d *DesktopUI) usageStrip(c *ui.Context, p palette) {
	metric := func(label, value string) {
		ui.Column(c).Gap(3).Shrink(0).Children(func() {
			ui.Text(c, label).FontSize(textSmall).TextColor(p.secondary).SingleLine()
			ui.Text(c, value).FontSize(15).FontWeight(bold).TextColor(p.label).SingleLine()
		})
	}
	panel(c, p).Row().Padding(12, 16).Gap(24).AlignItems(ui.Center).Children(func() {
		metric("今日流量", core.FormatBytes(d.snap.TodayTrafficBytes))
		metric("累计流量", core.FormatBytes(d.snap.TotalTrafficBytes))
		if d.snap.BlockedDomainCount > 0 {
			metric("已拦截", fmt.Sprintf("%d 次", d.snap.BlockedDomainCount))
		}
		ui.Spacer(c)
		d.expiryBadge(c, p)
	})
}

func (d *DesktopUI) expiryBadge(c *ui.Context, p palette) {
	if d.snap.ExpiresAt == "" {
		return
	}
	switch d.snap.ExpiryStatus {
	case core.ExpiryStatusExpired:
		badge(c, p, toneBad, "已到期").Tooltip("到期日 " + d.snap.ExpiresAt)
	case core.ExpiryStatusSoon:
		text := fmt.Sprintf("%d 天后到期", d.snap.DaysRemaining)
		if d.snap.DaysRemaining <= 0 {
			text = "今天到期"
		}
		badge(c, p, toneWarn, text).Tooltip("到期日 " + d.snap.ExpiresAt)
	default:
		badge(c, p, toneNeutral, "有效期至 "+d.snap.ExpiresAt)
	}
}

// ── 网络 Network ─────────────────────────────────────────────────────────────

func (d *DesktopUI) networkPage(c *ui.Context, p palette) {
	d.diagNoticeBar(c, p)

	section(c, p, "连接通道", nil, func() {
		row(c, p, "通道", func() {
			if segmented(c, p, &d.channelSeg, "连接通道来源", "本地代理", "专属 IP") {
				if d.channelSeg == 1 {
					if !d.snap.UpstreamConfigured {
						d.openUpstreamEditor()
					} else {
						d.triggerChannelChange(core.ChannelUpstream)
					}
				} else {
					d.triggerChannelChange(core.ChannelLocal)
				}
			}
		})
		rowSeparator(c, p)
		if d.channelSeg == 1 {
			d.upstreamRows(c, p)
		} else {
			d.localProxyRows(c, p)
		}
	})

	section(c, p, "出口", nil, func() {
		exitIP := func() {
			switch {
			case !d.snap.ExitReachable:
				valueText(c, p, "未探测", false, p.tertiary)
			default:
				valueText(c, p, fmt.Sprintf("%s · %s", d.snap.ExitCountryName, d.snap.DisplayExitIP()), false, p.secondary)
				if d.snap.ExitRestricted {
					badge(c, p, toneBad, "受限地区")
				} else if d.snap.ExitNodeLabel != "" {
					nt := toneGood
					if d.snap.ExitNodeType == "hosting" {
						nt = toneNeutral
					}
					badge(c, p, nt, d.snap.ExitNodeLabel)
				}
			}
		}
		if n := d.snap.ExitIPCount; n > 1 && d.snap.ChannelMode != core.ChannelUpstream {
			descRow(c, p, "出口 IP", fmt.Sprintf("24 小时内用过 %d 个，建议在代理软件里固定一个节点", n), exitIP)
		} else {
			row(c, p, "出口 IP", exitIP)
		}
		rowSeparator(c, p)
		latency := "—"
		if d.snap.ExitReachable && d.snap.ExitLatencyMs > 0 {
			latency = fmt.Sprintf("%d ms", d.snap.ExitLatencyMs)
		}
		kvRow(c, p, "延迟", latency, false)
		rowSeparator(c, p)
		tun := "未启用"
		if d.snap.TunActive && d.snap.TunInterface != "" {
			tun = d.snap.TunInterface + " · 已接管默认路由"
		}
		kvRow(c, p, "虚拟网卡", tun, false)
	})

	section(c, p, "Claude 运行环境", nil, func() {
		row(c, p, "虚拟时区", func() {
			if popupButton(c, p, d.timezoneSummaryText(), d.busy).Clicked() {
				d.popTimezoneMenu()
			}
		})
		rowSeparator(c, p)
		row(c, p, "英文语言环境 (en_US)", func() {
			if toggleSwitch(c, p, &d.localeOn, "英文语言环境", d.busy).Changed() {
				d.triggerPolicyToggle("localeAlign", d.localeOn)
			}
		})
	})
}

func (d *DesktopUI) upstreamRows(c *ui.Context, p palette) {
	row(c, p, "专属节点", func() {
		summary := d.snap.UpstreamSummary
		if !d.snap.UpstreamConfigured || summary == "" {
			summary = "尚未配置"
		}
		valueText(c, p, summary, false, p.secondary)
		if button(c, p, buttonPlain, nil, "配置", d.busy).Clicked() {
			d.openUpstreamEditor()
		}
	})
	rowSeparator(c, p)
	row(c, p, "状态", func() {
		tn, text := toneNeutral, "未启动"
		ws := strings.ToLower(strings.TrimSpace(d.snap.WatchdogState))
		switch {
		case !d.snap.UpstreamConfigured:
			tn, text = toneWarn, "待配置"
		case ws == "settling":
			tn, text = toneWarn, "网络切换过渡中"
		case ws == "degraded":
			tn, text = toneWarn, "通道暂不可用 · 网关已暂停新连"
		case d.snap.UsingBackupIP:
			tn, text = toneWarn, "已切换备用节点"
		case d.snap.RelayActive && d.snap.LocalChainPort > 0:
			if app := strings.TrimSpace(d.snap.ProxyAppName); app != "" {
				tn, text = toneGood, fmt.Sprintf("运行中 · 借道 %s", app)
			} else {
				tn, text = toneGood, fmt.Sprintf("运行中 · 借道 :%d", d.snap.LocalChainPort)
			}
		case d.snap.RelayActive && d.snap.UpstreamDialMode == core.DialDirect:
			tn, text = toneGood, "运行中 · 直连"
		case d.snap.RelayActive:
			tn, text = toneGood, "运行中"
		}
		if d.snap.BackupConfigured && !d.snap.UsingBackupIP && tn == toneGood {
			text += " · 有备用"
		}
		b := badge(c, p, tn, text)
		if d.snap.RelayActive && d.snap.RelayPort > 0 {
			b.Tooltip(fmt.Sprintf("本地网关 127.0.0.1:%d", d.snap.RelayPort))
		}
	})
	if path := strings.TrimSpace(d.snap.RoutePathSummary); path != "" {
		rowSeparator(c, p)
		kvRow(c, p, "当前路径", path, false)
	}
	if d.snap.PoolCount > 0 {
		rowSeparator(c, p)
		row(c, p, "候选节点池", func() {
			valueText(c, p, fmt.Sprintf("共 %d 个节点", d.snap.PoolCount), false, p.secondary)
			if button(c, p, buttonPlain, nil, "测速择优", d.busy).Clicked() {
				d.triggerSelectBestPool(false)
			}
		})
	}
	rowSeparator(c, p)
	row(c, p, "只放行 Claude 域名", func() {
		if toggleSwitch(c, p, &d.allowClaudeOnlyOn, "只放行 Claude 域名", d.busy).Changed() {
			d.triggerPolicyToggle("allowClaudeOnly", d.allowClaudeOnlyOn)
		}
	})
	if d.snap.ExpiresAt != "" || d.snap.SubscriptionURL != "" {
		rowSeparator(c, p)
		row(c, p, "套餐", func() {
			d.expiryBadge(c, p)
			if d.snap.SubscriptionURL != "" {
				if button(c, p, buttonPlain, nil, "更新订阅", d.busy).Clicked() {
					d.triggerRefreshSubscription()
				}
			}
		})
	}
}

func (d *DesktopUI) localProxyRows(c *ui.Context, p palette) {
	if app := strings.TrimSpace(d.snap.ProxyAppName); app != "" {
		kvRow(c, p, "代理软件", app, false)
		rowSeparator(c, p)
	}
	row(c, p, "端口识别", func() {
		if segmented(c, p, &d.portMode, "端口识别方式", "自动", "手动") && d.portMode == 0 {
			d.triggerPortSave(0, true)
		}
	})
	rowSeparator(c, p)
	if d.portMode == 1 {
		row(c, p, "端口", func() {
			tabular(c, "127.0.0.1 :", textBody, p.secondary)
			in := field(c, p, &d.portInput, "7890", "本地代理端口", false).Width(84)
			if button(c, p, buttonPrimary, nil, "应用", d.busy).Clicked() || in.Submitted() {
				if port, err := strconv.Atoi(strings.TrimSpace(d.portInput)); err == nil && port > 0 && port <= 65535 && !core.IsGuardRelayPort(port) {
					d.triggerPortSave(port, false)
				} else {
					d.report(toneBad, "端口无效：请填写 1–65535，并避开 17890–17899")
				}
			}
		})
	} else {
		value := "—"
		if lp := displayLocalProxyPort(d.snap); lp > 0 {
			value = fmt.Sprintf("127.0.0.1:%d", lp)
		}
		kvRow(c, p, "端口", value, true)
	}
	if path := strings.TrimSpace(d.snap.RoutePathSummary); path != "" {
		rowSeparator(c, p)
		kvRow(c, p, "当前路径", path, false)
	}
	rowSeparator(c, p)
	row(c, p, "状态", func() {
		proto := ""
		switch core.ProxyProtocol(d.snap.ProxyProtocol) {
		case core.ProtoMixed:
			proto = " · HTTP + SOCKS5"
		case core.ProtoHTTP:
			proto = " · HTTP"
		}
		ws := strings.ToLower(strings.TrimSpace(d.snap.WatchdogState))
		switch {
		case d.snap.Enabled && ws == "settling":
			badge(c, p, toneWarn, "网络切换过渡中")
		case d.snap.Enabled && ws == "degraded":
			badge(c, p, toneWarn, "通道暂不可用 · 网关已暂停新连")
		case d.snap.ProxyPortOpen && core.ProxyProtocol(d.snap.ProxyProtocol) == core.ProtoSOCKS5 && d.snap.RelayActive:
			badge(c, p, toneGood, "监听中 · SOCKS5 网关桥接").Tooltip("已由 Furci 本地网关自动转换，终端与桌面端均可使用")
		case d.snap.ProxyPortOpen && core.ProxyProtocol(d.snap.ProxyProtocol) == core.ProtoSOCKS5:
			badge(c, p, toneWarn, "仅 SOCKS5").Tooltip("终端 claude 需要 HTTP 或混合端口")
		case d.snap.ProxyPortOpen:
			badge(c, p, toneGood, "监听中"+proto)
		case d.snap.Enabled:
			badge(c, p, toneWarn, "未监听 · 已阻断联网")
		default:
			badge(c, p, toneNeutral, "未监听")
		}
	})
}

// ── 分身 Profiles ────────────────────────────────────────────────────────────

func profileTimezoneText(mode string) string {
	m := strings.TrimSpace(mode)
	if m == "" || m == core.TimezoneAuto {
		return "时区跟随节点"
	}
	if m == core.TimezoneSystem {
		return "系统时区"
	}
	return m
}

func (d *DesktopUI) profilesPage(c *ui.Context, p palette) {
	if len(d.profiles) == 0 {
		panel(c, p).Padding(36, 24).Gap(10).AlignItems(ui.Center).Children(func() {
			glyphTile(c, p, "prof-empty", NavProfilesSVG, nil, 48, 12, 24)
			ui.Text(c, "还没有分身").FontSize(15).FontWeight(bold).TextColor(p.label).Margin(6, 0, 0, 0)
			ui.Text(c, "每个分身有独立的登录状态、出口 IP 和时区").FontSize(13).TextColor(p.secondary)
			if button(c, p, buttonPrimary, PlusSVG, "新建分身", d.busy).Margin(8, 0, 0, 0).Clicked() {
				d.openProfileCreator()
			}
		})
		return
	}
	panel(c, p).Children(func() {
		for i, prof := range d.profiles {
			if i > 0 {
				rowSeparator(c, p)
			}
			item := prof
			ui.Row(c).Key("prof-row-"+item.ID).Padding(12, rowPadX).Gap(12).AlignItems(ui.Center).Children(func() {
				avatar(c, p, item.Name)
				ui.Column(c).Grow(1).Shrink(1).Gap(3).Children(func() {
					ui.Text(c, item.Name).FontSize(14).FontWeight(bold).TextColor(p.label).SingleLine()
					meta := item.ChannelSummary() + " · " + profileTimezoneText(item.TimezoneMode)
					ui.Text(c, meta).FontSize(textSmall).TextColor(p.secondary).SingleLine().Shrink(1).Tooltip(meta)
				})
				if iconButton(c, p, EditSVG, "编辑", false, d.busy).Clicked() {
					d.openProfileEditor(item)
				}
				if iconButton(c, p, TrashSVG, "删除", true, d.busy).Clicked() {
					d.deleteTarget = item
					d.confirmDelete = true
				}
				if button(c, p, buttonPlain, nil, "启动", d.busy).Clicked() {
					d.triggerLaunchProfile(item.ID)
				}
			})
		}
	})
}

// avatar is a round initial for a profile.
func avatar(c *ui.Context, p palette, name string) {
	initial := "?"
	if r := []rune(strings.TrimSpace(name)); len(r) > 0 {
		initial = strings.ToUpper(string(r[0]))
	}
	ui.Box(c).Size(36, 36).Radius(18).Shrink(0).Center().Background(p.accent.Alpha(0.14)).Children(func() {
		ui.Text(c, initial).FontSize(15).FontWeight(bold).TextColor(p.accent).SingleLine()
	})
}

// ── 防护 Guard ───────────────────────────────────────────────────────────────

func (d *DesktopUI) guardPage(c *ui.Context, p palette) {
	section(c, p, "防护引擎", nil, func() {
		row(c, p, "防直连保护", func() {
			if toggleSwitch(c, p, &d.switchOn, "防直连保护", d.busy).Changed() {
				d.triggerToggle(d.switchOn)
			}
		})
		rowSeparator(c, p)
		row(c, p, "急停守护", func() {
			tn, text := d.watchdogBadge()
			b := badge(c, p, tn, text)
			tip := d.snap.KernelLockMode
			if fr := strings.TrimSpace(d.snap.FreezeReason); fr != "" {
				if tip != "" {
					tip += " · " + fr
				} else {
					tip = fr
				}
			}
			if tip != "" {
				b.Tooltip(tip)
			}
		})
		if d.snap.ElevationAvailable {
			rowSeparator(c, p)
			row(c, p, "内核级拦截", func() {
				if button(c, p, buttonPlain, nil, "以管理员身份启用", d.busy).
					Tooltip("Windows 会请求一次管理员授权，Claude 仍以普通权限运行").Clicked() {
					d.triggerElevate()
				}
			})
		} else if d.snap.LeakEnforcedByKernel || (d.snap.Platform == "windows" && d.snap.Enabled) {
			rowSeparator(c, p)
			row(c, p, "内核级拦截", func() {
				if d.snap.LeakEnforcedByKernel {
					badge(c, p, toneGood, "内核规则已生效 (WFP)")
				} else {
					badge(c, p, toneWarn, "未生效")
				}
			})
		}
		if d.snap.Platform == "windows" || runtime.GOOS == "windows" || d.snap.ElevationAvailable || d.snap.KernelAutoTask {
			rowSeparator(c, p)
			row(c, p, "开机免弹窗自动挂载（计划任务）", func() {
				if toggleSwitch(c, p, &d.kernelAutoTaskOn, "开机免弹窗自动挂载（计划任务）", d.busy).
					Tooltip("登录 Windows 时静默启动内核守护助手，免重复弹出 UAC").Changed() {
					d.triggerPolicyToggle("kernelAutoTask", d.kernelAutoTaskOn)
				}
			})
		}
		rowSeparator(c, p)
		row(c, p, "开机自动启动", func() {
			if toggleSwitch(c, p, &d.autoStartOn, "开机自动启动", d.busy).Changed() {
				d.triggerPolicyToggle("autoStart", d.autoStartOn)
			}
		})
	})

	section(c, p, "终端与编辑器", nil, func() {
		oldNpm := isWindowsNpmClaudeCLI(d.snap)
		cliTrailing := func() {
			if d.snap.ClaudeCLIPath != "" && !oldNpm { // which has more to say than its path
				valueText(c, p, d.snap.ClaudeCLIPath, true, p.tertiary).Tooltip(d.snap.ClaudeCLIPath)
			}
			switch {
			case d.snap.ClaudeCLIPath == "":
				badge(c, p, toneNeutral, "未安装")
			case d.snap.Enabled:
				badge(c, p, toneGood, "已保护")
			default:
				badge(c, p, toneNeutral, "直连")
			}
		}
		if oldNpm {
			descRow(c, p, "终端 claude", "旧的 npm 脚本版，内核级拦截管不到它；更新 Claude Code 后即可", cliTrailing)
		} else {
			row(c, p, "终端 claude", cliTrailing)
		}
		rowSeparator(c, p)
		descRow(c, p, "终端快速启动", "复用 60 秒内合规出口缓存，网络变化自动重检", func() {
			if toggleSwitch(c, p, &d.fastLaunchOn, "终端快速启动", d.busy).Changed() {
				d.triggerPolicyToggle("fastTerminalLaunch", d.fastLaunchOn)
			}
		})
		rowSeparator(c, p)
		row(c, p, "编辑器插件", func() {
			if len(d.snap.ProtectedIDEs) > 0 && d.ideProtectOn {
				valueText(c, p, strings.Join(d.snap.ProtectedIDEs, "、"), false, p.secondary)
			}
			if toggleSwitch(c, p, &d.ideProtectOn, "保护编辑器中的 Claude Code 插件", d.busy).
				Tooltip("VS Code / Cursor / Windsurf").Changed() {
				d.triggerPolicyToggle("protectIDE", d.ideProtectOn)
			}
		})
	})

	section(c, p, "Claude 桌面端", nil, func() {
		row(c, p, "状态", func() {
			var b ui.Element
			switch {
			case d.snap.ClaudeAppFrozen:
				b = badge(c, p, toneBad, "已急停冻结")
			case d.snap.ClaudeAppRunning:
				b = badge(c, p, toneGood, "运行中")
			case d.snap.ClaudeAppInstalled:
				b = badge(c, p, toneNeutral, "未运行")
			default:
				b = badge(c, p, toneNeutral, "未安装")
			}
			if d.snap.ClaudeAppPath != "" {
				b.Tooltip(d.snap.ClaudeAppPath)
			}
		})
		rowSeparator(c, p)
		row(c, p, "接管直接打开", func() {
			label, tip := guardDesktopTakeoverText(d.snap.Platform)
			if toggleSwitch(c, p, &d.guardDeskOn, label, d.busy).
				Tooltip(tip).Changed() {
				d.triggerPolicyToggle("guardDesktop", d.guardDeskOn)
			}
		})
	})

	section(c, p, "登录与网页版", nil, func() {
		if d.snap.BrowserName == "" {
			descRow(c, p, "受保护的浏览器", "需要 Chrome 或 Edge，Safari 和火狐不支持", func() {
				badge(c, p, toneNeutral, "未安装")
			})
		} else {
			desc := "用单独的 " + d.snap.BrowserName + " 窗口登录或使用网页版，和 Claude 走同一个出口"
			descRow(c, p, "受保护的浏览器", desc, func() {
				if button(c, p, buttonPlain, GlobeSVG, "打开", d.busy).Tooltip(browserTip).Clicked() {
					d.triggerOpenBrowser()
				}
			})
		}
		if d.snap.BrowserName == "" && !d.snap.DuetAppInstalled {
			return
		}
		rowSeparator(c, p)
		desc := "在这个窗口里打开网页版，和 Claude 走同一个出口"
		if d.snap.DuetAppInstalled {
			desc = "桌面版跟着系统代理走，打开前会先核对出口"
		}
		descRow(c, p, "Claude Duet", desc, func() {
			if d.snap.DuetAppInstalled && d.snap.BrowserName != "" {
				if button(c, p, buttonGhost, GlobeSVG, "网页版", d.busy).Tooltip(duetWebTip).Clicked() {
					d.triggerOpenDuetWeb()
				}
			}
			if button(c, p, buttonPlain, ChatSVG, "打开 Duet", d.busy).Tooltip(d.duetTip()).Clicked() {
				d.triggerOpenDuet()
			}
		})
	})
}

// ── 诊断 Diagnostics ─────────────────────────────────────────────────────────

// checkItem is one line of the self-test checklist.
type checkItem struct {
	name, result, detail string
	tone                 tone
	alwaysShowDetail     bool
}

func (d *DesktopUI) checkItems() []checkItem {
	res := d.lastTest
	if res == nil {
		return nil
	}
	var items []checkItem
	of := "" // on macOS, the kernel's block covers just this
	if d.snap.Platform == "darwin" {
		of = "（终端）"
	}

	v4 := checkItem{name: "IPv4 直连阻断" + of, detail: res.DirectDetail}
	switch {
	case !res.DirectVerified:
		v4.result, v4.tone = "未验证", toneWarn
	case res.DirectLeakBlocked:
		v4.tone = toneGood
		if d.snap.LeakEnforcedByKernel {
			v4.result = "内核规则已生效 (WFP)"
		} else {
			v4.result = "通过"
		}
	default:
		v4.result, v4.tone = "失败", toneBad
	}
	items = append(items, v4)

	if res.IPv6Detail != "" {
		v6 := checkItem{name: "IPv6 直连阻断" + of, detail: res.IPv6Detail}
		switch {
		case !res.IPv6Verified:
			v6.result, v6.tone = "未验证", toneWarn
		case res.IPv6LeakBlocked:
			v6.tone = toneGood
			if d.snap.LeakEnforcedByKernel {
				v6.result = "内核规则已生效 (WFP)"
			} else {
				v6.result = "通过"
			}
		default:
			v6.result, v6.tone = "失败", toneBad
		}
		items = append(items, v6)
	}

	if res.DesktopDetail != "" {
		app := checkItem{name: "Claude 桌面端", detail: res.DesktopDetail, result: "更新时会直连", tone: toneWarn}
		if res.DesktopCovered {
			app.result, app.tone = "更新也走代理", toneGood
		}
		items = append(items, app)
	}

	if res.DuetDetail != "" {
		duet := checkItem{name: "Claude Duet", detail: res.DuetDetail}
		switch res.DuetStatus {
		case core.DuetStatusMatched:
			duet.result, duet.tone = "同一出口", toneGood
		case core.DuetStatusMismatch:
			duet.result, duet.tone = "串 IP 风险", toneWarn
		case core.DuetStatusFallback:
			duet.result, duet.tone = "断线时可能直连", toneWarn
		case core.DuetStatusRestricted:
			duet.result, duet.tone = "受限地区", toneBad
		case core.DuetStatusUnprotected:
			duet.result, duet.tone = "可能直连", toneBad
		default:
			duet.result, duet.tone = "未能核验", toneWarn
		}
		items = append(items, duet)
	}

	exit := checkItem{name: "代理出口", detail: res.ProxyDetail, result: "异常", tone: toneWarn}
	switch {
	case res.ProxyPassOK:
		exit.result, exit.tone = "通过", toneGood
	case res.ExitRestricted:
		exit.result, exit.tone = "受限地区", toneBad
	}
	items = append(items, exit)

	if res.RouteDetail != "" || (!res.RouteConsistent && !d.snap.RouteConsistentVerified && strings.TrimSpace(d.snap.ExitProbeWarning) != "") {
		detail := res.RouteDetail
		if detail == "" {
			detail = strings.TrimSpace(d.snap.ExitProbeWarning)
		}
		result, tn := d.routeCheckVerdict(res)
		items = append(items, checkItem{name: "分流一致性", detail: detail, result: result, tone: tn})
	}

	switch {
	case res.Purity != nil && res.Purity.Checked:
		pur := checkItem{
			name:             "IP 纯净度",
			result:           fmt.Sprintf("%s · %d 分", res.Purity.Grade, res.Purity.Score),
			detail:           res.Purity.Summary,
			alwaysShowDetail: strings.TrimSpace(res.Purity.NativeDetail) != "",
		}
		if res.Purity.NativeDetail != "" {
			pur.detail = fmt.Sprintf("%s · 延迟 %d ms / 抖动 %d ms", res.Purity.NativeDetail, res.Purity.LatencyMs, res.Purity.JitterMs)
		}
		switch {
		case res.Purity.Score >= 75 && len(res.Purity.RiskFlags) == 0:
			pur.tone = toneGood
		case res.Purity.Score >= 50:
			pur.tone = toneWarn
		default:
			pur.tone = toneBad
		}
		items = append(items, pur)
	case res.Purity != nil:
		detail := res.Purity.Summary
		if detail == "" {
			detail = "未完成纯净度探测"
		}
		items = append(items, checkItem{name: "IP 纯净度", result: "已跳过", detail: detail, tone: toneWarn})
	case !res.ProxyPassOK:
		items = append(items, checkItem{name: "IP 纯净度", result: "已跳过", detail: "代理出口未就绪，跳过纯净度评估", tone: toneWarn})
	}
	return items
}

func (d *DesktopUI) diagnosticsPage(c *ui.Context, p palette) {
	items := d.checkItems()
	panel(c, p).Children(func() {
		d.checkSummary(c, p, items)
		for _, it := range items {
			rowSeparator(c, p)
			checkRow(c, p, it)
		}
	})

	if len(d.history) > 0 {
		section(c, p, "自检历史", nil, func() {
			for i, r := range d.history {
				if i == 7 {
					break
				}
				if i > 0 {
					rowSeparator(c, p)
				}
				historyRow(c, p, r)
			}
		})
	}

	events := d.allEvents()
	section(c, p, "事件日志", func() {
		if len(events) > 0 {
			if button(c, p, buttonGhost, nil, "导出全部", d.busy).
				Tooltip("把全部事件存成文本文件，不只是下面显示的；不含完整 IP、节点地址、账号和密码").Clicked() {
				d.triggerExportEvents(events)
			}
			if button(c, p, buttonGhost, nil, "清空", d.busy).Clicked() {
				d.clearAllLogs()
			}
		}
	}, func() {
		if len(events) == 0 {
			emptyState(c, p, "暂无事件")
			return
		}
		row(c, p, "显示", func() {
			segmented(c, p, &d.eventKind, "显示哪类事件", eventKinds...)
		})
		rowSeparator(c, p)
		shown := ofKind(events, d.eventKind)
		if len(shown) == 0 {
			emptyState(c, p, "没有「"+eventKinds[d.eventKind]+"」事件")
		}
		for i, e := range shown {
			if i > 0 {
				rowSeparator(c, p)
			}
			eventRow(c, p, e)
		}
	})
}

// historyRow is one past self-test: its verdict, where it exited, how fast
// and how clean the node was, and when.
func historyRow(c *ui.Context, p palette, r core.SelfTestRecord) {
	tn := map[string]tone{"ok": toneGood, "warn": toneWarn, "bad": toneBad}[r.Worst]
	base, _ := p.tint(tn)
	var parts []string
	if r.Country != "" {
		parts = append(parts, core.CountryDisplayName(r.Country))
	}
	if r.LatencyMs > 0 {
		parts = append(parts, fmt.Sprintf("%d ms", r.LatencyMs))
	}
	if r.PurityScore > 0 {
		parts = append(parts, fmt.Sprintf("纯净度 %d", r.PurityScore))
	}
	when := r.Time
	if len(when) == len("2006-01-02 15:04") {
		when = when[5:]
	}
	ui.Row(c).MinHeight(42).Padding(8, rowPadX).Gap(10).AlignItems(ui.Center).Children(func() {
		ui.Box(c).Size(7, 7).Radius(4).Background(base).Shrink(0)
		ui.Text(c, fmt.Sprintf("%d / %d 项通过", r.Passed, r.Total)).FontSize(13).TextColor(p.label).SingleLine().Shrink(0)
		ui.Text(c, strings.Join(parts, " · ")).FontSize(textSmall).TextColor(p.secondary).SingleLine().Grow(1).Shrink(1)
		tabular(c, when, textSmall, p.tertiary).Shrink(0)
	})
}

// checkSummary heads the checklist with the overall verdict.
func (d *DesktopUI) checkSummary(c *ui.Context, p palette, items []checkItem) {
	ui.Row(c).Padding(16, rowPadX).Gap(14).AlignItems(ui.Center).Children(func() {
		switch {
		case d.testing:
			ui.Box(c).Size(44, 44).Radius(12).Background(p.fill).Center().Shrink(0).Children(func() {
				ui.Spinner(c).Size(20, 20).TextColor(p.accent)
			})
			ui.Column(c).Grow(1).Gap(3).Children(func() {
				ui.Text(c, "正在自检…").FontSize(15).FontWeight(bold).TextColor(p.label)
				ui.Text(c, "约需 2–10 秒").FontSize(13).TextColor(p.secondary)
			})
		case len(items) == 0:
			glyphTile(c, p, "diag-tile", ScanSVG, nil, 44, 12, 22)
			ui.Column(c).Grow(1).Gap(3).Children(func() {
				ui.Text(c, "尚未自检").FontSize(15).FontWeight(bold).TextColor(p.label)
				ui.Text(c, "检查直连是否被阻断、出口是否合规、IP 是否纯净").FontSize(13).TextColor(p.secondary).MaxLines(2)
			})
		default:
			passed, worst := 0, toneGood
			for _, it := range items {
				if it.tone == toneGood {
					passed++
				}
				worst = max(worst, it.tone)
			}
			base, _ := p.tint(worst)
			icon := map[tone]*ui.SVG{toneGood: PassSVG, toneWarn: WarnSVG, toneBad: FailSVG}[worst]
			title := "全部通过"
			if worst != toneGood {
				title = fmt.Sprintf("%d 项需要注意", len(items)-passed)
			}
			glyphTile(c, p, "diag-tile", icon, &base, 44, 12, 22)
			ui.Column(c).Grow(1).Gap(3).Children(func() {
				ui.Text(c, title).FontSize(15).FontWeight(bold).TextColor(p.label)
				sub := fmt.Sprintf("%d / %d 项通过", passed, len(items))
				if d.lastTestAt != "" {
					sub += fmt.Sprintf(" · %s · 用时 %.1f 秒", d.lastTestAt, d.lastTestDuration.Seconds())
				}
				ui.Text(c, sub).FontSize(13).TextColor(p.secondary).SingleLine()
			})
		}
	})
}

// maxProblemLines is enough for any explanation of Furci's own in the smallest window, and keeps an error
// from elsewhere within bounds.
const maxProblemLines = 8

// checkRow shows a check's verdict; the detail line appears only where it
// needs attention, and shows on hover otherwise.
func checkRow(c *ui.Context, p palette, it checkItem) {
	base, fg := p.tint(it.tone)
	icon := map[tone]*ui.SVG{toneGood: PassSVG, toneWarn: WarnSVG, toneBad: FailSVG}[it.tone]
	showDetail := (it.tone != toneGood || it.alwaysShowDetail) && it.detail != ""
	lines := 2
	if it.tone != toneGood {
		lines = maxProblemLines // what to do about it comes last
	}
	r := ui.Row(c).MinHeight(46).Padding(12, rowPadX).Gap(12).AlignItems(ui.Center)
	if showDetail {
		r.AlignItems(ui.Start)
	} else if it.detail != "" {
		r.Tooltip(it.detail)
	}
	r.Children(func() {
		ui.Icon(c, icon).FontSize(17).TextColor(base).Shrink(0).Margin(1, 0, 0, 0)
		ui.Column(c).Grow(1).Shrink(1).Gap(3).Children(func() {
			ui.Text(c, it.name).FontSize(textBody).TextColor(p.label).SingleLine()
			if showDetail {
				ui.Text(c, it.detail).FontSize(textSmall).LineHeight(1.4).TextColor(p.secondary).MaxLines(lines)
			}
		})
		ui.Text(c, it.result).FontSize(13).FontWeight(medium).TextColor(fg).SingleLine().Shrink(0)
	})
}

// ── 系统 System ──────────────────────────────────────────────────────────────

// updateSummary is the System page's line about updates. Acting on a newer
// release is the page header's job (headerUpdateButton); this names it.
func (d *DesktopUI) updateSummary() string {
	s := d.snap
	ver := s.UpdateReadyVersion
	if ver == "" {
		ver = s.UpdateAvailableVersion
	}
	switch {
	case ver == "" || strings.Contains(s.UpdateStatus, "v"+ver):
		return s.UpdateStatus
	case s.UpdateStatus == "":
		return "新版本 v" + ver
	default:
		return "新版本 v" + ver + " · " + s.UpdateStatus
	}
}

const guideURL = "https://github.com/MonsterQiu/claude-guard/blob/main/docs/GUIDE.md"

func (d *DesktopUI) systemPage(c *ui.Context, p palette) {
	section(c, p, "软件更新", func() {
		if button(c, p, buttonGhost, ClockSVG, "更新日志", false).Clicked() && !d.hasOpenModal() {
			d.releaseIndex = 0
			d.showUpdateHistory = true
		}
	}, func() {
		descRow(c, p, "当前版本 v"+core.Version, d.updateSummary(), func() {
			if button(c, p, buttonPlain, nil, "检查更新", d.busy || d.snap.UpdateBusy).Clicked() {
				d.triggerCheckUpdate()
			}
		})
		rowSeparator(c, p)
		descRow(c, p, "自动更新", "开启后自动下载并验证，关闭时只提醒有新版本", func() {
			if toggleSwitch(c, p, &d.autoUpdateOn, "自动更新", d.busy || d.snap.UpdateBusy).Changed() {
				d.triggerPolicyToggle("autoUpdate", d.autoUpdateOn)
			}
		})
		if core.BuiltinUpdateURL != "" {
			return // release builds carry their update source
		}
		rowSeparator(c, p)
		ui.Row(c).MinHeight(48).Padding(8, rowPadX).AlignItems(ui.Center).Gap(16).Children(func() {
			ui.Text(c, "更新源地址").FontSize(textBody).TextColor(p.label).SingleLine().Shrink(0)
			locked := d.busy || d.snap.UpdateBusy
			in := field(c, p, &d.updateURLInput, "选填，HTTPS 签名清单地址 (latest.json)", "更新源地址", false).Grow(1).Shrink(1).Disabled(locked)
			urlDirty := strings.TrimSpace(d.updateURLInput) != strings.TrimSpace(d.savedUpdateURL)
			if urlDirty {
				if button(c, p, buttonPlain, nil, "保存", locked).Clicked() || in.Submitted() {
					d.triggerSaveUpdateURL()
				}
			} else if in.Submitted() && strings.TrimSpace(d.updateURLInput) != "" {
				d.triggerCheckUpdate()
			}
		})
	})

	section(c, p, "关于", nil, func() {
		descRow(c, p, "使用说明", "设置、登录和常见问题，带截图", func() {
			if button(c, p, buttonPlain, nil, "打开", false).Clicked() {
				if err := mygo.Shell.OpenExternal(guideURL); err != nil {
					d.report(toneBad, "打不开浏览器，请自己访问 "+guideURL)
				}
			}
		})
		rowSeparator(c, p)
		kvRow(c, p, "平台", runtime.GOOS+" / "+runtime.GOARCH, false)
		rowSeparator(c, p)
		kvRow(c, p, "配置目录", core.HomeDir(), true)
	})

	codes := make([]string, 0, len(core.RestrictedRegions))
	for cc := range core.RestrictedRegions {
		codes = append(codes, cc)
	}
	sort.Strings(codes)
	section(c, p, "受限地区", nil, func() {
		row(c, p, "出口落在以下地区时阻止联网", func() {
			if d.cfg.BlockRestrictedRegions {
				badge(c, p, toneGood, "已开启")
			} else {
				badge(c, p, toneNeutral, "已关闭")
			}
		})
		rowSeparator(c, p)
		ui.Row(c).Wrap().Gap(8).Padding(12, rowPadX, 14, rowPadX).Children(func() {
			for _, cc := range codes {
				ui.Row(c).Padding(4, 10).Radius(999).Background(p.fill).Tooltip(cc).Children(func() {
					ui.Text(c, core.RestrictedRegions[cc]).FontSize(13).TextColor(p.label).SingleLine()
				})
			}
		})
	})

	section(c, p, "维护", nil, func() {
		row(c, p, "还原所有设置并卸载组件", func() {
			if button(c, p, buttonDanger, nil, "还原", d.busy).Clicked() {
				d.confirmUninstall = true
			}
		})
		rowSeparator(c, p)
		row(c, p, "退出 Furci", func() {
			if button(c, p, buttonPlain, nil, "退出", false).Clicked() {
				d.requestQuit()
			}
		})
	})
}

// ── 专属静态 IP 配置弹窗 Dedicated Static IP Modal ────────────────────────────

func (d *DesktopUI) handleQuickPasteInput() {
	raw := strings.TrimSpace(d.upQuickLine)
	if raw == "" {
		return
	}
	if strings.HasPrefix(strings.ToLower(raw), core.ActivationTokenPrefix) {
		payload, err := core.DecodeActivationToken(raw)
		if err != nil {
			d.modalFeedback = err.Error()
			d.modalLevel = 2
			return
		}
		d.upBundled = true
		d.upHost, d.upPort, d.upUser, d.upPass = "", "", "", ""
		if payload.Label != "" {
			d.upLabel = payload.Label
		} else if payload.Upstream.Label != "" {
			d.upLabel = payload.Upstream.Label
		}
		d.upProtoSeg = protoToSeg(payload.Upstream.Protocol)
		d.upDialSeg = dialToSeg(payload.Upstream.DialMode)
		d.upDialDirty = false
		d.upAllowClaudeOnly = payload.AllowClaudeOnly
		d.upBackupConfigured = payload.BackupUpstream != nil && payload.BackupUpstream.IsValid()
		d.upClearBackup = false
		if len(payload.UpstreamPool) > 0 {
			d.upPoolCount = len(payload.UpstreamPool)
			d.upPoolConfigured = true
			d.upClearPool = false
		}
		expNote := ""
		if payload.ExpiresAt != "" {
			expNote = " · 到期 " + payload.ExpiresAt
		}
		d.modalFeedback = "已识别激活码：" + payload.Upstream.MaskedSummary() + expNote
		d.modalLevel = 1
		return
	}
	u, err := core.ParseProxyLine(raw)
	if err != nil {
		d.modalFeedback = err.Error()
		d.modalLevel = 2
		return
	}
	d.applyParsedUpstream(u)
	d.modalFeedback = fmt.Sprintf("已识别节点 %s:%d", u.Host, u.Port)
	d.modalLevel = 1
}

// dialogPanel styles a modal panel and builds its title row with a close button.
func dialogPanel(c *ui.Context, p palette, backdrop, pnl ui.Element, width float32, title string, open *bool) {
	backdrop.Padding(14).Background(ui.RGBA(0, 0, 0, 0.42))
	pnl.Width(width).Shrink(1).MinHeight(0).Clip().Padding(18, 22, 18, 22).Gap(12).Radius(14).Background(p.card).Border(1, p.cardEdge)
	if !p.dark {
		pnl.Shadow(0, 18, 44, 0, ui.RGBA(0, 0, 0, 0.2))
	}
	pnl.Transition(ui.ElementTransition{Animation: &ui.Snappy, Enter: &ui.Motion{Scale: 0.96, Y: 8}, Exit: &ui.Motion{Scale: 0.98}})
	ui.Row(c).AlignItems(ui.Center).Shrink(0).Children(func() {
		ui.Text(c, title).FontSize(17).FontWeight(bold).TextColor(p.label).SingleLine().Grow(1)
		if iconButton(c, p, CloseSVG, "关闭", false, false).Clicked() {
			*open = false
		}
	})
}

// dialogFeedback is the result line of a dialog: green, red or neutral.
func dialogFeedback(c *ui.Context, p palette, text string, level int) {
	if text == "" {
		return
	}
	col, icon := p.secondary, InfoSVG
	switch level {
	case 1:
		col, icon = p.greenText, PassSVG
	case 2:
		col, icon = p.redText, WarnSVG
	}
	ui.Row(c).Gap(7).AlignItems(ui.Start).Children(func() {
		ui.Icon(c, icon).FontSize(15).TextColor(col).Shrink(0).Margin(1, 0, 0, 0)
		ui.Text(c, strings.TrimPrefix(text, "✓ ")).FontSize(13).LineHeight(1.4).TextColor(col).MaxLines(2).Grow(1).Shrink(1)
	})
}

func (d *DesktopUI) upstreamModal(c *ui.Context, p palette) {
	ui.DialogBase(c, &d.showUpstreamModal, func(backdrop, pnl ui.Element) {
		dialogPanel(c, p, backdrop, pnl, 500, "专属静态 IP", &d.showUpstreamModal)

		if d.upBundled {
			ui.Row(c).Padding(8, 12).Gap(8).Radius(9).Background(p.accent.Alpha(0.09)).AlignItems(ui.Center).Shrink(0).Children(func() {
				ui.Icon(c, LockSVG).FontSize(15).TextColor(p.accent).Shrink(0)
				ui.Text(c, "正在使用加密预置节点，凭证不会显示").FontSize(13).TextColor(p.label).SingleLine().Shrink(1)
			})
		}

		ui.Row(c).Gap(8).AlignItems(ui.Center).Shrink(0).Children(func() {
			in := field(c, p, &d.upQuickLine, "粘贴 cg1:// 激活码，或 host:port:账号:密码", "激活码或代理串", false).Grow(1)
			if button(c, p, buttonPlain, nil, "粘贴", d.modalBusy).Clicked() {
				if clip := strings.TrimSpace(mygo.Clipboard.ReadText()); clip != "" {
					d.upQuickLine = clip
				}
				d.handleQuickPasteInput()
			} else if in.Submitted() && strings.TrimSpace(d.upQuickLine) != "" {
				d.handleQuickPasteInput()
			}
		})

		hostPH, portPH, passPH := "gate.isp.example", "端口", "选填"
		if d.upBundled {
			hostPH, passPH = "已加密（填写可覆盖）", "已加密"
		}
		ui.Scroll(c.Key("up-modal-scroll")).Shrink(1).MinHeight(0).Gap(12).Children(func() {
			ui.Column(c).Gap(10).Shrink(0).Children(func() {
				fieldRow(c, p, "备注", func() {
					field(c, p, &d.upLabel, "选填，如 美西原生", "节点备注", false).Grow(1)
				})
				fieldRow(c, p, "地址", func() {
					field(c, p, &d.upHost, hostPH, "代理主机", false).Grow(1)
					field(c, p, &d.upPort, portPH, "代理端口", false).Width(84)
				})
				fieldRow(c, p, "账号", func() {
					field(c, p, &d.upUser, "选填", "代理账号", false).Grow(1)
				})
				fieldRow(c, p, "密码", func() {
					field(c, p, &d.upPass, passPH, "代理密码", false).Password().Grow(1)
				})
			})

			adv := ui.CollapsibleBase(c, &d.upAdvanced)
			adv.Trigger.Gap(6).Padding(2, 0).AlignItems(ui.Center).Cursor(ui.CursorPointer).Children(func() {
				ui.Icon(c, ChevronSVG).FontSize(13).TextColor(p.secondary).Rotate(90 * adv.Progress())
				ui.Text(c, "高级选项").FontSize(13).TextColor(p.secondary).SingleLine()
			})
			adv.Panel(func() {
				ui.Column(c).Gap(10).Padding(4, 0, 2, 0).Children(func() {
					backupPH := "选填，主节点异常时自动切换"
					if d.upBackupConfigured && !d.upClearBackup {
						backupPH = "已配置（留空保持不变）"
					}
					fieldRow(c, p, "备用节点", func() {
						field(c, p, &d.upBackupLine, backupPH, "备用静态 IP", false).Grow(1)
						if d.upBackupConfigured && !d.upClearBackup && strings.TrimSpace(d.upBackupLine) == "" {
							if button(c, p, buttonGhost, nil, "清除", d.modalBusy).Clicked() {
								d.upClearBackup = true
								d.upBackupConfigured = false
							}
						}
					})

					poolPH := "gate.isp.example:10002:user:pass 或 cg1://…"
					if d.upPoolConfigured && !d.upClearPool {
						poolPH = fmt.Sprintf("已配置 %d 个候选节点（留空保持不变，填写可覆盖）", d.upPoolCount)
					}
					ui.Column(c).Gap(6).Children(func() {
						fieldRowTop(c, p, "节点池", func() {
							textArea(c, p, &d.upPoolLines, poolPH, "候选节点池（一行一个静态 IP 或 cg1://）", 56, true).Grow(1)
						})
						fieldNote(c, p, func() {
							ui.Text(c, "一行一个静态 IP 或 cg1:// 激活码").FontSize(textSmall).TextColor(p.secondary).SingleLine().Grow(1).Shrink(1)
							if d.upPoolConfigured && !d.upClearPool && strings.TrimSpace(d.upPoolLines) == "" {
								if button(c, p, buttonGhost, nil, "清除", d.modalBusy).Clicked() {
									d.upClearPool = true
									d.upPoolConfigured = false
									d.upPoolCount = 0
								}
							}
							canProbePool := strings.TrimSpace(d.upPoolLines) != "" || (d.upPoolConfigured && !d.upClearPool)
							if button(c, p, buttonPlain, nil, "测速择优", d.modalBusy || d.busy || !canProbePool).Clicked() {
								d.triggerSelectBestPool(true)
							}
						})
					})

					fieldRow(c, p, "协议", func() {
						segmentedCompact(c, p, &d.upProtoSeg, "代理协议", "自动", "HTTP", "SOCKS5", "HTTPS", "SOCKS5 TLS")
					})
					fieldRow(c, p, "拨号方式", func() {
						if segmented(c, p, &d.upDialSeg, "本地梯子兼容方式", "智能兼容", "借道梯子", "强制直连") {
							d.upDialDirty = true
						}
					})
					fieldNote(c, p, func() {
						ui.Text(c, "一般不用改；拨号方式也用于备用节点和节点池").FontSize(textSmall).TextColor(p.tertiary).SingleLine().Shrink(1)
					})
				})
			})

			ui.Row(c).Gap(10).AlignItems(ui.Center).Shrink(0).Children(func() {
				ui.Text(c, "只放行 Claude 域名").FontSize(textBody).TextColor(p.label).SingleLine().Grow(1)
				toggleSwitch(c, p, &d.upAllowClaudeOnly, "只放行 Claude 域名", d.modalBusy)
			})

			if d.upTest != nil {
				testResultCard(c, p, *d.upTest, d.snap.ProxyAppName)
			}
			dialogFeedback(c, p, d.modalFeedback, d.modalLevel)
		})

		ui.Row(c).Gap(8).Padding(4, 0, 0, 0).Shrink(0).Children(func() {
			if button(c, p, buttonPlain, nil, "测试", d.modalBusy).Clicked() {
				d.triggerTestUpstreamModal()
			}
			if d.snap.SubscriptionURL != "" {
				if button(c, p, buttonPlain, nil, "更新订阅", d.modalBusy).Clicked() {
					d.triggerRefreshSubscription()
				}
			}
			ui.Spacer(c)
			if button(c, p, buttonPlain, nil, "取消", false).Clicked() {
				d.showUpstreamModal = false
			}
			label := "保存并启用"
			if d.modalBusy {
				label = "请稍候…"
			}
			if button(c, p, buttonPrimary, nil, label, d.modalBusy).MinWidth(104).Clicked() {
				d.triggerSaveUpstreamModal()
			}
		})
	})
}

// ── 多账号分身弹窗 Isolated Account Profile Modal ──────────────────────────────

func (d *DesktopUI) profileModal(c *ui.Context, p palette) {
	ui.DialogBase(c, &d.showProfileModal, func(backdrop, pnl ui.Element) {
		title := "新建分身"
		if d.profEditID != "" {
			title = "编辑分身"
		}
		dialogPanel(c, p, backdrop, pnl, 468, title, &d.showProfileModal)

		ui.Column(c).Gap(10).Children(func() {
			fieldRow(c, p, "名称", func() {
				field(c, p, &d.profName, "如 主力账号", "分身名称", false).Grow(1)
			})
			fieldRow(c, p, "时区", func() {
				tzLabel := core.TimezoneOptionLabel(d.profTZMode)
				if d.profTZMode == "" || d.profTZMode == core.TimezoneAuto {
					tzLabel = "自动跟随节点"
				}
				if popupButton(c, p, tzLabel, false).Clicked() {
					d.popProfileTimezoneMenu()
				}
			})
			fieldRow(c, p, "网络", func() {
				segmented(c, p, &d.profChanSeg, "分身网络通道", "跟随主通道", "独立 IP")
			})

			if d.profChanSeg == 1 {
				ph := "cg1:// 激活码或代理串"
				if d.profExistingUpstream.IsValid() && strings.TrimSpace(d.profProxyLine) == "" {
					ph = "已绑定 " + d.profExistingUpstream.MaskedSummary() + "（留空不变）"
				}
				fieldRow(c, p, "专属节点", func() {
					field(c, p, &d.profProxyLine, ph, "分身专属节点", false).Grow(1)
					if button(c, p, buttonPlain, nil, "粘贴", false).Clicked() {
						if clip := strings.TrimSpace(mygo.Clipboard.ReadText()); clip != "" {
							d.profProxyLine = clip
						}
					}
				})
				fieldRow(c, p, "备注", func() {
					field(c, p, &d.profUpstreamLabel, "选填", "分身节点备注", false).Grow(1)
				})
			}
		})

		dialogFeedback(c, p, d.profModalFeedback, d.profModalLevel)

		ui.Row(c).Gap(8).Padding(4, 0, 0, 0).Children(func() {
			ui.Spacer(c)
			if button(c, p, buttonPlain, nil, "取消", false).Clicked() {
				d.showProfileModal = false
			}
			if button(c, p, buttonPrimary, nil, "保存", false).MinWidth(80).Clicked() {
				d.triggerSaveProfileModal()
			}
		})
	})
}

// ── Shared state text ────────────────────────────────────────────────────────

func (d *DesktopUI) primarySubtitle() string {
	if !d.snap.Enabled {
		return "开启后，Claude 只能通过安全通道联网"
	}
	ws := strings.ToLower(strings.TrimSpace(d.snap.WatchdogState))
	if d.snap.ClaudeAppFrozen || ws == "frozen" {
		if r := strings.TrimSpace(d.snap.FreezeReason); r != "" {
			return r
		}
		return "节点断开或进入受限地区，已暂停 Claude 桌面端"
	}
	if ws == "settling" {
		return "检测到网络或代理切换，正在等待路由稳定"
	}
	if ws == "degraded" {
		return "本地网关已暂停新连接，防止 Claude 暴露直连；恢复后自动续连"
	}
	if !d.snap.ProxyPortOpen {
		if d.snap.ChannelMode == core.ChannelUpstream && !d.snap.UpstreamConfigured {
			return "请在「网络」页配置专属静态 IP"
		}
		return "通道未就绪，已阻断 Claude 联网"
	}
	if d.snap.ExitRestricted {
		return fmt.Sprintf("出口位于受限地区（%s），已阻止启动", d.snap.ExitCountryName)
	}
	if d.snap.UsingBackupIP {
		return "主节点异常，已自动切换到备用节点"
	}
	if d.snap.ExitReachable {
		if path := strings.TrimSpace(d.snap.RoutePathSummary); path != "" {
			return "当前路径：" + path
		}
		if d.snap.ChannelMode == core.ChannelUpstream {
			return "Claude 经专属 IP 联网，不影响其他软件"
		}
		return "代理断开或切到受限节点时会自动阻断"
	}
	if r := strings.TrimSpace(d.snap.RouteDiagReason); r != "" {
		return r
	}
	return d.snap.StatusNote
}

func (d *DesktopUI) subtitleColor(p palette) ui.Color {
	ws := strings.ToLower(strings.TrimSpace(d.snap.WatchdogState))
	if d.snap.Enabled && (!d.snap.ProxyPortOpen || d.snap.ExitRestricted || d.snap.ClaudeAppFrozen || ws == "frozen" || ws == "degraded" || ws == "settling") {
		return p.orangeText
	}
	return p.secondary
}
