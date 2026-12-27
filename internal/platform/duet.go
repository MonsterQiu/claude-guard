package platform

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"time"

	"furci/internal/core"
)

// Claude Duet is an app of its own for the Mac. It cannot be told to go online through Furci's
// gateway, so all Furci can do is to look which way it goes, and to stop it while that is no way for
// Claude. While protection is on, duetLoop decides that, and nothing else stops or resumes Duet.

// duetGuardAdapter is an adapter of a system that Claude Duet exists for.
type duetGuardAdapter interface {
	FindClaudeDuetApp() string
	IsClaudeDuetRunning() bool
	FreezeClaudeDuet() bool
	ThawClaudeDuet() bool
	// OpenClaudeDuetApp starts Duet, or brings its window to the front.
	OpenClaudeDuetApp() error
	// DuetRoute looks up the way Duet goes online now. If fresh, it relies on nothing it remembers.
	DuetRoute(ctx context.Context, fresh bool) duetRoute
}

const (
	duetTraceProbeTimeout   = 8 * time.Second
	duetNormalProbeInterval = 30 * time.Second
	duetThawProbeInterval   = 10 * time.Second
	duetRetryInterval       = 4 * time.Second // for a stop's first half minute, while there is no answer
	duetAlertQuietWindow    = 5 * time.Minute
	duetMismatchQuietWindow = 45 * time.Minute

	// Whenever the network changes, Duet has no proxy for a moment. It is stopped then, but that is
	// news to the user only if the proxy stays away, or if Duet stays stopped for another reason.
	duetNoProxyNews = 6 * time.Second
	duetStopNews    = 15 * time.Second

	// duetGeneralTraceURL stands in for claude.ai's trace where that gives no answer.
	duetGeneralTraceURL = "https://www.cloudflare.com/cdn-cgi/trace"
)

// duetState is what the guard knows of Claude Duet. Controller.mu guards it.
type duetState struct {
	frozen      bool
	frozenAt    time.Time
	logged      string    // the key of the last alert in the event log about this stop, "" if there is none
	told        bool      // a notification told the user of this stop
	directSince time.Time // since when it would go online directly, zero if it would not

	askedAt    time.Time // when its exit was last asked for, zero to ask at the next look
	askedRoute duetRoute
	unanswered bool // that led to nothing

	toldKey string // the key of the last alert the user was told of
	toldAt  time.Time

	mismatches   map[string]time.Time // when the user was warned that Duet has an exit of its own
	matchedSince time.Time            // since when it has had the same one as the rest of Claude, zero if not
}

// duetAlert is why Duet is stopped, and what the user hears of that.
type duetAlert struct {
	key    string // "" for what the user knows
	title  string // in the event log
	detail string // in the event log
	notice string // the notification's title, "" for no notification
	body   string
	atOnce bool // news as soon as Duet is stopped
}

const duetWaiting = "waiting" // the key of duetWaitingAlert

func duetNoProxyAlert(route duetRoute) duetAlert {
	a := duetAlert{
		key:    fmt.Sprint(core.DuetStatusUnprotected, route.Cause),
		title:  "Claude Duet 无代理触发急停",
		detail: route.problem(),
		notice: "Claude Duet 防直连急停已触发",
		body:   "检测到系统代理与虚拟网卡均已关闭，已暂停 Claude Duet 防止本机真实 IP 直连。也可以在 Furci 的「防护」页改用 Duet 网页版。",
	}
	if route.Cause != duetNoProxySet {
		a.body = "已暂停 Claude Duet。" + a.detail + "。"
	}
	return a
}

func duetRestrictedAlert(check duetCheck) duetAlert {
	return duetAlert{
		key:    core.DuetStatusRestricted + check.region.CountryCode,
		title:  "Claude Duet 受限区节点触发急停",
		detail: check.detail,
		notice: "Claude Duet 误切受限地区急停",
		body:   fmt.Sprintf("检测到 Claude Duet 出口位于 %s (%s)，已紧急冻结，切回合规节点后自动恢复。", check.region.CountryName, check.region.DisplayIP()),
		atOnce: true,
	}
}

// duetWaitingAlert is for a Duet that stays stopped until its exit is known.
func duetWaitingAlert(route duetRoute) duetAlert {
	var why string
	switch {
	case route.Kind == duetRouteProxy && route.fallsBack():
		fb := route
		if !fb.fallsBackChain() && fb.Alt != nil {
			for alt := fb.Alt; alt != nil; alt = alt.Alt {
				if alt.fallsBackChain() {
					fb = *alt
					break
				}
			}
		}
		return duetAlert{
			key:    duetWaiting,
			title:  "Claude Duet 无代理触发急停",
			detail: duetFallbackProblem(fb),
			notice: "Claude Duet 防直连急停已触发",
			body:   "已暂停 Claude Duet。" + duetFallbackProblem(fb) + "。",
		}
	case route.Kind == duetRouteProxy || route.Kind == duetRouteTUN:
		why = "经" + route.via() + "还连不上 claude.ai"
	case route.Kind == duetRouteUnknown:
		why = "没能读出 macOS 的代理设置"
	case route.Proxy.Port > 0:
		why = "系统代理 " + route.Proxy.label() + " 没有响应"
	default:
		return duetAlert{} // there is no network
	}
	return duetAlert{
		key:    duetWaiting,
		title:  "Claude Duet 保持暂停",
		detail: why + "，核对出口后自动恢复",
		notice: "Claude Duet 暂停中",
		body:   why + "，没法核对 Claude Duet 的出口。核对后会自动恢复。",
	}
}

// duetHold tells whether Duet has to be stopped along with the rest of Claude, whichever way it goes
// online itself.
func (c *Controller) duetHold() (duetAlert, bool) {
	if c.isFrozen() || c.getWatchdogState() == WatchdogFrozen {
		// The user has been told of the stop as such.
		return duetAlert{key: "claude", title: "Claude Duet 一并暂停", detail: "跟随 Claude 急停，恢复前会先核对它自己的出口", atOnce: true}, true
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return duetAlert{
		key:    "channel",
		title:  "代理断开触发 Claude Duet 急停",
		detail: "已暂停 Claude Duet 发包，恢复代理后自动解冻",
		notice: "Claude Duet 防直连急停已触发",
		body:   "检测到代理通道断开，已暂停 Claude Duet 发包防止真实 IP 暴露。",
		atOnce: true,
	}, c.channelLost
}

func (c *Controller) setChannelLost(lost bool) {
	c.mu.Lock()
	c.channelLost = lost
	c.mu.Unlock()
}

func (c *Controller) duetAdapter() (duetGuardAdapter, bool) {
	if c == nil || c.adapter == nil {
		return nil, false
	}
	a, ok := c.adapter.(duetGuardAdapter)
	return a, ok
}

// DuetStopped reports whether the guard has Claude Duet stopped.
func (c *Controller) DuetStopped() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.duet.frozen
}

func (c *Controller) currentDuetThawGen() uint64 {
	c.duetSigMu.Lock()
	defer c.duetSigMu.Unlock()
	return c.duetThawGen
}

// freezeClaudeDuet stops Duet, and whatever of it was started since it was stopped. It does nothing
// once ctx is done, or if Duet was resumed since currentDuetThawGen returned gen: whoever did that
// knows better.
func (c *Controller) freezeClaudeDuet(ctx context.Context, gen uint64, reason string) bool {
	duet, ok := c.duetAdapter()
	if !ok {
		return false
	}
	c.duetSigMu.Lock()
	defer c.duetSigMu.Unlock()
	if ctx.Err() != nil || c.duetThawGen != gen || !duet.FreezeClaudeDuet() {
		return false
	}
	now := c.now()
	c.mu.Lock()
	first := !c.duet.frozen
	if first {
		c.duet.frozen, c.duet.frozenAt = true, now
	}
	c.mu.Unlock()
	if first {
		c.duetThawGen++
		core.MarkDuetFrozen(reason)
	}
	return true
}

// thawClaudeDuet resumes Duet, even if it is not known to be stopped.
func (c *Controller) thawClaudeDuet() {
	c.duetSigMu.Lock()
	defer c.duetSigMu.Unlock()
	if duet, ok := c.duetAdapter(); ok {
		duet.ThawClaudeDuet()
	}
	c.duetThawGen++
	c.mu.Lock()
	c.duet.frozen, c.duet.frozenAt, c.duet.logged, c.duet.told = false, time.Time{}, "", false
	c.mu.Unlock()
	core.ClearDuetFrozen()
}

// stopDuet stops Duet for the reason alert gives, and tells the user as soon as that is news.
func (c *Controller) stopDuet(ctx context.Context, gen uint64, alert duetAlert) {
	if !c.freezeClaudeDuet(ctx, gen, alert.detail) {
		return
	}
	now := c.now()
	settling := c.isInSettling(now)
	c.mu.Lock()
	st := &c.duet
	news := alert.key != "" && alert.key != st.logged && (alert.key != duetWaiting || st.logged == "")
	news = news && (alert.atOnce || now.Sub(st.frozenAt) >= duetStopNews ||
		!settling && !st.directSince.IsZero() && now.Sub(st.directSince) >= duetNoProxyNews)
	tell := news && alert.notice != "" && (alert.key != st.toldKey || now.Sub(st.toldAt) >= duetAlertQuietWindow)
	if news {
		st.logged = alert.key
	}
	if tell {
		st.told, st.toldKey, st.toldAt = true, alert.key, now
	}
	c.mu.Unlock()
	if news {
		core.AppendEvent("block", alert.title, alert.detail)
	}
	if tell && c.notify != nil {
		c.notify(alert.notice, alert.body)
	}
}

// resumeDuet lets Duet go on if it is stopped. detail tells the event log why, and body the user.
func (c *Controller) resumeDuet(detail, body string) {
	c.mu.RLock()
	was := c.duet
	c.mu.RUnlock()
	if !was.frozen {
		return
	}
	c.thawClaudeDuet()
	if was.logged != "" {
		core.AppendEvent("info", "Claude Duet 已恢复运行", detail)
	}
	if was.told && c.notify != nil {
		c.notify("Claude Duet 已恢复", body)
	}
}

// recoverDuet deals with a Duet that an earlier Furci left stopped, as it crashed or restarted into
// an update. With protection on, Duet stays stopped until its exit is known to be good.
func (c *Controller) recoverDuet(cfg core.Config) {
	reason, left := core.DuetFrozenMark()
	if !left || !cfg.Enabled || !cfg.GuardDesktopLaunch {
		c.thawClaudeDuet()
		return
	}
	c.mu.Lock()
	c.duet.frozen, c.duet.frozenAt, c.duet.logged, c.duet.told = true, c.now(), "left", true
	c.mu.Unlock()
	core.AppendEvent("info", "接管上次遗留的 Claude Duet 暂停", reason)
}

// duetLook is one look at Duet.
type duetLook struct {
	cfg   core.Config
	route duetRoute
	gen   uint64 // see freezeClaudeDuet
}

// duetCheck is what asking for Duet's exit led to.
type duetCheck struct {
	status string        // one of core.DuetStatusMatched and so on
	detail string        // for the user
	exit   core.ExitInfo // as claude.ai sees it
	region core.ExitInfo // the same or, for want of that, the exit to other sites
	way    duetRoute     // the one of the route's ways that led to exit
	main   core.ExitInfo // the exit of the rest of Claude that exit was compared with
}

// duetLoop looks after Duet until ctx is done, every two seconds and whenever kicked. It is apart
// from watchdogLoop, so that Claude Desktop is not left alone while Duet's way is looked up. Asking
// for Duet's exit goes on on the side, so that Duet can be stopped meanwhile.
func (c *Controller) duetLoop(ctx context.Context, kick <-chan struct{}) {
	type answer struct {
		look  duetLook
		check duetCheck
	}
	answers := make(chan answer, 1)
	asking, again := false, false
	var inFlightRoute duetRoute
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		fresh := false
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-kick:
			fresh = true
		case a := <-answers:
			asking = false
			if again { // the answer is of before the kick or a route/hold change
				again = false
				c.setDuetDue()
			} else {
				c.followDuetExit(ctx, a.look, a.check)
			}
		}
		look, ask := c.lookAtDuet(ctx, c.cfg.Get(), fresh)
		if asking && (fresh || !reflect.DeepEqual(look.route, inFlightRoute)) {
			again = true
		}
		switch {
		case !ask:
		case asking:
		default:
			asking = true
			inFlightRoute = look.route
			mainExit := c.currentMainExitForDuet(look.cfg)
			go func() { answers <- answer{look, c.askDuetExit(ctx, look, mainExit)} }()
		}
	}
}

// kickDuet has Duet looked at now, and its exit asked for anew.
func (c *Controller) kickDuet() {
	c.setDuetDue()
	c.mu.RLock()
	kick := c.duetKick
	c.mu.RUnlock()
	select {
	case kick <- struct{}{}:
	default: // that is about to happen anyway, or protection is off
	}
}

// setDuetDue has Duet's exit asked for at the next look.
func (c *Controller) setDuetDue() {
	c.mu.Lock()
	c.duet.askedAt = time.Time{}
	c.mu.Unlock()
}

// lookAtDuet stops Duet at once if it must not go on, and reports whether to ask for its exit now.
func (c *Controller) lookAtDuet(ctx context.Context, cfg core.Config, fresh bool) (look duetLook, ask bool) {
	duet, ok := c.duetAdapter()
	if !ok || ctx.Err() != nil {
		return look, false
	}
	look = duetLook{cfg: cfg, gen: c.currentDuetThawGen()}
	if !cfg.Enabled || !cfg.GuardDesktopLaunch || !duet.IsClaudeDuetRunning() {
		if c.DuetStopped() {
			c.thawClaudeDuet()
		}
		c.mu.Lock()
		c.duet = duetState{mismatches: c.duet.mismatches}
		c.mu.Unlock()
		return look, false
	}
	if alert, held := c.duetHold(); held {
		c.stopDuet(ctx, look.gen, alert)
		c.setDuetDue()
		return look, false
	}

	look.route = duet.DuetRoute(ctx, fresh)
	online := look.route.Kind == duetRouteProxy || look.route.Kind == duetRouteTUN
	gateway := c.isOwnGateway(cfg, look.route)
	now := c.now()
	c.mu.Lock()
	st := &c.duet
	switch {
	case look.route.Kind != duetRouteDirect:
		st.directSince = time.Time{}
	case st.directSince.IsZero():
		st.directSince = now
	}
	frozen, interval := st.frozen, duetNormalProbeInterval
	if frozen || look.route.fallsBack() {
		interval = duetThawProbeInterval
		if st.unanswered && now.Sub(st.frozenAt) < 30*time.Second {
			interval = duetRetryInterval
		}
	}
	ask = online && !gateway && (fresh || !reflect.DeepEqual(look.route, st.askedRoute) || now.Sub(st.askedAt) >= interval)
	if ask {
		st.askedAt, st.askedRoute = now, look.route
	}
	c.mu.Unlock()

	switch {
	case look.route.Kind == duetRouteDirect:
		c.stopDuet(ctx, look.gen, duetNoProxyAlert(look.route))
		c.setDuetDue()
	case gateway: // which looks after its exit itself
		c.resumeDuet(duetGatewayDetail(look.route), "它的系统代理指向 Furci 的网关，和 Claude 走同一个出口，已自动解除暂停。")
	case frozen: // until its exit is known to be good
		c.stopDuet(ctx, look.gen, duetWaitingAlert(look.route))
	}
	return look, ask
}

// askDuetExit asks for Duet's exit. mainExit is what is known of that of the rest of Claude.
func (c *Controller) askDuetExit(ctx context.Context, look duetLook, mainExit core.ExitInfo) duetCheck {
	check := c.checkDuet(ctx, look.cfg, look.route, mainExit)
	if check.status == core.DuetStatusMismatch {
		if _, news := c.duetMismatchNews(look.cfg, check); news {
			// mainExit may be of before the user switched to another node.
			check = compareDuetExit(look.cfg, check.way, check.exit, c.askMainClaudeExit(ctx, look.cfg))
		}
	}
	return check
}

// followDuetExit draws the consequences of what askDuetExit returned for look.
func (c *Controller) followDuetExit(ctx context.Context, look duetLook, check duetCheck) {
	duet, ok := c.duetAdapter()
	if !ok || ctx.Err() != nil {
		return
	}
	// The answer took its time, so that it may be about a way that Duet does not go any more.
	if _, held := c.duetHold(); held || c.currentDuetThawGen() != look.gen || !duet.IsClaudeDuetRunning() || !reflect.DeepEqual(duet.DuetRoute(ctx, false), look.route) {
		c.setDuetDue()
		return
	}
	c.mu.Lock()
	c.duet.unanswered = !check.region.Reachable
	c.mu.Unlock()
	switch {
	case check.status == core.DuetStatusUnprotected: // the proxies fail, and macOS goes on without them
		c.stopDuet(ctx, look.gen, duetWaitingAlert(look.route))
	case !check.region.Reachable: // Duet stays as it is
	case check.region.Restricted && look.cfg.BlockRestrictedRegions:
		c.stopDuet(ctx, look.gen, duetRestrictedAlert(check))
	default:
		c.resumeDuet(check.detail, fmt.Sprintf("已核对它的出口：%s (%s)，自动解除暂停。", check.region.CountryName, check.region.DisplayIP()))
		c.noteDuetMatch(look.cfg, check)
	}
}

// probeDuetTrace asks traceURL where it is reached from by route.
func (c *Controller) probeDuetTrace(ctx context.Context, route duetRoute, traceURL string) core.DomainTraceResult {
	var ep core.LocalProxyEndpoint // zero for the way through a virtual network card
	if route.Kind == duetRouteProxy {
		ep = core.LocalProxyEndpoint{Host: route.Proxy.Host, Port: route.Proxy.Port, Proto: core.ProtoHTTP, Source: "system"}
		if route.Proxy.Scheme == "socks5" {
			ep.Proto = core.ProtoSOCKS5
		}
	}
	switch {
	case c.probeDuetTraceFn != nil:
		return c.probeDuetTraceFn(ctx, ep, traceURL)
	case route.Kind == duetRouteTUN:
		return core.ProbeDomainExitTraceWithoutProxy(ctx, traceURL)
	}
	return core.ProbeDomainExitTraceViaEndpoint(ctx, ep, traceURL)
}

// isOwnGateway reports whether route leads to the gateway that the rest of Claude goes through, and
// nowhere else if the gateway refuses.
func (c *Controller) isOwnGateway(cfg core.Config, route duetRoute) bool {
	if route.Kind != duetRouteProxy || route.Next != nil || route.Alt != nil || !route.Proxy.IsLoopback() || !core.IsGuardRelayPort(route.Proxy.Port) {
		return false
	}
	port, _ := c.resolveActiveChannelPort(cfg)
	return port == route.Proxy.Port
}

func duetGatewayDetail(route duetRoute) string {
	return fmt.Sprintf("系统代理指向 Furci 的网关 %s，与 Furci 出口一致", route.Proxy.label())
}

// checkDuet finds out where Duet goes online from by route, and whether that is mainExit, too.
func (c *Controller) checkDuet(ctx context.Context, cfg core.Config, route duetRoute, mainExit core.ExitInfo) duetCheck {
	probeCtx, cancel := context.WithTimeout(ctx, duetTraceProbeTimeout)
	defer cancel()

	primary := route
	primary.Alt = nil
	check := c.checkDuetRoute(probeCtx, ctx, cfg, primary, claudeMainSite, mainExit)
	if route.Alt == nil || check.status == core.DuetStatusRestricted || check.status == core.DuetStatusUnprotected {
		return check
	}
	for alt := route.Alt; alt != nil; alt = alt.Alt {
		single := *alt
		single.Alt = nil
		altCheck := c.checkDuetRoute(probeCtx, ctx, cfg, single, "anthropic.com", mainExit)
		switch altCheck.status {
		case core.DuetStatusRestricted, core.DuetStatusUnprotected:
			return altCheck
		case core.DuetStatusMismatch:
			if check.status == core.DuetStatusMatched {
				check = altCheck
			}
		}
	}
	return check
}

func (c *Controller) checkDuetRoute(probeCtx, ctx context.Context, cfg core.Config, route duetRoute, site string, mainExit core.ExitInfo) duetCheck {
	unverified := func(format string, args ...any) duetCheck {
		return duetCheck{status: core.DuetStatusUnverified, detail: fmt.Sprintf(format, args...)}
	}
	switch {
	case route.Kind == duetRouteUnknown:
		return unverified("没能读出 macOS 的代理设置，无法核验 Claude Duet 的出口")
	case route.Kind == duetRouteNone && route.Proxy.Port > 0:
		return unverified("系统代理 %s 没有响应，Claude Duet 现在上不了网，也不会直连", route.Proxy.label())
	case route.Kind == duetRouteNone:
		return unverified("电脑现在没有联网，无法核验 Claude Duet 的出口")
	case route.Kind == duetRouteDirect:
		return duetCheck{status: core.DuetStatusUnprotected, detail: route.problem()}
	case c.isOwnGateway(cfg, route):
		return duetCheck{status: core.DuetStatusMatched, detail: duetGatewayDetail(route)}
	}

	// Like macOS, go on to the next proxy if one refuses, but wait for one that says nothing.
	for way := &route; way != nil && way.Kind != duetRouteDirect && probeCtx.Err() == nil; way = way.Next {
		trace := c.probeDuetTrace(probeCtx, *way, core.ClaudeTraceURL(site))
		if exit, known := trace.ExitInfo(); known {
			return compareDuetExit(cfg, *way, exit, mainExit)
		}
		if trace.ProxyStatusCode != 0 { // proxy itself rejected CONNECT (e.g. 403/407/502/503)
			return unverified("未能核验 Claude Duet 经%s的 claude.ai 出口（代理返回 HTTP %d，请检查代理软件对应策略组或节点）", way.via(), trace.ProxyStatusCode)
		}
		if trace.StatusCode != 0 { // this way does lead there, but claude.ai does not tell
			check := unverified("未能核验 Claude Duet 经%s的 claude.ai 出口（claude.ai 返回 HTTP %d）", way.via(), trace.StatusCode)
			if general, known := c.probeDuetTrace(probeCtx, *way, duetGeneralTraceURL).ExitInfo(); known {
				if general.Restricted {
					return duetRestricted(*way, general)
				}
				check.region = general
			}
			return check
		}
	}
	if route.fallsBackChain() && ctx.Err() == nil {
		return duetCheck{status: core.DuetStatusUnprotected, detail: duetFallbackProblem(route)}
	}
	return unverified("未能核验 Claude Duet 经%s的 claude.ai 出口（连接超时或不可达）", route.via())
}

// duetFallbackProblem is for a route by a PAC file whose proxies do not lead to claude.ai.
func duetFallbackProblem(route duetRoute) string {
	return fmt.Sprintf("经%s连不上 claude.ai，这时 macOS 可能让 Claude Duet 改用本机真实 IP 直连。请换个节点，并在代理软件里把 PAC 模式换成「系统代理」", route.via())
}

func duetRestricted(route duetRoute, exit core.ExitInfo) duetCheck {
	return duetCheck{
		status: core.DuetStatusRestricted,
		detail: fmt.Sprintf("经%s出口位于受限区：%s (%s)", route.via(), exit.CountryName, exit.DisplayIP()),
		exit:   exit,
		region: exit,
	}
}

// compareDuetExit judges Duet's exit, which it has by route. mainExit is that of the rest of Claude.
func compareDuetExit(cfg core.Config, route duetRoute, exit, mainExit core.ExitInfo) duetCheck {
	if exit.Restricted {
		return duetRestricted(route, exit)
	}
	check := duetCheck{status: core.DuetStatusUnverified, exit: exit, region: exit, way: route, main: mainExit}
	from := fmt.Sprintf("经%s → %s (%s)", strings.TrimSpace(route.via()), exit.CountryName, exit.DisplayIP())
	addr, v6 := exitAddress(exit)
	mainAddr, mainV6 := exitAddress(mainExit)
	switch {
	case !mainExit.Reachable || mainAddr == "" || addr == "":
		check.detail = from + "（合规），但 Furci 主出口暂不可用，无法比对是否同 IP"
	case addr == mainAddr:
		check.status = core.DuetStatusMatched
		check.detail = from + "，与 Furci 出口一致"
	case !v6 && !mainV6 && addr[:strings.LastIndexByte(addr, '.')] == mainAddr[:strings.LastIndexByte(mainAddr, '.')]:
		// A node may hand out one of several addresses for every connection.
		check.status = core.DuetStatusMatched
		check.detail = fmt.Sprintf("%s，和 Furci 出口 %s 在同一个网段", from, mainExit.DisplayIP())
	case v6 != mainV6: // a node that has both may be seen with either
		check.detail = fmt.Sprintf("%s（合规），Furci 主出口是 %s；一个是 IPv6、一个是 IPv4，无法比对是否同一个节点", from, mainExit.DisplayIP())
	case cfg.ChannelMode == core.ChannelUpstream:
		check.status = core.DuetStatusMismatch
		check.detail = fmt.Sprintf("串 IP 风险：经%s出口为 %s (%s)，但 Furci 走的是专属 IP %s (%s)。Claude Duet 用不上专属 IP；想用同一个 IP，请在 Furci 的「防护」页改用 Duet 网页版",
			route.via(), exit.CountryName, exit.DisplayIP(), mainExit.CountryName, mainExit.DisplayIP())
	default:
		check.status = core.DuetStatusMismatch
		check.detail = fmt.Sprintf("串 IP 风险：经%s出口为 %s (%s)，但 Furci 主出口是 %s (%s)；请在代理软件里把 claude.ai、claude.com 和 anthropic.com 固定到同一个节点",
			route.via(), exit.CountryName, exit.DisplayIP(), mainExit.CountryName, mainExit.DisplayIP())
	}
	return check
}

// checkClaudeDuetExit tells how Duet goes online now, if it is installed. mainExit is the exit of the
// rest of Claude.
func (c *Controller) checkClaudeDuetExit(ctx context.Context, cfg core.Config, mainExit core.ExitInfo) (status, detail string, duetExit core.ExitInfo) {
	duet, ok := c.duetAdapter()
	if !ok || duet.FindClaudeDuetApp() == "" && !duet.IsClaudeDuetRunning() {
		return "", "", core.ExitInfo{}
	}
	route := duet.DuetRoute(ctx, true)
	check := c.checkDuet(ctx, cfg, route, mainExit)
	if check.status == core.DuetStatusMatched && route.fallsBack() {
		check.status = core.DuetStatusFallback
		check.detail += "；但代理连不上节点时，macOS 可能让它改用真实 IP 直连。请在代理软件里把 PAC 模式换成「系统代理」"
	}
	if _, stopped := core.DuetFrozenMark(); stopped { // by the app, if this is a command
		check.detail += "（Furci 已把它暂停）"
	}
	return check.status, check.detail, check.exit
}

// DuetAppInstalled reports whether this computer has Claude Duet's app.
func (c *Controller) DuetAppInstalled() bool {
	duet, ok := c.duetAdapter()
	return ok && duet.FindClaudeDuetApp() != ""
}

// OpenClaudeDuet opens Claude Duet's app, and reports whether there is one. Since the app goes online
// past Furci's gateway, its way is looked at first: it is not started to go online directly, in a region
// Claude does not serve, or in a way that is not known to lead anywhere.
func (c *Controller) OpenClaudeDuet(ctx context.Context) (installed bool, err error) {
	duet, ok := c.duetAdapter()
	if !ok || duet.FindClaudeDuetApp() == "" {
		return false, nil
	}
	cfg := core.LoadConfig()
	if !cfg.Enabled {
		return true, errors.New("请先开启防直连保护，再打开 Claude Duet")
	}
	if c.DuetStopped() { // it could not even show its window
		reason, _ := core.DuetFrozenMark()
		if reason = strings.TrimSpace(reason); reason != "" {
			reason = "：" + reason
		}
		return true, fmt.Errorf("Claude Duet 正被 Furci 暂停%s。恢复后再打开", reason)
	}
	if _, held := c.duetHold(); held {
		return true, errors.New("Claude 正处于急停，恢复后再打开 Claude Duet")
	}
	if duet.IsClaudeDuetRunning() { // duetLoop looks after it
		return true, duet.OpenClaudeDuetApp()
	}
	check := c.checkDuet(ctx, cfg, duet.DuetRoute(ctx, true), c.currentMainExitForDuet(cfg))
	switch {
	case ctx.Err() != nil:
		return true, errors.New("核对 Claude Duet 的出口超时，请重试")
	case check.status == core.DuetStatusUnprotected,
		check.region.Restricted && cfg.BlockRestrictedRegions,
		check.status != core.DuetStatusMatched && !check.region.Reachable:
		core.AppendEvent("warn", "没有打开 Claude Duet", check.detail)
		return true, errors.New("没有打开 Claude Duet：" + check.detail)
	}
	if err := duet.OpenClaudeDuetApp(); err != nil {
		return true, err
	}
	core.AppendEvent("info", "打开 Claude Duet", check.detail)
	c.kickDuet()
	return true, nil
}

// askMainClaudeExit asks where the rest of Claude goes out now.
func (c *Controller) askMainClaudeExit(ctx context.Context, cfg core.Config) core.ExitInfo {
	port, open := c.resolveActiveChannelPort(cfg)
	if !open {
		return core.ExitInfo{}
	}
	ctx, cancel := context.WithTimeout(ctx, duetTraceProbeTimeout)
	defer cancel()
	return <-c.probeSite(ctx, port, claudeMainSite)
}

// duetMismatchNews reports whether to warn the user of the exits in check, which are not alike, and
// the key to remember that by. A proxy client that spreads connections over several nodes shows
// another address every time, so only the countries count. The dedicated IP is out of reach for Duet,
// so one word about that is enough. Exits that were alike for a while make it news again.
func (c *Controller) duetMismatchNews(cfg core.Config, check duetCheck) (key string, news bool) {
	key = check.main.CountryCode + "|" + check.exit.CountryCode
	dedicated := cfg.ChannelMode == core.ChannelUpstream
	if dedicated {
		key, _ = exitAddress(check.main)
	}
	now := c.now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if since := c.duet.matchedSince; !since.IsZero() && now.Sub(since) >= duetAlertQuietWindow {
		return key, true
	}
	at, told := c.duet.mismatches[key]
	return key, !told || !dedicated && now.Sub(at) >= duetMismatchQuietWindow
}

// noteDuetMatch takes note of whether Duet has the exit of the rest of Claude, and warns the user if
// not. That is a risk for the account, but no reason to stop Duet.
func (c *Controller) noteDuetMatch(cfg core.Config, check duetCheck) {
	now := c.now()
	switch check.status {
	case core.DuetStatusMatched:
		c.mu.Lock()
		if c.duet.matchedSince.IsZero() {
			c.duet.matchedSince = now
		}
		c.mu.Unlock()
	case core.DuetStatusMismatch:
		key, news := c.duetMismatchNews(cfg, check)
		c.mu.Lock()
		c.duet.matchedSince = time.Time{}
		if news {
			if c.duet.mismatches == nil {
				c.duet.mismatches = make(map[string]time.Time)
			}
			c.duet.mismatches[key] = now
		}
		c.mu.Unlock()
		if !news {
			return
		}
		core.AppendEvent("warn", "Claude Duet 出口 IP 不一致", check.detail)
		if c.notify != nil {
			c.notify("Claude Duet 串 IP 风险", strings.TrimPrefix(check.detail, "串 IP 风险："))
		}
	}
}
