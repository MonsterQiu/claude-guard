package platform

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"furci/internal/core"
)

// Claude Duet has no proxy setting of its own and goes by those of macOS. One of them is the address of
// a PAC file, which can name a proxy for some sites and leave the others as they are. So while
// protection is on, Furci has macOS use one that sends Claude's sites to its line (see core.Line), and
// Duet goes online through the gateway like the rest of Claude. When protection ends, Furci takes that
// back.

// duetLineAdapter is an adapter of a system that can be told to send Claude's sites to the line.
type duetLineAdapter interface {
	duetGuardAdapter
	// ProxySettings returns the settings that programs go by now.
	ProxySettings(ctx context.Context) (darwinProxySettings, error)
	// SetAutoProxy has every network without a PAC file of the user's own use the one at url. It
	// reports whether that is news to one of them.
	SetAutoProxy(ctx context.Context, url string) (changed bool, err error)
	// ClearAutoProxy undoes what SetAutoProxy did, even if that was before Furci crashed.
	ClearAutoProxy(ctx context.Context) error
	// OpenClaudeDuet starts Duet, or shows its window.
	OpenClaudeDuet(app string) error
	// QuitClaudeDuet ends Duet, even if it is stopped, and returns the app that it was, "" for none.
	QuitClaudeDuet() (app string)
	DetectTunInterface() (iface string, active bool)
}

// errNotAdmin is why SetAutoProxy cannot do it for some users.
var errNotAdmin = errors.New("这个 macOS 账号不是管理员，改不了系统的代理设置")

const (
	duetLineCheckInterval = 30 * time.Second // to see whether Duet was installed, for one
	duetLineSetTime       = 20 * time.Second // for macOS to take the settings
	duetLineShowTime      = 2 * time.Second  // until programs see them
	duetLineRetry         = 10 * time.Minute

	// Another program may put the settings back every time. Then Furci gives way.
	duetLineFights      = 4
	duetLineFightWindow = 5 * time.Minute
	duetLineTruce       = time.Hour

	// duetFrozenForUpdate is the reason of a stop while Furci restarts into an update.
	duetFrozenForUpdate = "Furci 正在更新，稍后自动恢复"
)

// duetLineState is what Furci knows of the line. Controller.mu guards it.
type duetLineState struct {
	line    *core.Line // nil until it is needed
	script  string     // the PAC file
	on      bool       // Claude's sites go there, by the settings as last read
	problem string     // why they do not although they should, for the user
	checked time.Time

	set       []time.Time // when the settings were changed lately
	notBefore time.Time   // when to try again
	logged    string      // the last problem in the event log
	greeted   bool        // the event log has that the line is on
}

// DuetLineOn reports whether macOS sends Claude's sites to the line, as far as is known.
func (c *Controller) DuetLineOn() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.duetLine.on
}

// DuetOnLine reports whether Claude Duet runs and goes online through the line.
func (c *Controller) DuetOnLine() bool {
	duet, ok := c.duetAdapter()
	return ok && c.DuetLineOn() && duet.IsClaudeDuetRunning()
}

// isDuetLine reports whether route leads to the line. A command has none itself and means that of the app.
func (c *Controller) isDuetLine(route duetRoute) bool {
	c.mu.RLock()
	line := c.duetLine.line
	c.mu.RUnlock()
	return route.Line && (line == nil && c.shortLived || line != nil && line.Port() == route.Proxy.Port)
}

func (c *Controller) isGuarding() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.watchdogRun
}

// gateway returns the gateway of the moment, or nil if there is none.
func (c *Controller) gateway() *core.RelayServer {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.relay
}

// duetLineDue reports whether it is time to see to the line again although nothing has changed.
func (c *Controller) duetLineDue() bool {
	now := c.now()
	c.mu.RLock()
	defer c.mu.RUnlock()
	return now.Sub(c.duetLine.checked) >= duetLineCheckInterval
}

// wantsDuetLine reports whether macOS is to send Claude's sites to the line. s is what it does now.
func (c *Controller) wantsDuetLine(cfg core.Config, mac duetLineAdapter, s darwinProxySettings) bool {
	return cfg.Enabled && cfg.GuardDesktopLaunch && cfg.DuetLineEnabled() &&
		(mac.FindClaudeDuetApp() != "" || mac.IsClaudeDuetRunning()) && c.duetNeedsLine(cfg, mac, s)
}

// duetNeedsLine reports whether the line is the only way for Duet to go where the rest of Claude goes,
// by what s says but for the line.
func (c *Controller) duetNeedsLine(cfg core.Config, mac duetLineAdapter, s darwinProxySettings) bool {
	switch {
	case s.pac && linePort(s.pacURL) == 0: // the user's own PAC file: there can be only one
		return false
	case slices.ContainsFunc(duetHosts, s.excepts): // macOS does not even look at a PAC file for these
		return false
	case cfg.ChannelMode == core.ChannelUpstream: // no other way leads to the dedicated IP
		return true
	case len(s.fixed) > 0: // the proxy that the gateway goes through
		return false
	}
	if _, tun := mac.DetectTunInterface(); tun {
		_, open := c.resolveActiveChannelPort(cfg)
		return open // or the client has no port for the gateway, and its virtual network card is all there is
	}
	return true
}

// keepDuetLine has macOS send Claude's sites to the line as long as Duet needs that, and reports
// whether it does. asked is whether the user waits for it.
func (c *Controller) keepDuetLine(ctx context.Context, cfg core.Config, asked bool) (on bool) {
	mac, ok := c.adapter.(duetLineAdapter)
	if !ok {
		return false
	}
	c.lineMu.Lock()
	defer c.lineMu.Unlock()
	if !c.isGuarding() || ctx.Err() != nil { // whoever took the guard down closes the line, too
		return false
	}
	now := c.now()
	c.mu.Lock()
	c.duetLine.checked = now
	c.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, duetLineSetTime)
	defer cancel()
	settings, err := mac.ProxySettings(ctx)
	if err != nil {
		return c.DuetLineOn()
	}
	if !c.wantsDuetLine(cfg, mac, settings) {
		c.withdrawDuetLine(ctx, cfg, mac, settings)
		return false
	}

	var before duetRoute // the way of a Duet that runs already
	if mac.IsClaudeDuetRunning() {
		before = mac.DuetRoute(ctx, false)
	}
	url, err := c.openDuetLine(settings)
	if err != nil {
		c.noteDuetLine(false, "开不了本机端口（"+err.Error()+"）")
		return false
	}
	if !settings.uses(url) {
		if !c.mayChangeSettings(now, asked) {
			return false
		}
		changed, err := mac.SetAutoProxy(ctx, url)
		if err != nil {
			c.mu.Lock()
			c.duetLine.notBefore = now.Add(duetLineRetry)
			c.mu.Unlock()
			c.noteDuetLine(false, err.Error())
			return false
		}
		if changed {
			c.mu.Lock()
			c.duetLine.set = append(c.duetLine.set, now)
			c.mu.Unlock()
		}
		for deadline := time.Now().Add(duetLineShowTime); ; time.Sleep(50 * time.Millisecond) {
			if settings, err = mac.ProxySettings(ctx); err == nil && settings.uses(url) {
				break
			}
			if !changed || time.Now().After(deadline) {
				// There is no network, or one with settings that Furci cannot change, as those of a VPN.
				c.noteDuetLine(false, "")
				return false
			}
		}
	}
	c.noteDuetLine(true, "")
	c.bringDuetOver(cfg, mac, before)
	return true
}

func (s darwinProxySettings) uses(url string) bool { return s.pac && s.pacURL == url }

// openDuetLine opens the line if there is none yet, and returns the address of its PAC file. s is what
// to do with all other sites.
func (c *Controller) openDuetLine(s darwinProxySettings) (url string, err error) {
	c.mu.RLock()
	line := c.duetLine.line
	c.mu.RUnlock()
	if line == nil {
		line, err = core.OpenLine(c.gateway, func() string {
			c.mu.RLock()
			defer c.mu.RUnlock()
			return c.duetLine.script
		})
		if err != nil {
			return "", err
		}
	}
	script := lineScript(line.Port(), s)
	c.mu.Lock()
	c.duetLine.line, c.duetLine.script = line, script
	c.mu.Unlock()
	return lineURL(line.Port(), script), nil
}

// mayChangeSettings reports whether to have another go at macOS's settings.
func (c *Controller) mayChangeSettings(now time.Time, asked bool) bool {
	c.mu.Lock()
	st := &c.duetLine
	st.set = slices.DeleteFunc(st.set, func(at time.Time) bool { return now.Sub(at) >= duetLineFightWindow })
	fight := len(st.set) >= duetLineFights
	if fight {
		st.set, st.notBefore = nil, now.Add(duetLineTruce)
	}
	may := asked || !fight && !now.Before(st.notBefore)
	c.mu.Unlock()
	if fight && !asked {
		c.noteDuetLine(false, "别的程序一直在改回 macOS 的代理设置，Furci 先不和它争。请关掉代理软件里「系统代理守卫」之类的选项")
	}
	return may
}

// noteDuetLine takes note of whether the line is on, and if not, of the problem.
func (c *Controller) noteDuetLine(on bool, problem string) {
	c.mu.Lock()
	st := &c.duetLine
	st.on, st.problem = on, problem
	news := problem != "" && problem != st.logged
	st.logged = problem
	greet := on && !st.greeted
	st.greeted = st.greeted || on
	c.mu.Unlock()
	if news {
		core.AppendEvent("warn", "Claude Duet 接不上 Furci 的专线", problem)
	}
	if greet {
		core.AppendEvent("info", "Claude Duet 接上 Furci 的专线", "macOS 的自动代理只把 Claude 的网站交给 Furci，其他网站不变。关闭保护或退出 Furci 时收回")
	}
}

// bringDuetOver is for a Duet that ran before the line was on. The connections that it has open stay on
// the way of before, for hours maybe, so it has to be opened anew unless that is as good.
func (c *Controller) bringDuetOver(cfg core.Config, mac duetLineAdapter, before duetRoute) {
	c.mu.RLock()
	untouched := c.duet.untouched
	c.mu.RUnlock()
	stray := before.Kind == duetRouteDirect ||
		cfg.ChannelMode == core.ChannelUpstream && (before.Kind == duetRouteProxy || before.Kind == duetRouteTUN)
	if !stray || untouched || c.isDuetLine(before) {
		return
	}
	app := c.quitDuet(mac)
	if app == "" {
		return
	}
	if err := mac.OpenClaudeDuet(app); err != nil {
		core.AppendEvent("warn", "Claude Duet 已关闭", "它还连着原来的线路，要重新打开才走 Furci 的专线，但没能打开："+err.Error())
		if c.notify != nil {
			c.notify("Claude Duet 已关闭", "它还连着原来的线路，所以 Furci 把它关了。请点「打开 Duet」重新打开。")
		}
		return
	}
	core.AppendEvent("info", "Claude Duet 已重新打开", "它还连着原来的线路，重新打开后走 Furci 的专线，和 Claude 用同一个出口")
	if c.notify != nil {
		c.notify("Claude Duet 已重新打开", "现在它走 Furci 的线路，和 Claude 用同一个出口。")
	}
}

// quitDuet ends Duet, stopped or not, and returns the app that it was, "" if it did not run.
func (c *Controller) quitDuet(mac duetLineAdapter) (app string) {
	c.duetSigMu.Lock()
	defer c.duetSigMu.Unlock()
	app = mac.QuitClaudeDuet()
	c.duetThawGen++
	c.mu.Lock()
	c.duet.frozen, c.duet.frozenAt, c.duet.logged, c.duet.told = false, time.Time{}, "", false
	c.mu.Unlock()
	core.ClearDuetFrozen()
	return app
}

// withdrawDuetLine has macOS send Claude's sites where s says but for the line. Where nobody would stop
// a Duet that goes online directly then, it is ended first.
func (c *Controller) withdrawDuetLine(ctx context.Context, cfg core.Config, mac duetLineAdapter, s darwinProxySettings) (ended bool) {
	if !c.DuetLineOn() && !(s.pac && linePort(s.pacURL) > 0) && !core.DuetLineRecorded() {
		return false
	}
	guarded := cfg.Enabled && cfg.GuardDesktopLaunch
	if !guarded && c.DuetOnLine() && c.duetNeedsLine(cfg, mac, s) && c.quitDuet(mac) != "" {
		ended = true
		core.AppendEvent("info", "Claude Duet 已关闭", "Furci 不再保护它，继续开着会改用真实 IP 联网")
	}
	if err := mac.ClearAutoProxy(ctx); err != nil {
		core.AppendEvent("warn", "没能收回 macOS 的自动代理", err.Error())
	}
	c.noteDuetLine(false, "")
	return ended
}

// closeDuetLine is for the end of protection, and of Furci. If it is restarting into an update, it
// leaves macOS's settings and has Duet wait, for the new version to go on with both.
func (c *Controller) closeDuetLine(cfg core.Config, restarting bool) {
	mac, ok := c.adapter.(duetLineAdapter)
	if !ok {
		return
	}
	c.lineMu.Lock()
	defer c.lineMu.Unlock()
	c.mu.RLock()
	line := c.duetLine.line
	c.mu.RUnlock()
	if restarting {
		if c.DuetOnLine() {
			c.freezeClaudeDuet(context.Background(), c.currentDuetThawGen(), duetFrozenForUpdate)
		}
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), duetLineSetTime)
		defer cancel()
		cfg.Enabled = false
		settings, _ := mac.ProxySettings(ctx)
		c.withdrawDuetLine(ctx, cfg, mac, settings)
	}
	if line != nil {
		line.Close()
	}
	c.mu.Lock()
	c.duetLine = duetLineState{}
	c.mu.Unlock()
}

// OpenDuet opens Claude Duet once the exit is known to be good: the app if there is one, or else the web
// version in the protected browser. It returns the name of that, "" for the app.
func (c *Controller) OpenDuet(ctx context.Context) (browser string, err error) {
	mac, ok := c.adapter.(duetLineAdapter)
	if !ok || mac.FindClaudeDuetApp() == "" {
		return c.OpenBrowser(ctx, DuetWebURL)
	}
	cfg := core.LoadConfig()
	if !cfg.Enabled {
		return "", errors.New("请先开启防直连保护，再打开 Claude Duet")
	}
	_, exitInfo, err := c.verifyExit(ctx, cfg, openingDuet, false)
	if err != nil {
		return "", err
	}
	c.resumeOnGoodExit()
	where := "Furci 的专线"
	if !c.keepDuetLine(ctx, cfg, true) {
		route := mac.DuetRoute(ctx, true)
		check := c.checkDuet(ctx, cfg, route, exitInfo)
		if check.status == core.DuetStatusUnprotected || check.status == core.DuetStatusRestricted && cfg.BlockRestrictedRegions {
			return "", errors.New("没有打开 Claude Duet：" + c.duetLineProblem(check.detail))
		}
		where = strings.TrimSpace(route.via())
	}
	if err := mac.OpenClaudeDuet(mac.FindClaudeDuetApp()); err != nil {
		return "", fmt.Errorf("没能打开 Claude Duet：%w", err)
	}
	c.kickDuet()
	core.AppendEvent("info", "打开 Claude Duet", fmt.Sprintf("经%s · %s (%s)", where, exitInfo.CountryName, exitInfo.DisplayIP()))
	return "", nil
}

// duetLineProblem returns why the line is not on, or otherwise if nothing is known.
func (c *Controller) duetLineProblem(otherwise string) string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.duetLine.problem == "" {
		return otherwise
	}
	return c.duetLine.problem + "。可以在代理软件里打开「系统代理」再点一次，或者用网页版"
}

var lineAddress = regexp.MustCompile(`^http://127\.0\.0\.1:([0-9]+)` + regexp.QuoteMeta(core.LineScriptPath) + `(\?.*)?$`)

// linePort returns the port of the line whose PAC file is at url, or 0 if that is no such file.
func linePort(url string) int {
	m := lineAddress.FindStringSubmatch(url)
	if m == nil {
		return 0
	}
	port, _ := strconv.Atoi(m[1])
	return port
}

// lineURL returns the address of script, which the line at port serves. It changes with the script, as
// macOS remembers what it loaded from an address.
func lineURL(port int, script string) string {
	h := fnv.New32a()
	_, _ = h.Write([]byte(script))
	return fmt.Sprintf("http://127.0.0.1:%d%s?%08x", port, core.LineScriptPath, h.Sum32())
}

// lineScript returns the PAC file that sends Claude's sites to the line at port, and all others where
// s says. Programs that are not built on macOS's own way online, as Chrome, look at nothing else once
// there is a PAC file, so it has to repeat the proxies set by hand.
func lineScript(port int, s darwinProxySettings) string {
	var b strings.Builder
	b.WriteString("// Furci: Claude's sites go through its line, all others as before.\nfunction FindProxyForURL(url, host) {\n  host = host.toLowerCase();\n")
	b.WriteString("  function within(domain) { return host === domain || host.slice(-domain.length - 1) === '.' + domain; }\n")
	for _, site := range core.LineSites() {
		fmt.Fprintf(&b, "  if (within(%q)) return 'PROXY 127.0.0.1:%d';\n", site, port)
	}
	byHand := func(proxies []OSProxyCandidate) string {
		var ways []string
		for _, p := range proxies {
			kind, host := "PROXY", p.Host
			if p.Scheme == "socks5" {
				kind = "SOCKS"
			}
			if strings.Contains(host, ":") {
				host = "[" + host + "]"
			}
			ways = append(ways, fmt.Sprintf("%s %s:%d", kind, host, p.Port))
		}
		if len(ways) == 0 {
			return "DIRECT"
		}
		return strings.Join(ways, "; ")
	}
	http, https := byHand(s.fixedHTTP), byHand(s.fixed)
	if http != "DIRECT" || https != "DIRECT" {
		b.WriteString("  if (host === 'localhost' || host === '::1' || /^127\\./.test(host)) return 'DIRECT';\n")
		if s.exceptSimple {
			b.WriteString("  if (host.indexOf('.') < 0 && host.indexOf(':') < 0) return 'DIRECT';\n")
		}
		b.WriteString("  var ip = /^([0-9]+)\\.([0-9]+)\\.([0-9]+)\\.([0-9]+)$/.exec(host);\n")
		b.WriteString("  ip = ip ? ip[1] * 16777216 + ip[2] * 65536 + ip[3] * 256 + +ip[4] : -1;\n")
		for _, e := range s.exceptions {
			if test := exceptionTest(e); test != "" {
				fmt.Fprintf(&b, "  if (%s) return 'DIRECT';\n", test)
			}
		}
		fmt.Fprintf(&b, "  if (url.slice(0, 5) === 'http:') return '%s';\n", http)
	}
	fmt.Fprintf(&b, "  return '%s';\n}\n", https)
	return b.String()
}

var hostPattern = regexp.MustCompile(`^[*0-9a-z._:-]+$`)

// exceptionTest returns the condition by which a PAC file finds that entry, one of the hosts that
// macOS reaches without the proxies set by hand, stands for host. It returns "" for one that stands for
// nothing.
func exceptionTest(entry string) string {
	entry = strings.ToLower(strings.TrimSpace(entry))
	if first, bits, ok := addressRange(entry); ok {
		size := uint64(1) << (32 - bits)
		return fmt.Sprintf("ip >= %d && ip < %d", first, uint64(first)+size)
	}
	domain := strings.TrimPrefix(entry, "*")
	switch {
	case !hostPattern.MatchString(entry) || strings.Contains(domain, "*"):
		return ""
	case strings.HasPrefix(domain, "."):
		return fmt.Sprintf("host.slice(%d) === %q", -len(domain), domain)
	}
	return fmt.Sprintf("host === %q", entry)
}

// addressRange reads a range of IPv4 addresses as macOS writes them, "169.254/16" for one.
func addressRange(entry string) (first uint32, bits int, ok bool) {
	base, size, found := strings.Cut(entry, "/")
	if !found {
		return 0, 0, false
	}
	for strings.Count(base, ".") < 3 {
		base += ".0"
	}
	prefix, err := netip.ParsePrefix(base + "/" + size)
	if err != nil || !prefix.Addr().Is4() {
		return 0, 0, false
	}
	a := prefix.Masked().Addr().As4()
	return uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3]), prefix.Bits(), true
}
