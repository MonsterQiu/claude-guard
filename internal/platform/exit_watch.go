package platform

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"furci/internal/core"
)

// claudeMainSite is the site whose exit stands for Claude as a whole. Where the user's proxy client
// sends only one of the others somewhere else, only that one is refused.
const claudeMainSite = "claude.ai"

const (
	exitMemory       = 24 * time.Hour
	exitChangeQuiet  = time.Hour
	exitRefusalQuiet = 10 * time.Minute
)

// exitWatch remembers where Claude's sites saw Claude come from in ChannelLocal, to tell the user
// when that changes: they are the ones who can pin the node in their proxy client.
type exitWatch struct {
	mu        sync.Mutex
	last      map[string]core.ExitInfo // by site and address family
	seen      map[string]time.Time     // the addresses, with when they were last seen
	toldAt    time.Time
	refusedAt map[string]time.Time // by site
}

// exitAddress returns what stands for the exit's address. A node hands out IPv6 addresses of one
// network as it likes, so the network counts there. v6 also keeps the two families apart: a node
// that has both may be seen with either.
func exitAddress(exit core.ExitInfo) (addr string, v6 bool) {
	ip, err := netip.ParseAddr(exit.RawIP)
	if err != nil {
		return "", false
	}
	if ip = ip.Unmap(); ip.Is4() {
		return ip.String(), false
	}
	return netip.PrefixFrom(ip, 64).Masked().String(), true
}

// note records that site saw Claude come from exit. It returns the exit before, if that was another
// one and the user has not been told of a change for a while.
func (w *exitWatch) note(site string, exit core.ExitInfo, now time.Time) (before core.ExitInfo, tell bool) {
	addr, v6 := exitAddress(exit)
	if addr == "" {
		return core.ExitInfo{}, false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.last == nil {
		w.last, w.seen = make(map[string]core.ExitInfo), make(map[string]time.Time)
	}
	w.seen[addr] = now
	key := fmt.Sprint(site, v6)
	before, known := w.last[key]
	w.last[key] = exit
	if was, _ := exitAddress(before); !known || was == addr || now.Sub(w.toldAt) < exitChangeQuiet {
		return core.ExitInfo{}, false
	}
	w.toldAt = now
	return before, true
}

// count returns how many addresses Claude was seen from in the last 24 hours.
func (w *exitWatch) count(now time.Time) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for addr, at := range w.seen {
		if now.Sub(at) > exitMemory {
			delete(w.seen, addr)
			continue
		}
		n++
	}
	return n
}

// forget starts anew, as after the user switched to another channel: that the exit is another one
// then is what they wanted.
func (w *exitWatch) forget() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.last, w.seen = nil, nil
}

// tellRefusal reports whether to tell the user that connections to site are refused, or whether
// they have just been told.
func (w *exitWatch) tellRefusal(site string, now time.Time) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	if now.Sub(w.refusedAt[site]) < exitRefusalQuiet {
		return false
	}
	if w.refusedAt == nil {
		w.refusedAt = make(map[string]time.Time)
	}
	w.refusedAt[site] = now
	return true
}

// exitAlarm is a restricted exit the gateway came upon.
type exitAlarm struct {
	site string
	exit core.ExitInfo
}

// judgeExit decides for the gateway whether a connection to site may go out from exit.
func (c *Controller) judgeExit(site string, exit core.ExitInfo) error {
	if !exit.Restricted || !c.cfg.Get().BlockRestrictedRegions {
		c.noteExit(site, exit)
		return nil
	}
	c.mu.RLock()
	alarms := c.exitAlarms
	c.mu.RUnlock()
	if alarms == nil { // no watchdog in this process
		c.tellRefusal(site, exit, "")
	} else {
		select {
		case alarms <- exitAlarm{site, exit}:
		default: // one is waiting already
		}
	}
	return fmt.Errorf("%s 的出口在受限地区（%s），已拦下", site, exit.CountryName)
}

// followExitAlarm finds out whether all of Claude goes out from a restricted region now, or only the
// site the gateway refused.
func (c *Controller) followExitAlarm(ctx context.Context, port int, a exitAlarm) {
	if c.isFrozen() || c.getWatchdogState() == WatchdogFrozen {
		return
	}
	exit := a.exit
	if a.site != claudeMainSite {
		probeCtx, cancel := context.WithTimeout(ctx, watchdogCountryProbeTimeout(port))
		exit = c.probeCountry(probeCtx, port)
		cancel()
	}
	if exit.Restricted {
		c.freezeOnWatchdogExit(ctx, exit)
		return
	}
	elsewhere := ""
	if exit.Reachable {
		elsewhere = exit.CountryName
	}
	c.tellRefusal(a.site, a.exit, elsewhere)
}

// tellRefusal tells the user that connections to site are refused. mainExit is the country the rest
// of Claude goes out from, if it is another one.
func (c *Controller) tellRefusal(site string, exit core.ExitInfo, mainExit string) {
	if !c.exits.tellRefusal(site, c.now()) {
		return
	}
	title := "已拦下受限地区的连接"
	body := fmt.Sprintf("%s 走的是%s节点（%s），已拦下。", site, exit.CountryName, exit.DisplayIP())
	if mainExit != "" {
		body += fmt.Sprintf("%s 走的是%s。请在代理软件的规则里，把 claude.ai、claude.com 和 anthropic.com 分到同一个合规节点。", claudeMainSite, mainExit)
	} else {
		body += "请在代理软件里换到合规节点。"
	}
	core.AppendEvent("block", title, body)
	if c.notify != nil {
		c.notify(title, body)
	}
}

// noteExit takes note of an exit Claude may use, and tells the user if it is another one than before.
func (c *Controller) noteExit(site string, exit core.ExitInfo) {
	now := c.now()
	before, tell := c.exits.note(site, exit, now)
	if !tell {
		return
	}
	title := "Claude 的出口 IP 变了"
	body := fmt.Sprintf("从%s %s 变成%s %s。", before.CountryName, before.DisplayIP(), exit.CountryName, exit.DisplayIP())
	if before.CountryCode != exit.CountryCode {
		body += "国家也变了，重启 Claude 后时区才会跟着变。"
	}
	if n := c.exits.count(now); n > 2 {
		body += fmt.Sprintf("24 小时内已用过 %d 个 IP。", n)
	}
	body += "账号常换 IP 可能触发风控，建议在代理软件里固定一个节点。"
	core.AppendEvent("warn", title, body)
	if c.notify != nil {
		c.notify(title, body)
	}
}
