package platform

import (
	"context"
	"fmt"
	"strings"
	"time"

	"furci/internal/core"
)

// How often the guard fetches the remote subscription by itself: daily, and
// every few hours once the node expires within days or has expired, as a
// renewal may land at any time then.
const (
	subscriptionRefreshEvery     = 24 * time.Hour
	subscriptionRefreshEverySoon = 3 * time.Hour
	upkeepFirstRun               = 30 * time.Second
	upkeepEvery                  = time.Hour
)

// followEvery is how often the app looks whether a command in a terminal changed the config.
const followEvery = 2 * time.Second

// withActivationPayload returns cfg switched to the node of an activation
// payload. A refresh of the remote subscription that keeps the same node
// keeps what the user set on it (its dial mode, its label); a new node comes
// with the seller's. A refresh also keeps the subscription address when the
// payload names none.
func withActivationPayload(cfg core.Config, payload core.TokenPayload, refresh bool) core.Config {
	u := payload.Upstream
	u.Bundled = true
	if lbl := strings.TrimSpace(payload.Label); lbl != "" && strings.TrimSpace(u.Label) == "" {
		u.Label = lbl
	}
	if refresh && sameEndpoint(cfg.Upstream, u) {
		if dm := strings.TrimSpace(cfg.Upstream.DialMode); dm != "" {
			u.DialMode = dm
		}
		if lbl := strings.TrimSpace(cfg.Upstream.Label); lbl != "" {
			u.Label = lbl
		}
	}
	cfg.Upstream = u

	if payload.BackupUpstream != nil && payload.BackupUpstream.IsValid() {
		b := *payload.BackupUpstream
		b.Bundled = true
		if refresh && sameEndpoint(cfg.BackupUpstream, b) {
			if dm := strings.TrimSpace(cfg.BackupUpstream.DialMode); dm != "" {
				b.DialMode = dm
			}
		}
		cfg.BackupUpstream = b
	} else {
		cfg.BackupUpstream = core.UpstreamConfig{Protocol: core.UpstreamProtoAuto, DialMode: core.DialAuto}
	}

	if len(payload.UpstreamPool) > 0 {
		pool := make([]core.UpstreamConfig, 0, len(payload.UpstreamPool))
		for _, item := range payload.UpstreamPool {
			if !item.IsValid() {
				continue
			}
			item.Bundled = true
			if refresh {
				for _, prev := range cfg.UpstreamPool {
					if sameEndpoint(prev, item) {
						if dm := strings.TrimSpace(prev.DialMode); dm != "" {
							item.DialMode = dm
						}
						if lbl := strings.TrimSpace(prev.Label); lbl != "" {
							item.Label = lbl
						}
						break
					}
				}
			}
			pool = append(pool, item)
		}
		cfg.UpstreamPool = pool
	} else if !refresh {
		cfg.UpstreamPool = nil
	}

	cfg.ExpiresAt = strings.TrimSpace(payload.ExpiresAt)
	if sub := strings.TrimSpace(payload.SubscriptionURL); sub != "" || !refresh {
		cfg.SubscriptionURL = sub
	}
	cfg.AllowClaudeOnly = payload.AllowClaudeOnly
	cfg.ChannelMode = core.ChannelUpstream
	return cfg
}

// sameEndpoint reports whether a and b are the same node with the same
// credentials, whatever their dial modes and labels.
func sameEndpoint(a, b core.UpstreamConfig) bool {
	norm := func(s string) string { return strings.ToLower(strings.TrimSpace(s)) }
	return a.IsValid() && b.IsValid() &&
		norm(a.Host) == norm(b.Host) && a.Port == b.Port &&
		a.Username == b.Username && a.Password == b.Password &&
		norm(a.Protocol) == norm(b.Protocol)
}

// nodesChanged reports whether next dials other nodes than prev, which
// needs the relay restarted; a new expiry date or domain policy does not.
func nodesChanged(prev, next core.Config) bool {
	return prev.Upstream.Key() != next.Upstream.Key() ||
		prev.BackupUpstream.Key() != next.BackupUpstream.Key() ||
		prev.ChannelMode != next.ChannelMode
}

func sameUpstreamPool(a, b []core.UpstreamConfig) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].Key() != b[i].Key() || a[i].Label != b[i].Label {
			return false
		}
	}
	return true
}

func subscriptionUnchanged(prev, next core.Config) bool {
	return !nodesChanged(prev, next) &&
		sameUpstreamPool(prev.UpstreamPool, next.UpstreamPool) &&
		prev.Upstream.Label == next.Upstream.Label &&
		prev.ExpiresAt == next.ExpiresAt &&
		prev.SubscriptionURL == next.SubscriptionURL &&
		prev.AllowClaudeOnly == next.AllowClaudeOnly
}

// syncSubscription fetches the remote subscription and saves what changed,
// reporting whether anything did. Only new nodes restart the relay: a
// renewal, which moves the expiry date alone, keeps Claude's open
// connections.
func (c *Controller) syncSubscription(ctx context.Context) (bool, error) {
	cfg := core.LoadConfig()
	subURL := strings.TrimSpace(cfg.SubscriptionURL)
	if subURL == "" {
		return false, fmt.Errorf("当前未配置远程订阅链接")
	}
	sysPort := c.adapter.DetectSystemProxyPort()
	payload, err := core.FetchRemoteSubscription(ctx, subURL, sysPort)
	if err != nil && sysPort > 0 {
		payload, err = core.FetchRemoteSubscription(ctx, subURL, 0)
	}
	if err != nil {
		return false, err
	}

	next := withActivationPayload(cfg, payload, true)
	if subscriptionUnchanged(cfg, next) {
		return false, nil
	}
	restart := nodesChanged(cfg, next)
	if err := core.SaveConfig(next); err != nil {
		return false, err
	}
	next = core.LoadConfig()
	if restart {
		core.ClearVerifiedExit()
		c.stopRelay()
	}
	if next.ChannelMode == core.ChannelUpstream {
		port, err := c.ensureRelayRunning(next)
		if err != nil {
			return true, err
		}
		if restart && next.Enabled {
			c.applyKernelFirewall(port)
		}
	}
	if restart {
		core.AppendEvent("info", "订阅更新了专属节点", next.Upstream.MaskedSummary())
	} else if next.ExpiresAt != cfg.ExpiresAt {
		core.AppendEvent("info", "订阅已续期", "有效期至 "+next.ExpiresAt)
	}
	return true, nil
}

// subscriptionRefreshDue reports whether the subscription should be fetched
// again, last having been fetched at last.
func subscriptionRefreshDue(last, now time.Time, expiryStatus string) bool {
	if last.IsZero() {
		return true
	}
	every := subscriptionRefreshEvery
	if expiryStatus == core.ExpiryStatusSoon || expiryStatus == core.ExpiryStatusExpired {
		every = subscriptionRefreshEverySoon
	}
	return now.Sub(last) >= every
}

// expiryNotice is the notification for a node expiring within days or
// expired, if any.
func expiryNotice(cfg core.Config, now time.Time) (title, body string, ok bool) {
	days, status, _ := core.EvaluateExpiry(cfg.ExpiresAt, now)
	renew := "请及时续费。"
	if strings.TrimSpace(cfg.SubscriptionURL) != "" {
		renew = "请及时续费，续费后会自动更新。"
	}
	switch status {
	case core.ExpiryStatusSoon:
		if days <= 0 {
			return "专属节点今天到期", "到期后 Claude 将无法通过专属 IP 联网，" + renew, true
		}
		return fmt.Sprintf("专属节点 %d 天后到期", days), fmt.Sprintf("有效期至 %s，%s", cfg.ExpiresAt, renew), true
	case core.ExpiryStatusExpired:
		return "专属节点已到期", "Claude 无法再通过专属 IP 联网。续费后在「网络」页更新订阅，或导入新的激活码。", true
	}
	return "", "", false
}

// upkeep is the state of the hourly subscription and expiry check, which
// only its goroutine touches.
type upkeep struct {
	refreshedAt     time.Time // last successful fetch of the subscription
	failNoticeDay   string    // the day a failed fetch was last logged
	expiryNoticeDay string    // the day the expiry was last notified
}

// startUpkeep runs the subscription and expiry check shortly after start and
// then every hour, until Shutdown.
func (c *Controller) startUpkeep() {
	c.mu.Lock()
	if c.cancelUpkeep != nil {
		c.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	c.cancelUpkeep = cancel
	c.mu.Unlock()

	go func() {
		var st upkeep
		timer := time.NewTimer(upkeepFirstRun)
		defer timer.Stop()
		follow := time.NewTicker(followEvery)
		defer follow.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-follow.C:
				c.followConfig(ctx)
			case <-timer.C:
				c.upkeepOnce(ctx, &st, time.Now())
				timer.Reset(upkeepEvery)
			}
		}
	}()
}

func (c *Controller) stopUpkeep() {
	c.mu.Lock()
	cancel := c.cancelUpkeep
	c.cancelUpkeep = nil
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// upkeepOnce renews the subscription when due and notifies an expiry near or
// past, once a day, for the dedicated IP channel only.
func (c *Controller) upkeepOnce(ctx context.Context, st *upkeep, now time.Time) {
	cfg := core.LoadConfig()
	if cfg.ChannelMode != core.ChannelUpstream {
		return
	}
	today := now.Format("2006-01-02")
	_, status, _ := core.EvaluateExpiry(cfg.ExpiresAt, now)

	if strings.TrimSpace(cfg.SubscriptionURL) != "" && subscriptionRefreshDue(st.refreshedAt, now, status) {
		fetchCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		changed, err := c.syncSubscription(fetchCtx)
		cancel()
		switch {
		case err != nil:
			if st.failNoticeDay != today {
				st.failNoticeDay = today
				core.AppendEvent("warn", "自动更新订阅失败", err.Error())
			}
		default:
			st.refreshedAt = now
			if changed {
				cfg = core.LoadConfig()
				c.RefreshStatus(ctx)
			}
		}
	}

	if title, body, ok := expiryNotice(cfg, now); ok && st.expiryNoticeDay != today {
		st.expiryNoticeDay = today
		core.AppendEvent("warn", title, body)
		if c.notify != nil {
			c.notify(title, body)
		}
	}
}
