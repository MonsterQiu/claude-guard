package core

import (
	"context"
	"net"
	"net/http"
	"strings"
	"time"
)

// A proxy client may move to another node at any moment, by the user's hand or on its own, and it
// picks the node by the site asked for. So in ChannelLocal the gateway asks, whenever Claude opens
// a new connection to one of its sites, where that site would see it come from, and only then lets
// it through. Connections that are open stay on the node they were opened on.

var (
	exitCheckTimeout = 4 * time.Second
	exitCheckFresh   = 3 * time.Second // Claude opens connections in bursts
	exitUnknownFresh = 30 * time.Second
	exitTraceScheme  = "https"
)

// probeHeader marks a CONNECT of Furci's own checks, which have to get through to see where they
// come out. Its value must match the process-scoped random probeToken so unrelated local processes
// cannot spoof it to bypass ExitJudge.
const probeHeader = "X-Furci-Probe"

// claudeTraceHosts has, for each domain Claude signs in and works on, a host that answers
// Cloudflare's /cdn-cgi/trace. api.anthropic.com does not.
var claudeTraceHosts = map[string]string{
	"claude.ai":     "claude.ai",
	"claude.com":    "claude.com",
	"claude.app":    "claude.ai",
	"clau.de":       "claude.ai",
	"anthropic.com": "www.anthropic.com",
}

// claudeExitGuardedAuxiliaryDomains lists Claude telemetry, anti-fraud, feature-flag,
// OAuth, and update hosts that should also pass ExitJudge in BackendLocalAuto.
var claudeExitGuardedAuxiliaryDomains = []string{
	"claudeusercontent.com",
	"claudemcpcontent.com",
	"claudemcpclient.com",
	"datadoghq.com",
	"datadoghq.eu",
	"browser-intake-datadoghq.com",
	"statsigapi.net",
	"statsig.com",
	"featuregates.org",
	"prodregistryv2.org",
	"featureassets.org",
	"assetsconfigcdn.org",
	"growthbook.io",
	"sift.com",
	"siftscience.com",
	"segment.com",
	"segment.io",
	"sentry.io",
	"intercom.io",
	"intercomcdn.com",
	"intercomassets.com",
	"apis.google.com",
	"cloudflareinsights.com",
	"storage.googleapis.com",
}

// claudeSiteOf returns the domain of claudeTraceHosts that host (with or without :port) belongs to,
// or "". Anthropic IP literals map to "anthropic.com" and Claude ecosystem telemetry/anti-fraud
// hosts map to "claude.ai" so none of them skip ExitJudge.
func claudeSiteOf(host string) string {
	h := bareHost(host)
	if h == "" {
		return ""
	}
	for site := range claudeTraceHosts {
		if h == site || strings.HasSuffix(h, "."+site) {
			return site
		}
	}
	if IsAnthropicIP(h) {
		return "anthropic.com"
	}
	if isDatadogIntakeHost(h) {
		return "claude.ai"
	}
	for _, domain := range claudeExitGuardedAuxiliaryDomains {
		if h == domain || strings.HasSuffix(h, "."+domain) {
			return "claude.ai"
		}
	}
	return ""
}

// ClaudeTraceURL returns where to ask for the exit of Claude's site, a domain as ExitJudge gets it.
func ClaudeTraceURL(site string) string {
	return exitTraceScheme + "://" + claudeTraceHosts[site] + "/cdn-cgi/trace"
}

// ExitJudge is told from where Claude's site, one of its domains, would see Claude now. An error
// keeps the connection from being opened.
type ExitJudge func(site string, exit ExitInfo) error

// WithExitJudge has the gateway ask judge before it opens a connection to Claude's sites.
func WithExitJudge(judge ExitJudge) RelayOption {
	return func(r *RelayServer) {
		r.judgeExit = judge
	}
}

// exitRefusedError is a connection to Claude's site the ExitJudge refused.
type exitRefusedError struct{ error }

// exitCheck is the question for the exit of one site through one local proxy, which all connections
// opened at about the same time share.
type exitCheck struct {
	done    chan struct{}
	refusal error
	until   time.Time // the answer holds until then; set before done is closed
}

func (c *exitCheck) holds(now time.Time) bool {
	select {
	case <-c.done:
		return now.Before(c.until)
	default:
		return true
	}
}

// checkExit asks for the exit of a connection to targetAddr through prof, or joins the check under
// way. It returns nil if there is nothing to ask.
func (r *RelayServer) checkExit(prof ProxyProfile, targetAddr string) *exitCheck {
	site := claudeSiteOf(targetAddr)
	if r.judgeExit == nil || site == "" {
		return nil
	}
	key := prof.Addr() + " " + site

	r.exitChecksMu.Lock()
	defer r.exitChecksMu.Unlock()
	if c := r.exitChecks[key]; c != nil && c.holds(time.Now()) {
		return c
	}
	c := &exitCheck{done: make(chan struct{})}
	if r.exitChecks == nil {
		r.exitChecks = make(map[string]*exitCheck)
	}
	r.exitChecks[key] = c
	go func() {
		defer close(c.done)
		started := time.Now()
		trace := traceThroughProfile(prof, site)
		exit, known := trace.ExitInfo()
		// If nobody tells, Claude goes on as before: the watchdog keeps looking. But then do
		// not hold up every connection to ask again.
		var hold time.Duration
		switch {
		case known:
			hold = exitCheckFresh
			if err := r.judgeExit(site, exit); err != nil {
				c.refusal = exitRefusedError{err}
			}
		case trace.BlockedByEdge:
			// Cloudflare 403/503/429 edge blocks are common on restricted-region exits:
			// never cache a fail-open verdict for 30s.
			hold = 0
		case trace.StatusCode != 0: // the site answers, only not this
			hold = exitUnknownFresh
		default: // no connection, as while the proxy client restarts, perhaps on another node
			hold = 3 * time.Since(started)
		}
		c.until = time.Now().Add(hold)
	}()
	return c
}

// wait returns why the connection may not be opened, if so. A check that takes longer than ctx
// allows says nothing.
func (c *exitCheck) wait(ctx context.Context) error {
	select {
	case <-c.done:
		return c.refusal
	case <-ctx.Done():
		return ctx.Err()
	}
}

func traceThroughProfile(prof ProxyProfile, site string) DomainTraceResult {
	ctx, cancel := context.WithTimeout(context.Background(), exitCheckTimeout)
	defer cancel()
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return dialViaLocalProxyProfile(ctx, prof, addr)
		},
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	return fetchDomainTrace(ctx, &http.Client{Transport: tr}, ClaudeTraceURL(site))
}
