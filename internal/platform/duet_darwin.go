//go:build darwin

package platform

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

var _ duetGuardAdapter = (*darwinAdapter)(nil)

const (
	pacMemory  = 30 * time.Second // how long the answers of a PAC file hold
	pacTimeout = 4 * time.Second  // a PAC file is a program, and may never come to an end
)

// pacScript prints what the PAC file on its standard input answers for each of the given URLs. The
// function of macOS that every app uses for that evaluates it.
const pacScript = `ObjC.import('Foundation');
ObjC.bindFunction('CFNetworkCopyProxiesForAutoConfigurationScript', ['id', ['id', 'id', 'void *']]);
function run(urls) {
  const text = $.NSFileHandle.fileHandleWithStandardInput.readDataToEndOfFile;
  const script = $.NSString.alloc.initWithDataEncoding(text, $.NSUTF8StringEncoding);
  return JSON.stringify(urls.map(url => ObjC.deepUnwrap(
    $.CFNetworkCopyProxiesForAutoConfigurationScript(script, $.NSURL.URLWithString(url), null)) || null));
}`

// pacAnswers is what the PAC file at url or inline js answered for duetHosts.
type pacAnswers struct {
	url  string
	js   string
	at   time.Time
	says [][]OSProxyCandidate
}

// DuetRoute implements duetGuardAdapter.
func (d *darwinAdapter) DuetRoute(ctx context.Context, fresh bool) duetRoute {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/sbin/scutil", "--proxy").Output()
	if err != nil {
		return duetRoute{}
	}
	settings := parseDarwinProxySettings(string(out))
	var says [][]OSProxyCandidate
	if settings.pac {
		if says, err = d.askPAC(ctx, settings.pacURL, settings.pacJS, fresh); err != nil {
			return duetRoute{}
		}
	}
	answers := make(map[OSProxyCandidate]bool)
	route := settings.route(says, func(p OSProxyCandidate) bool {
		if _, asked := answers[p]; !asked {
			answers[p] = isEndpointTCPReachable(p.Host, p.Port, localCheckTimeout)
		}
		return answers[p]
	})
	if !route.fallsBack() {
		return route
	}
	if fresh {
		d.invalidateTunCache()
	}
	switch iface, tun := d.DetectTunInterface(); {
	case tun:
		for cur := &route; cur != nil; cur = cur.Alt {
			last := cur
			for last.Next != nil {
				last = last.Next
			}
			if last.Kind == duetRouteDirect {
				last.Kind = duetRouteTUN
			}
		}
	case route.Kind == duetRouteDirect && iface == "" && !hasDarwinIPv6Route(ctx):
		return duetRoute{Kind: duetRouteNone}
	}
	return route
}

// askPAC returns what the PAC file at pacURL or inline pacJS answers for each of duetHosts, or
// nothing if it cannot be loaded: macOS goes on as if there were none then, too.
func (d *darwinAdapter) askPAC(ctx context.Context, pacURL, pacJS string, fresh bool) ([][]OSProxyCandidate, error) {
	pacURL = strings.TrimSpace(pacURL)
	pacJS = strings.TrimSpace(pacJS)
	if pacJS == "" && pacURL == "" {
		return nil, nil
	}
	d.mu.Lock()
	last := d.pac
	d.mu.Unlock()
	if !fresh && last.url == pacURL && last.js == pacJS && time.Since(last.at) < pacMemory {
		return last.says, nil
	}
	var text []byte
	if pacJS != "" {
		text = ensureUTF8PAC([]byte(pacJS))
	} else {
		var err error
		text, err = fetchPAC(ctx, pacURL)
		if err != nil {
			return nil, ctx.Err()
		}
	}
	ctx, cancel := context.WithTimeout(ctx, pacTimeout)
	defer cancel()
	args := []string{"-l", "JavaScript", "-e", pacScript}
	for _, host := range duetHosts {
		args = append(args, "https://"+host+"/")
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/osascript", args...)
	cmd.Stdin = bytes.NewReader(text)
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	says, err := parsePACAnswers(out)
	if err != nil {
		return nil, err
	}
	d.mu.Lock()
	d.pac = pacAnswers{url: pacURL, js: pacJS, at: time.Now(), says: says}
	d.mu.Unlock()
	return says, nil
}

// OpenClaudeDuetApp implements duetGuardAdapter.
func (d *darwinAdapter) OpenClaudeDuetApp() error {
	app := d.FindClaudeDuetApp()
	if app == "" {
		return errors.New("没有找到 Claude Duet")
	}
	if out, err := d.runOpen([]string{"-a", app}); err != nil {
		return fmt.Errorf("无法打开 Claude Duet: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// hasDarwinIPv6Route reports whether there is a way to the internet for IPv6. Without one for IPv4
// either, the computer is offline.
func hasDarwinIPv6Route(ctx context.Context) bool {
	out, err := exec.CommandContext(ctx, "/sbin/route", "-n", "get", "-inet6", "2606:4700:4700::1111").Output()
	return err == nil && strings.Contains(string(out), "interface:")
}
