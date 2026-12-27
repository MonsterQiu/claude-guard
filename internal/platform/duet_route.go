package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// duetHosts are the sites that tell how Claude Duet goes online. The user's rules may send one of
// them another way than the other.
var duetHosts = []string{claudeMainSite, "api.anthropic.com"}

type duetRouteKind int

const (
	duetRouteUnknown duetRouteKind = iota // the settings could not be read
	duetRouteNone                         // no way out: there is no network, or the proxy does not answer
	duetRouteProxy                        // through a proxy
	duetRouteTUN                          // without a proxy, but through a proxy client's virtual network card
	duetRouteDirect                       // with the computer's own address
)

// duetDirectCause is why Claude Duet does not use a proxy.
type duetDirectCause int

const (
	duetNoProxySet duetDirectCause = iota
	duetHTTPProxyOnly
	duetPACDirect
	duetHostExcepted
)

// duetRoute is the way Claude Duet goes online. It has no proxy setting of its own, so macOS's
// settings decide, and the routes of a proxy client with a virtual network card.
type duetRoute struct {
	Kind  duetRouteKind
	Proxy OSProxyCandidate // the one in use or, of duetRouteNone, the one that does not answer
	PAC   bool             // a PAC file named Proxy
	Cause duetDirectCause  // of duetRouteTUN and duetRouteDirect
	Host  string           // the site this is about, of duetHostExcepted and duetPACDirect

	// Next is the way macOS takes if Proxy does not lead to the site, as when its node is down.
	// Without one, macOS gives up.
	Next *duetRoute

	// Alt carries the route of another host in duetHosts (e.g. api.anthropic.com) when its PAC or
	// proxy route differs from claude.ai, so differing proxies or direct fallbacks are never dropped.
	Alt *duetRoute
}

func (r duetRoute) fallsBackChain() bool {
	for ; r.Next != nil; r = *r.Next {
	}
	return r.Kind == duetRouteDirect
}

// fallsBack reports whether Duet may go online directly once the proxies fail.
func (r duetRoute) fallsBack() bool {
	if r.fallsBackChain() {
		return true
	}
	return r.Alt != nil && r.Alt.fallsBack()
}

// via names the route for the user, for "经%s…". It ends in a space where one belongs before the next word.
func (r duetRoute) via() string {
	switch {
	case r.Kind == duetRouteTUN:
		return "虚拟网卡"
	case r.PAC:
		return "自动代理（PAC）" + r.Proxy.label() + " "
	}
	return "系统代理 " + r.Proxy.label() + " "
}

// problem tells the user why Duet goes online directly, and what to do about it.
func (r duetRoute) problem() string {
	switch r.Cause {
	case duetHTTPProxyOnly:
		return "系统代理只设了 HTTP，没设 HTTPS，Claude Duet 会用本机真实 IP 直连。请在代理软件里重新打开「系统代理」，或打开「虚拟网卡」"
	case duetPACDirect:
		return fmt.Sprintf("自动代理（PAC）没让 %s 走代理，或者那个代理连不上，Claude Duet 会用本机真实 IP 直连。请在代理软件里把 PAC 模式换成「系统代理」，或打开「虚拟网卡」", r.Host)
	case duetHostExcepted:
		return fmt.Sprintf("系统代理的忽略名单里有 %s，Claude Duet 会用本机真实 IP 直连。请在「系统设置 → 网络 → 详细信息 → 代理」里把它从忽略名单中删掉，或在代理软件里打开「虚拟网卡」", r.Host)
	}
	return "Claude Duet 只认系统代理；当前无系统代理且无虚拟网卡，会用本机真实 IP 直连。请在代理软件里打开「系统代理」或「虚拟网卡」，或者在 Furci 的「防护」页改用 Duet 网页版"
}

// label is the proxy's address, as short as can be: ":7890" on this computer.
func (c OSProxyCandidate) label() string {
	if c.IsLoopback() {
		return ":" + strconv.Itoa(c.Port)
	}
	return c.Host + ":" + strconv.Itoa(c.Port)
}

// darwinProxySettings is what macOS's settings say of the way to https sites.
type darwinProxySettings struct {
	pac        bool // a PAC file is asked first
	pacURL     string
	pacJS      string             // inline ProxyAutoConfigJavaScript (e.g. from NEProxySettings)
	fixed      []OSProxyCandidate // the proxies to try then, in this order. Furci's gateway may be one.
	httpOnly   bool               // there is one for http sites, but none of these
	exceptions []string           // hosts to reach without any of these
}

// parseDarwinProxySettings reads the output of `scutil --proxy`.
func parseDarwinProxySettings(scutilOut string) darwinProxySettings {
	values, exceptions := parseScutilProxyDict(scutilOut)
	s := darwinProxySettings{
		exceptions: exceptions,
	}
	proxy := func(kind, scheme string) {
		port, _ := strconv.Atoi(values[kind+"Port"])
		host := normalizeOSProxyHost(values[kind+"Proxy"], false)
		if values[kind+"Enable"] == "1" && host != "" && port > 0 && port <= 65535 {
			s.fixed = append(s.fixed, OSProxyCandidate{Host: host, Port: port, Scheme: scheme})
		}
	}
	proxy("HTTPS", "https")
	proxy("SOCKS", "socks5")
	s.httpOnly = values["HTTPEnable"] == "1" && len(s.fixed) == 0
	s.pac = values["ProxyAutoConfigEnable"] == "1"
	s.pacURL = values["ProxyAutoConfigURLString"]
	s.pacJS = strings.TrimSpace(values["ProxyAutoConfigJavaScript"])
	return s
}

func matchExceptionLabels(pat, host []string) bool {
	if len(pat) == 0 {
		return len(host) == 0
	}
	if pat[0] == "*" {
		for k := 1; k <= len(host); k++ {
			if matchExceptionLabels(pat[1:], host[k:]) {
				return true
			}
		}
		return false
	}
	if len(host) == 0 || pat[0] != host[0] {
		return false
	}
	return matchExceptionLabels(pat[1:], host[1:])
}

func matchDarwinException(entry, host string) bool {
	host = strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	entry = strings.TrimRight(strings.ToLower(strings.TrimSpace(entry)), ".")
	if host == "" || entry == "" {
		return false
	}
	if entry == host {
		return true
	}
	if !strings.Contains(entry, ".") {
		return false
	}
	if strings.HasPrefix(entry, ".") {
		entry = "*" + entry
	}
	patLabels := strings.Split(entry, ".")
	if len(patLabels) > 16 {
		return false
	}
	hasWildcard := false
	hasLiteral := false
	for _, l := range patLabels {
		if l == "" {
			return false
		}
		if l == "*" {
			hasWildcard = true
		} else {
			hasLiteral = true
		}
	}
	if !hasWildcard || !hasLiteral {
		return false
	}
	return matchExceptionLabels(patLabels, strings.Split(host, "."))
}

// excepts reports whether macOS reaches host without a proxy. It strips trailing dots (FQDN form),
// matches exact hosts, leading subdomain wildcards ("*.ai", ".anthropic.com"), and middle/trailing
// label wildcards ("claude.*", "*.anthropic.*", "api.anthropic.*"), while rejecting bare "*" or
// dotless patterns like "ai" and "*claude*".
func (s darwinProxySettings) excepts(host string) bool {
	return slices.ContainsFunc(s.exceptions, func(entry string) bool {
		return matchDarwinException(entry, host)
	})
}

func sameDuetRouteChain(a, b duetRoute) bool {
	for {
		if a.Kind != b.Kind || a.Proxy != b.Proxy || a.PAC != b.PAC || a.Cause != b.Cause {
			return false
		}
		if a.Next == nil && b.Next == nil {
			return true
		}
		if a.Next == nil || b.Next == nil {
			return false
		}
		a, b = *a.Next, *b.Next
	}
}

// route tells the way to duetHosts, as tried out on macOS: it asks the PAC file, then takes the
// proxies set by hand, and goes on to the next one if one is closed or refuses to connect. If none
// is left, macOS gives up where one is set by hand, and goes online directly where there is only a
// PAC file. pac is what that says of each host, with a proxy without a port for "directly", and
// nothing where it cannot be used. answers tells whether a proxy is open.
func (s darwinProxySettings) route(pac [][]OSProxyCandidate, answers func(OSProxyCandidate) bool) duetRoute {
	var first duetRoute
	for i, host := range duetHosts {
		var hops []OSProxyCandidate
		if i < len(pac) {
			hops = pac[i]
		}
		r := s.routeTo(host, hops, answers)
		if r.Kind == duetRouteDirect {
			return r
		}
		if i == 0 {
			first = r
			continue
		}
		if sameDuetRouteChain(first, r) {
			continue
		}
		if r.fallsBackChain() && !first.fallsBackChain() && first.Kind == r.Kind && first.Proxy == r.Proxy && first.PAC == r.PAC {
			first = r
			continue
		}
		alt := r
		if first.Alt == nil {
			first.Alt = &alt
		} else {
			tail := first.Alt
			for tail.Alt != nil {
				tail = tail.Alt
			}
			tail.Alt = &alt
		}
	}
	return first
}

func (s darwinProxySettings) routeTo(host string, pac []OSProxyCandidate, answers func(OSProxyCandidate) bool) duetRoute {
	if s.excepts(host) {
		return duetRoute{Kind: duetRouteDirect, Cause: duetHostExcepted, Host: host}
	}
	direct := duetRoute{Kind: duetRouteDirect}
	switch {
	case s.pac:
		direct.Cause, direct.Host = duetPACDirect, host
	case s.httpOnly:
		direct.Cause = duetHTTPProxyOnly
	}
	var ways []duetRoute
	for _, p := range pac {
		if p.Port == 0 {
			ways = append(ways, direct)
			break // whatever else there is comes too late
		}
		if answers(p) {
			ways = append(ways, duetRoute{Kind: duetRouteProxy, Proxy: p, PAC: true})
		}
	}
	for _, p := range s.fixed {
		if answers(p) {
			ways = append(ways, duetRoute{Kind: duetRouteProxy, Proxy: p})
		}
	}
	if len(s.fixed) == 0 {
		ways = append(ways, direct)
	}
	if len(ways) == 0 {
		return duetRoute{Kind: duetRouteNone, Proxy: s.fixed[0]}
	}
	for i := range ways {
		if ways[i].Kind == duetRouteDirect {
			ways = ways[:i+1]
			break
		}
	}
	for i := len(ways) - 1; i > 0; i-- {
		ways[i-1].Next = &ways[i]
	}
	return ways[0]
}

// parsePACAnswers reads what CFNetwork says a PAC file answers for each of some hosts, as JSON.
func parsePACAnswers(out []byte) ([][]OSProxyCandidate, error) {
	var answers [][]struct { // null if the file is broken, empty if it names nothing macOS knows
		Type string `json:"kCFProxyTypeKey"`
		Host string `json:"kCFProxyHostNameKey"`
		Port int    `json:"kCFProxyPortNumberKey"`
	}
	if err := json.Unmarshal(out, &answers); err != nil {
		return nil, err
	}
	hosts := make([][]OSProxyCandidate, len(answers))
	for i, ways := range answers {
		for _, w := range ways {
			p := OSProxyCandidate{Host: normalizeOSProxyHost(w.Host, false), Port: w.Port, Scheme: "https"}
			switch w.Type {
			case "kCFProxyTypeNone":
				p = OSProxyCandidate{}
			case "kCFProxyTypeSOCKS":
				p.Scheme = "socks5"
			case "kCFProxyTypeHTTP", "kCFProxyTypeHTTPS":
			default:
				continue
			}
			if w.Type != "kCFProxyTypeNone" && (p.Host == "" || p.Port <= 0 || p.Port > 65535) {
				continue
			}
			hosts[i] = append(hosts[i], p)
		}
	}
	return hosts, nil
}

func ensureUTF8PAC(text []byte) []byte {
	if utf8.Valid(text) {
		return text
	}
	latin1 := make([]rune, len(text))
	for i, b := range text {
		latin1[i] = rune(b)
	}
	return []byte(string(latin1))
}

// fetchPAC loads a PAC file as macOS does, that is without a proxy, supporting http(s):// and
// local file:// URLs. The returned text is always valid UTF-8.
func fetchPAC(ctx context.Context, pacURL string) ([]byte, error) {
	const limit = 4 << 20 // those with a list of all blocked sites take a few hundred KB
	rawURL := strings.TrimSpace(pacURL)
	if u, err := url.Parse(rawURL); err == nil && strings.EqualFold(u.Scheme, "file") {
		if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
			return nil, errors.New("unsupported remote file PAC host")
		}
		rawPath := u.Path
		if runtime.GOOS == "windows" && len(rawPath) >= 3 && rawPath[0] == '/' &&
			((rawPath[1] >= 'A' && rawPath[1] <= 'Z') || (rawPath[1] >= 'a' && rawPath[1] <= 'z')) &&
			rawPath[2] == ':' {
			rawPath = rawPath[1:]
		}
		p := filepath.Clean(filepath.FromSlash(rawPath))
		if p == "" || !filepath.IsAbs(p) {
			return nil, errors.New("invalid local PAC path")
		}
		f, err := os.Open(p)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if !st.Mode().IsRegular() {
			return nil, errors.New("PAC path is not a regular file")
		}
		text, err := io.ReadAll(io.LimitReader(f, limit+1))
		if err != nil {
			return nil, err
		}
		if len(text) > limit {
			return nil, errors.New("PAC file too large")
		}
		return ensureUTF8PAC(text), nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	client := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 3 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New(resp.Status)
	}
	text, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	switch {
	case err != nil:
		return nil, err
	case len(text) > limit:
		return nil, errors.New("PAC file too large")
	}
	return ensureUTF8PAC(text), nil
}
