package platform

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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
	Line  bool             // that is Furci's own, and Proxy its line
	Cause duetDirectCause  // of duetRouteTUN and duetRouteDirect
	Host  string           // the site this is about, of duetHostExcepted and duetPACDirect

	// Next is the way macOS takes if Proxy does not lead to the site, as when its node is down.
	// Without one, macOS gives up.
	Next *duetRoute
}

// fallsBack reports whether Duet may go online directly once the proxies fail.
func (r duetRoute) fallsBack() bool {
	for ; r.Next != nil; r = *r.Next {
	}
	return r.Kind == duetRouteDirect
}

// via names the route for the user, for "经%s…". It ends in a space where one belongs before the next word.
func (r duetRoute) via() string {
	switch {
	case r.Kind == duetRouteTUN:
		return "虚拟网卡"
	case r.Line:
		return "Furci 的专线"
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
	return "Claude Duet 只认系统代理；当前无系统代理且无虚拟网卡，会用本机真实 IP 直连。请在代理软件里打开「系统代理」或「虚拟网卡」，或者点「打开 Duet」用网页版"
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
	pac          bool // a PAC file is asked first
	pacURL       string
	fixed        []OSProxyCandidate // the proxies to try then, in this order. Furci's gateway may be one.
	fixedHTTP    []OSProxyCandidate // the same for http sites
	exceptions   []string           // hosts to reach without any of these
	exceptSimple bool               // and those without a dot
}

// httpOnly reports whether there is a proxy for http sites, but none for https ones.
func (s darwinProxySettings) httpOnly() bool { return len(s.fixedHTTP) > 0 && len(s.fixed) == 0 }

// parseDarwinProxySettings reads the output of `scutil --proxy`.
func parseDarwinProxySettings(scutilOut string) darwinProxySettings {
	values := make(map[string]string)
	var s darwinProxySettings
	depth, list := 0, ""
	for line := range strings.Lines(scutilOut) {
		line = strings.TrimSpace(line)
		if line == "}" {
			depth--
			continue
		}
		key, value, _ := strings.Cut(line, " :")
		value = strings.TrimSpace(value)
		switch {
		case strings.HasSuffix(line, "{"):
			depth, list = depth+1, key
		case depth == 1: // what is deeper is about one network interface
			values[key] = value
		case depth == 2 && list == "ExceptionsList":
			s.exceptions = append(s.exceptions, value)
		}
	}
	proxy := func(kind, scheme string) []OSProxyCandidate {
		port, _ := strconv.Atoi(values[kind+"Port"])
		host := normalizeOSProxyHost(values[kind+"Proxy"], false)
		if values[kind+"Enable"] != "1" || host == "" || port <= 0 || port > 65535 {
			return nil
		}
		return []OSProxyCandidate{{Host: host, Port: port, Scheme: scheme}}
	}
	socks := proxy("SOCKS", "socks5")
	s.fixed = append(proxy("HTTPS", "https"), socks...)
	s.fixedHTTP = append(proxy("HTTP", "http"), socks...)
	s.exceptSimple = values["ExcludeSimpleHostnames"] == "1"
	s.pac, s.pacURL = values["ProxyAutoConfigEnable"] == "1", values["ProxyAutoConfigURLString"]
	return s
}

// excepts reports whether macOS reaches host without a proxy. As tried out, "claude.ai" in its list
// stands for that host alone, "*.claude.ai" and ".claude.ai" for its subdomains alone, "*.ai" for
// both, and "ai", "*claude*" and "*" for nothing.
func (s darwinProxySettings) excepts(host string) bool {
	return slices.ContainsFunc(s.exceptions, func(entry string) bool {
		entry = strings.ToLower(entry)
		domain := strings.TrimPrefix(entry, "*")
		return entry == host || strings.HasPrefix(domain, ".") && strings.HasSuffix(host, domain)
	})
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
	case s.httpOnly():
		direct.Cause = duetHTTPProxyOnly
	}
	var ways []duetRoute
	for _, p := range pac {
		if p.Port == 0 {
			ways = append(ways, direct)
			break // whatever else there is comes too late
		}
		if answers(p) {
			ways = append(ways, duetRoute{Kind: duetRouteProxy, Proxy: p, PAC: true, Line: p.IsLoopback() && p.Port == linePort(s.pacURL)})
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

// lineAnswers is what the PAC file of the line at port answers for each of duetHosts.
func lineAnswers(port int) [][]OSProxyCandidate {
	answers := make([][]OSProxyCandidate, len(duetHosts))
	for i := range answers {
		answers[i] = []OSProxyCandidate{{Host: "127.0.0.1", Port: port, Scheme: "https"}}
	}
	return answers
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

// fetchPAC loads a PAC file as macOS does, that is without a proxy. The text is always valid UTF-8.
func fetchPAC(ctx context.Context, pacURL string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pacURL, nil)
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
	const limit = 4 << 20 // those with a list of all blocked sites take a few hundred KB
	text, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	switch {
	case err != nil:
		return nil, err
	case len(text) > limit:
		return nil, errors.New("PAC file too large")
	case utf8.Valid(text):
		return text, nil
	}
	latin1 := make([]rune, len(text))
	for i, b := range text {
		latin1[i] = rune(b)
	}
	return []byte(string(latin1)), nil
}
