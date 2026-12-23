package platform

import (
	"net"
	"strconv"
	"strings"

	"furci/internal/core"
)

// OSProxyCandidate describes a system-configured proxy endpoint parsed from OS settings
// (macOS `scutil --proxy` or Windows WinINet `ProxyServer`).
// Host preserves real non-loopback corporate/LAN hosts instead of forcing 127.0.0.1.
type OSProxyCandidate struct {
	Host   string
	Port   int
	Scheme string // "http", "https", "socks5"
}

// IsLoopback reports whether the candidate points to the local machine.
func (c OSProxyCandidate) IsLoopback() bool {
	return isLoopbackProxyHost(c.Host)
}

func isLoopbackProxyHost(host string) bool {
	h := strings.TrimSpace(strings.Trim(host, "[]"))
	if h == "" {
		return true
	}
	if strings.EqualFold(h, "localhost") || h == "127.0.0.1" || h == "::1" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

func normalizeOSProxyHost(raw string, defaultLoopback bool) string {
	h := strings.TrimSpace(raw)
	if h == "" {
		if defaultLoopback {
			return "127.0.0.1"
		}
		return ""
	}
	lower := strings.ToLower(h)
	for _, pfx := range []string{"http://", "https://", "socks5h://", "socks5://", "socks4a://", "socks4://", "socks://"} {
		if strings.HasPrefix(lower, pfx) {
			h = h[len(pfx):]
			break
		}
	}
	if slash := strings.IndexByte(h, '/'); slash >= 0 {
		h = h[:slash]
	}
	h = strings.TrimSpace(strings.Trim(h, "[]"))
	if h == "" {
		if defaultLoopback {
			return "127.0.0.1"
		}
		return ""
	}
	if h == "0.0.0.0" || h == "::" {
		return "127.0.0.1"
	}
	return h
}

func validOSProxyPort(port int) bool {
	return port > 0 && port <= 65535 && !core.IsGuardRelayPort(port)
}

func dedupeOSProxyCandidates(groups ...[]OSProxyCandidate) []OSProxyCandidate {
	var out []OSProxyCandidate
	seen := make(map[string]bool)
	for _, grp := range groups {
		for _, c := range grp {
			if c.Host == "" || !validOSProxyPort(c.Port) {
				continue
			}
			key := strings.ToLower(c.Host) + "|" + strconv.Itoa(c.Port)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, c)
		}
	}
	return out
}

func firstLoopbackProxyPort(candidates []OSProxyCandidate) int {
	for _, c := range candidates {
		if validOSProxyPort(c.Port) && c.IsLoopback() {
			return c.Port
		}
	}
	return 0
}

func isScutilKeyIdent(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

// parseScutilProxyDict parses top-level (depth == 1) key/value pairs and the top-level
// ExceptionsList array from `scutil --proxy`, ignoring nested `__SCOPED__` interface blocks
// and safely preserving single- or multi-line inline ProxyAutoConfigJavaScript values.
func parseScutilProxyDict(scutilOut string) (values map[string]string, exceptions []string) {
	values = make(map[string]string)
	depth := 0
	seenRoot := false
	list := ""
	inPACJS := false
	jsBraceDepth := 0
	var pacJSBuf strings.Builder

	for rawLine := range strings.Lines(scutilOut) {
		lineNoEOL := strings.TrimRight(rawLine, "\r\n")
		trimmed := strings.TrimSpace(lineNoEOL)

		if inPACJS {
			if jsBraceDepth <= 0 {
				if lineNoEOL == "}" {
					values["ProxyAutoConfigJavaScript"] = pacJSBuf.String()
					inPACJS = false
				} else if k, _, ok := strings.Cut(trimmed, " :"); ok && isScutilKeyIdent(strings.TrimSpace(k)) {
					values["ProxyAutoConfigJavaScript"] = pacJSBuf.String()
					inPACJS = false
				}
			}
			if inPACJS {
				pacJSBuf.WriteByte('\n')
				pacJSBuf.WriteString(lineNoEOL)
				jsBraceDepth += strings.Count(lineNoEOL, "{") - strings.Count(lineNoEOL, "}")
				continue
			}
		}

		if trimmed == "" {
			continue
		}
		if trimmed == "}" {
			if depth > 0 {
				depth--
			}
			if depth < 2 {
				list = ""
			}
			continue
		}

		key, value, hasColon := strings.Cut(trimmed, " :")
		key = strings.TrimSpace(key)
		value = strings.TrimSpace(value)
		if !hasColon {
			if k2, v2, ok2 := strings.Cut(trimmed, ":"); ok2 && !strings.HasSuffix(trimmed, "{") {
				key = strings.TrimSpace(k2)
				value = strings.TrimSpace(v2)
				hasColon = true
			}
		}

		if (depth == 1 || (!seenRoot && depth == 0)) && hasColon && key == "ProxyAutoConfigJavaScript" {
			pacJSBuf.Reset()
			pacJSBuf.WriteString(value)
			jsBraceDepth = strings.Count(value, "{") - strings.Count(value, "}")
			inPACJS = true
			values["ProxyAutoConfigJavaScript"] = value
			continue
		}
		if strings.HasSuffix(trimmed, "{") {
			depth++
			seenRoot = true
			if depth == 2 {
				list = key
			}
			continue
		}
		if depth == 1 || (!seenRoot && depth == 0) {
			if hasColon && key != "" {
				values[key] = value
			}
		} else if depth == 2 && list == "ExceptionsList" && hasColon {
			exceptions = append(exceptions, value)
		}
	}
	if inPACJS {
		values["ProxyAutoConfigJavaScript"] = pacJSBuf.String()
	}
	return values, exceptions
}

// darwinProxiesCoverHTTPS reports whether, by the output of `scutil --proxy`, programs that heed the
// system's settings reach https sites through a proxy. One for http alone does not count.
func darwinProxiesCoverHTTPS(scutilOut string) bool {
	values, _ := parseScutilProxyDict(scutilOut)
	return values["HTTPSEnable"] == "1" ||
		values["SOCKSEnable"] == "1" ||
		values["ProxyAutoConfigEnable"] == "1"
}

// parseDarwinScutilProxies parses `scutil --proxy` output into ordered proxy candidates.
// HTTP/HTTPS entries are ordered before SOCKS5, real non-loopback hosts are preserved,
// nested `__SCOPED__` interface blocks are ignored, and Furci's own guard relay port range is excluded.
func parseDarwinScutilProxies(scutilOut string) []OSProxyCandidate {
	values, _ := parseScutilProxyDict(scutilOut)
	httpEn := values["HTTPEnable"] == "1"
	httpHost := values["HTTPProxy"]
	httpPort, _ := strconv.Atoi(values["HTTPPort"])
	httpsEn := values["HTTPSEnable"] == "1"
	httpsHost := values["HTTPSProxy"]
	httpsPort, _ := strconv.Atoi(values["HTTPSPort"])
	socksEn := values["SOCKSEnable"] == "1"
	socksHost := values["SOCKSProxy"]
	socksPort, _ := strconv.Atoi(values["SOCKSPort"])

	var httpList, httpsList, socksList []OSProxyCandidate
	if httpEn && validOSProxyPort(httpPort) {
		httpList = append(httpList, OSProxyCandidate{
			Host:   normalizeOSProxyHost(httpHost, true),
			Port:   httpPort,
			Scheme: "http",
		})
	}
	if httpsEn && validOSProxyPort(httpsPort) {
		httpsList = append(httpsList, OSProxyCandidate{
			Host:   normalizeOSProxyHost(httpsHost, true),
			Port:   httpsPort,
			Scheme: "https",
		})
	}
	if socksEn && validOSProxyPort(socksPort) {
		socksList = append(socksList, OSProxyCandidate{
			Host:   normalizeOSProxyHost(socksHost, true),
			Port:   socksPort,
			Scheme: "socks5",
		})
	}
	return dedupeOSProxyCandidates(httpList, httpsList, socksList)
}

// parseWindowsProxyServer parses WinINet's ProxyServer registry string into ordered proxy
// candidates. Supports both plain endpoints (`host:port`, `http://...`, `socks5://...`)
// and multi-protocol strings (`socks=127.0.0.1:10808;http=127.0.0.1:10809;https=...`),
// always ordering http/https before socks5 and preserving real non-loopback hosts.
func parseWindowsProxyServer(proxyServer string) []OSProxyCandidate {
	var httpList, httpsList, socksList []OSProxyCandidate

	rawSegs := strings.FieldsFunc(proxyServer, func(r rune) bool {
		return r == ';' || r == ' ' || r == '\t' || r == '\r' || r == '\n'
	})
	for _, rawSeg := range rawSegs {
		seg := strings.TrimSpace(rawSeg)
		if seg == "" {
			continue
		}

		scheme := ""
		val := seg
		if eq := strings.IndexByte(seg, '='); eq > 0 {
			key := strings.ToLower(strings.TrimSpace(seg[:eq]))
			switch key {
			case "http":
				scheme = "http"
				val = strings.TrimSpace(seg[eq+1:])
			case "https":
				scheme = "https"
				val = strings.TrimSpace(seg[eq+1:])
			case "socks", "socks5", "socks5h", "socks4", "socks4a":
				scheme = "socks5"
				val = strings.TrimSpace(seg[eq+1:])
			case "ftp", "gopher":
				// Ignore ftp= / gopher= non-HTTP/SOCKS protocol entries.
				continue
			}
			// Do not split on '=' for non-scheme prefixes (e.g. passwords containing '=').
		}

		lowerVal := strings.ToLower(val)
		switch {
		case strings.HasPrefix(lowerVal, "http://"):
			val = val[len("http://"):]
			if scheme == "" {
				scheme = "http"
			}
		case strings.HasPrefix(lowerVal, "https://"):
			val = val[len("https://"):]
			if scheme == "" {
				scheme = "https"
			}
		case strings.HasPrefix(lowerVal, "socks5h://"):
			val = val[len("socks5h://"):]
			if scheme == "" {
				scheme = "socks5"
			}
		case strings.HasPrefix(lowerVal, "socks5://"):
			val = val[len("socks5://"):]
			if scheme == "" {
				scheme = "socks5"
			}
		case strings.HasPrefix(lowerVal, "socks4a://"):
			val = val[len("socks4a://"):]
			if scheme == "" {
				scheme = "socks5"
			}
		case strings.HasPrefix(lowerVal, "socks4://"):
			val = val[len("socks4://"):]
			if scheme == "" {
				scheme = "socks5"
			}
		case strings.HasPrefix(lowerVal, "socks://"):
			val = val[len("socks://"):]
			if scheme == "" {
				scheme = "socks5"
			}
		}

		if slash := strings.IndexByte(val, '/'); slash >= 0 {
			val = val[:slash]
		}
		if at := strings.LastIndexByte(val, '@'); at >= 0 {
			val = val[at+1:]
		}
		val = strings.TrimSpace(val)
		if val == "" {
			continue
		}

		host, portStr, err := net.SplitHostPort(val)
		if err != nil {
			continue
		}
		port, err := strconv.Atoi(strings.TrimSpace(portStr))
		if err != nil || !validOSProxyPort(port) {
			continue
		}
		host = normalizeOSProxyHost(host, false)
		if host == "" || strings.Contains(host, "=") {
			continue
		}
		if scheme == "" {
			scheme = "http"
		}

		cand := OSProxyCandidate{
			Host:   host,
			Port:   port,
			Scheme: scheme,
		}
		switch scheme {
		case "http":
			httpList = append(httpList, cand)
		case "https":
			httpsList = append(httpsList, cand)
		case "socks5":
			socksList = append(socksList, cand)
		}
	}

	return dedupeOSProxyCandidates(httpList, httpsList, socksList)
}

type proxyAppRule struct {
	displayName string
	tier        int // 1 = GUI/client app, 2 = underlying proxy core
	match       func(norm string) bool
}

var proxyAppRules = []proxyAppRule{
	{
		displayName: "Shadowrocket",
		tier:        1,
		match: func(s string) bool {
			return strings.HasPrefix(s, "shadowrocket")
		},
	},
	{
		displayName: "Clash Verge",
		tier:        1,
		match: func(s string) bool {
			return strings.Contains(s, "clash-verge") ||
				strings.Contains(s, "clash verge") ||
				strings.Contains(s, "clashverge") ||
				strings.HasPrefix(s, "verge-mihomo") ||
				strings.HasPrefix(s, "verge-service")
		},
	},
	{
		displayName: "FlClash",
		tier:        1,
		match: func(s string) bool {
			return strings.HasPrefix(s, "flclash")
		},
	},
	{
		displayName: "ClashX",
		tier:        1,
		match: func(s string) bool {
			return strings.HasPrefix(s, "clashx")
		},
	},
	{
		displayName: "Stash",
		tier:        1,
		match: func(s string) bool {
			return s == "stash" || strings.HasPrefix(s, "stash-") || strings.HasPrefix(s, "stash ") || strings.HasPrefix(s, "stashhelper")
		},
	},
	{
		displayName: "Surge",
		tier:        1,
		match: func(s string) bool {
			return s == "surge" || strings.HasPrefix(s, "surge ") || strings.HasPrefix(s, "surge-") || strings.HasPrefix(s, "surgehelper")
		},
	},
	{
		displayName: "v2rayN",
		tier:        1,
		match: func(s string) bool {
			return strings.HasPrefix(s, "v2rayn")
		},
	},
	{
		displayName: "Hiddify",
		tier:        1,
		match: func(s string) bool {
			return strings.HasPrefix(s, "hiddify")
		},
	},
	{
		displayName: "NekoBox",
		tier:        1,
		match: func(s string) bool {
			return strings.HasPrefix(s, "nekobox")
		},
	},
	{
		displayName: "NekoRay",
		tier:        1,
		match: func(s string) bool {
			return strings.HasPrefix(s, "nekoray")
		},
	},
	{
		displayName: "V2Box",
		tier:        1,
		match: func(s string) bool {
			return strings.HasPrefix(s, "v2box")
		},
	},
	{
		displayName: "ShadowsocksX-NG",
		tier:        1,
		match: func(s string) bool {
			return strings.HasPrefix(s, "shadowsocksx") || s == "ss-local"
		},
	},
	{
		displayName: "Mihomo",
		tier:        1,
		match: func(s string) bool {
			return strings.Contains(s, "mihomo-party") || strings.Contains(s, "mihomo party") || strings.Contains(s, "clash-party")
		},
	},
	{
		displayName: "Mihomo",
		tier:        2,
		match: func(s string) bool {
			return strings.HasPrefix(s, "mihomo") ||
				strings.HasPrefix(s, "clash-meta") ||
				strings.HasPrefix(s, "clash.meta") ||
				strings.HasPrefix(s, "clashmeta") ||
				s == "clash" ||
				strings.HasPrefix(s, "clash-") ||
				strings.HasPrefix(s, "clash ")
		},
	},
	{
		displayName: "Sing-box",
		tier:        2,
		match: func(s string) bool {
			return strings.HasPrefix(s, "sing-box") || strings.HasPrefix(s, "singbox") || s == "sfm"
		},
	},
}

var proxyPortAppPrefs = map[int][]string{
	6152:  {"Surge"},
	6153:  {"Surge"},
	7897:  {"Clash Verge", "Mihomo"},
	7898:  {"Clash Verge", "Mihomo"},
	10808: {"v2rayN"},
	10809: {"v2rayN"},
	10810: {"v2rayN"},
	12334: {"Hiddify"},
	2080:  {"NekoBox", "NekoRay", "Sing-box"},
	2081:  {"NekoBox", "NekoRay", "Sing-box"},
	1086:  {"ShadowsocksX-NG"},
	1087:  {"ShadowsocksX-NG"},
	1082:  {"Shadowrocket"},
	7890:  {"Shadowrocket", "Clash Verge", "FlClash", "Stash", "ClashX", "Mihomo"},
	7891:  {"Shadowrocket", "Clash Verge", "FlClash", "Stash", "ClashX", "Mihomo"},
	7892:  {"Shadowrocket", "Clash Verge", "FlClash", "Stash", "ClashX", "Mihomo"},
}

func normalizeProcessName(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Handle both Unix and Windows path separators regardless of host OS.
	if idx := strings.LastIndexAny(s, `/\`); idx >= 0 {
		s = s[idx+1:]
	}
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(s, ".exe")
	s = strings.TrimSuffix(s, ".app")
	return strings.TrimSpace(s)
}

// matchProxyAppNameFromProcessNames maps running OS process names to a clean human-readable
// proxy client display name (e.g. "Shadowrocket", "Clash Verge", "Mihomo", "FlClash",
// "Surge", "v2rayN", "Sing-box", "Hiddify"). GUI wrappers take precedence over child core
// binaries, and port acts as a tie-breaker when multiple clients are running simultaneously.
func matchProxyAppNameFromProcessNames(procNames []string, port int) string {
	guiFound := make(map[string]bool)
	coreFound := make(map[string]bool)

	for _, raw := range procNames {
		norm := normalizeProcessName(raw)
		if norm == "" {
			continue
		}
		for _, rule := range proxyAppRules {
			if rule.match(norm) {
				if rule.tier == 1 {
					guiFound[rule.displayName] = true
				} else {
					coreFound[rule.displayName] = true
				}
				break
			}
		}
	}

	active := guiFound
	if len(active) == 0 {
		active = coreFound
	}
	if len(active) == 0 {
		return ""
	}

	if len(active) > 1 && port > 0 {
		if prefs, ok := proxyPortAppPrefs[port]; ok {
			for _, p := range prefs {
				if active[p] {
					return p
				}
			}
		}
	}

	// Deterministic priority order matching proxyAppRules.
	for _, rule := range proxyAppRules {
		if active[rule.displayName] {
			return rule.displayName
		}
	}
	return ""
}

// isRelevantDarwinRouteEvent filters macOS `route -n monitor` lines (or complete message
// blocks) so only meaningful route or interface state changes wake the watchdog,
// dropping noisy ARP/LLINFO, RTM_MISS, mDNS, multicast, and link-local events.
// Note: macOS default routes on TUN (`CLONING`) and `en0` (`PRCLONING`) legitimately
// carry cloning flags, so cloning flags must NEVER be filtered out.
func isRelevantDarwinRouteEvent(line string) bool {
	s := strings.TrimSpace(line)
	if s == "" {
		return false
	}
	lower := strings.ToLower(s)

	// Drop noisy / non-routing event types and ARP/neighbor/multicast lines.
	for _, noise := range []string{
		"rtm_miss",
		"rtm_losing",
		"rtm_redirect",
		"rtm_get",
		"rtm_resolve",
		"rtm_oldadd",
		"rtm_olddel",
		"rtm_newmaddr",
		"rtm_delmaddr",
		"llinfo",
		"wascloned",
		"ff01:",
		"ff02:",
		"ff05:",
		"255.255.255.255",
	} {
		if strings.Contains(lower, noise) {
			return false
		}
	}
	for _, ipPrefix := range []string{"224.0.0.", "239.", "169.254."} {
		if hasBoundedIPPrefix(lower, ipPrefix) {
			return false
		}
	}
	if hasAlphaNumToken(lower, "arp") {
		return false
	}

	isIfInfo := strings.Contains(lower, "rtm_ifinfo")
	isRouteChange := strings.Contains(lower, "rtm_add") ||
		strings.Contains(lower, "rtm_delete") ||
		strings.Contains(lower, "rtm_change")
	isAddrChange := strings.Contains(lower, "rtm_newaddr") ||
		strings.Contains(lower, "rtm_deladdr")

	if !isIfInfo && !isRouteChange && !isAddrChange {
		return false
	}

	hasDefaultTarget := hasDarwinDefaultRouteTarget(lower)
	// Drop IPv6 link-local address churn (e.g. RTM_NEWADDR fe80::1%en0), but never
	// drop default routes whose IPv6 next-hop gateway happens to be link-local fe80::.
	if strings.Contains(lower, "fe80:") && !(isRouteChange && hasDefaultTarget) {
		return false
	}

	if isIfInfo {
		if hasAlphaNumToken(lower, "loopback") || hasAlphaNumToken(lower, "lo0") {
			return false
		}
		return hasAlphaNumToken(lower, "up") ||
			hasAlphaNumToken(lower, "down") ||
			strings.Contains(lower, "iface status change") ||
			hasRelevantDarwinIfaceToken(lower)
	}

	return hasDefaultTarget || hasRelevantDarwinIfaceToken(lower)
}

func hasBoundedIPPrefix(lower, prefix string) bool {
	search := lower
	for {
		idx := strings.Index(search, prefix)
		if idx < 0 {
			return false
		}
		if idx == 0 {
			return true
		}
		prev := search[idx-1]
		if !((prev >= '0' && prev <= '9') || prev == '.') {
			return true
		}
		search = search[idx+len(prefix):]
	}
}

func hasDarwinDefaultRouteTarget(lower string) bool {
	if hasAlphaNumToken(lower, "default") {
		return true
	}
	for _, field := range strings.Fields(lower) {
		trimmed := strings.Trim(field, ",;()<>")
		if trimmed == "0.0.0.0" || strings.HasPrefix(trimmed, "0.0.0.0/") ||
			trimmed == "::" || strings.HasPrefix(trimmed, "::/") {
			return true
		}
	}
	return false
}

func splitAlphaNumTokens(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'))
	})
}

func hasAlphaNumToken(lower, target string) bool {
	for _, tok := range splitAlphaNumTokens(lower) {
		if tok == target {
			return true
		}
	}
	return false
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func hasRelevantDarwinIfaceToken(lower string) bool {
	for _, tok := range splitAlphaNumTokens(lower) {
		switch {
		case tok == "utun" || (strings.HasPrefix(tok, "utun") && isAllDigits(tok[len("utun"):])):
			return true
		case strings.HasPrefix(tok, "en") && isAllDigits(tok[len("en"):]):
			return true
		case tok == "ipsec" || (strings.HasPrefix(tok, "ipsec") && isAllDigits(tok[len("ipsec"):])):
			return true
		case tok == "ppp" || (strings.HasPrefix(tok, "ppp") && isAllDigits(tok[len("ppp"):])):
			return true
		case tok == "bridge" || (strings.HasPrefix(tok, "bridge") && isAllDigits(tok[len("bridge"):])):
			return true
		}
	}
	return false
}

// isDarwinNonProxyVPNIface reports whether a macOS default-route virtual interface is
// an obvious non-proxy VPN (WireGuard / Tailscale / CGNAT-only 100.64.0.0/10 utun)
// rather than a local proxy TUN (Shadowrocket / Clash / Mihomo / Surge / Sing-box).
func isDarwinNonProxyVPNIface(iface string, addrs []net.IP) bool {
	lower := strings.ToLower(strings.TrimSpace(iface))
	if lower == "" {
		return false
	}
	if strings.HasPrefix(lower, "tailscale") || strings.HasPrefix(lower, "wg") {
		return true
	}
	if !strings.HasPrefix(lower, "utun") || len(addrs) == 0 {
		return false
	}

	hasCGNAT := false
	hasProxyTunRange := false
	hasOtherV4 := false
	for _, ip := range addrs {
		if ip == nil {
			continue
		}
		if v4 := ip.To4(); v4 != nil {
			// Tailscale / CGNAT: 100.64.0.0/10 (100.64.0.0 - 100.127.255.255)
			if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
				hasCGNAT = true
				continue
			}
			// Common proxy TUN IPv4 ranges (198.18.0.0/15 Fake-IP/TUN, 172.18/19, 10.x)
			if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
				hasProxyTunRange = true
				continue
			}
			hasOtherV4 = true
			continue
		}
		// Tailscale IPv6 ULA prefix: fd7a:115c:a1e0::/48
		if v6 := ip.To16(); v6 != nil &&
			v6[0] == 0xfd && v6[1] == 0x7a &&
			v6[2] == 0x11 && v6[3] == 0x5c &&
			v6[4] == 0xa1 && v6[5] == 0xe0 {
			return true
		}
	}
	return hasCGNAT && !hasProxyTunRange && !hasOtherV4
}

// looksLikeWindowsTun reports whether a Windows adapter FriendlyName + Description
// belongs to a local proxy TUN (Clash/Mihomo/FlClash/Hiddify/v2rayN/NekoRay/Sing-box/Surge),
// while excluding Windows system tunnels, hypervisor vNICs, and non-proxy VPNs.
func looksLikeWindowsTun(name, desc string) bool {
	s := strings.ToLower(strings.TrimSpace(name + " " + desc))
	if s == "" {
		return false
	}
	for _, excluded := range []string{
		"teredo",
		"isatap",
		"6to4",
		"ip-https",
		"loopback",
		"pseudo-interface",
		"tailscale",
		"wireguard",
		"cloudflarewarp",
		"cloudflare warp",
		"openvpn",
		"zerotier",
		"nordlynx",
		"mullvad",
		"anyconnect",
		"globalprotect",
		"fortinet",
		"vethernet",
		"hyper-v",
		"vmware",
		"virtualbox",
	} {
		if strings.Contains(s, excluded) {
			return false
		}
	}
	for _, kw := range []string{
		"flclash",
		"hiddify",
		"v2rayn",
		"nekoray",
		"nekobox",
		"sing-box",
		"singbox",
		"sing-tun",
		"mihomo",
		"clash",
		"shadowrocket",
		"stash",
		"surge",
		"wintun",
		"utun",
	} {
		if strings.Contains(s, kw) {
			return true
		}
	}
	for _, tok := range splitAlphaNumTokens(s) {
		if tok == "meta" || tok == "tun" || (strings.HasPrefix(tok, "tun") && isAllDigits(tok[len("tun"):])) {
			return true
		}
	}
	return false
}

// resolveLoopbackCLIProto returns the proxy protocol to inject into CLI env vars:
// Furci's own loopback gateway always speaks HTTP CONNECT (zero probe overhead),
// while direct local proxy ports probe once so pure SOCKS5 ports get socks5h://.
func resolveLoopbackCLIProto(proxyPort int) core.ProxyProtocol {
	if proxyPort <= 0 || core.IsGuardRelayPort(proxyPort) {
		return core.ProtoHTTP
	}
	proto := core.DetectProxyProtocol(proxyPort)
	if proto == core.ProtoSOCKS5 {
		return core.ProtoSOCKS5
	}
	return core.ProtoHTTP
}
