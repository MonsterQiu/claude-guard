package platform

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// scutilProxies is what `scutil --proxy` prints for these settings on macOS 15, with the entries of
// one network interface as older versions add them.
func scutilProxies(settings ...string) string {
	return "<dictionary> {\n  ExceptionsList : <array> {\n    0 : *.local\n    1 : 169.254/16\n  }\n  FTPPassive : 1\n  " +
		strings.Join(settings, "\n  ") +
		"\n  __SCOPED__ : <dictionary> {\n    en0 : <dictionary> {\n      HTTPSEnable : 1\n      HTTPSPort : 9\n      HTTPSProxy : 192.0.2.9\n    }\n  }\n}\n"
}

// ways links routes: macOS takes the next one if a proxy refuses.
func ways(routes ...duetRoute) duetRoute {
	for i := len(routes) - 1; i > 0; i-- {
		routes[i-1].Next = &routes[i]
	}
	return routes[0]
}

// The way to an https site is the one macOS took when each of these settings was tried out on it.
func TestDuetRouteFollowsMacOS(t *testing.T) {
	const (
		http   = "HTTPEnable : 1\n  HTTPPort : 7890\n  HTTPProxy : 127.0.0.1"
		https  = "HTTPSEnable : 1\n  HTTPSPort : 7891\n  HTTPSProxy : 127.0.0.1"
		socks  = "SOCKSEnable : 1\n  SOCKSPort : 7892\n  SOCKSProxy : 127.0.0.1"
		closed = "HTTPSEnable : 1\n  HTTPSPort : 9999\n  HTTPSProxy : 127.0.0.1"
		pac    = "ProxyAutoConfigEnable : 1\n  ProxyAutoConfigURLString : http://127.0.0.1:33331/commands/pac?t=1"
	)
	on := func(scheme string, port int) OSProxyCandidate {
		return OSProxyCandidate{Host: "127.0.0.1", Port: port, Scheme: scheme}
	}
	direct, dead := OSProxyCandidate{}, on("https", 9999)
	both := func(hops ...OSProxyCandidate) [][]OSProxyCandidate { return [][]OSProxyCandidate{hops, hops} }
	excepting := func(hosts string, settings ...string) string {
		return strings.Replace(scutilProxies(settings...), "0 : *.local", "0 : "+hosts, 1)
	}
	fixed := func(p OSProxyCandidate) duetRoute { return duetRoute{Kind: duetRouteProxy, Proxy: p} }
	named := func(p OSProxyCandidate) duetRoute { return duetRoute{Kind: duetRouteProxy, Proxy: p, PAC: true} }
	pacDirect := duetRoute{Kind: duetRouteDirect, Cause: duetPACDirect, Host: "claude.ai"}
	excepted := duetRoute{Kind: duetRouteDirect, Cause: duetHostExcepted, Host: "claude.ai"}
	for name, tc := range map[string]struct {
		settings string
		pac      [][]OSProxyCandidate
		want     duetRoute
	}{
		"nothing":                       {scutilProxies(), nil, duetRoute{Kind: duetRouteDirect}},
		"HTTP alone":                    {scutilProxies(http), nil, duetRoute{Kind: duetRouteDirect, Cause: duetHTTPProxyOnly}},
		"HTTPS":                         {scutilProxies(http, https), nil, fixed(on("https", 7891))},
		"SOCKS":                         {scutilProxies(socks), nil, fixed(on("socks5", 7892))},
		"HTTPS before SOCKS":            {scutilProxies(socks, https), nil, ways(fixed(on("https", 7891)), fixed(on("socks5", 7892)))},
		"SOCKS after a closed HTTPS":    {scutilProxies(closed, socks), nil, fixed(on("socks5", 7892))},
		"closed, which is never direct": {scutilProxies(closed), nil, duetRoute{Kind: duetRouteNone, Proxy: dead}},
		"switched off":                  {scutilProxies(strings.Replace(https, "Enable : 1", "Enable : 0", 1)), nil, duetRoute{Kind: duetRouteDirect}},

		"PAC with a proxy":              {scutilProxies(pac), both(on("https", 7893), direct), ways(named(on("https", 7893)), pacDirect)},
		"PAC with a proxy alone":        {scutilProxies(pac), both(on("https", 7893)), ways(named(on("https", 7893)), pacDirect)},
		"PAC with SOCKS":                {scutilProxies(pac), both(on("socks5", 7893)), ways(named(on("socks5", 7893)), pacDirect)},
		"PAC, second proxy":             {scutilProxies(pac), both(dead, on("https", 7893)), ways(named(on("https", 7893)), pacDirect)},
		"PAC says direct":               {scutilProxies(pac), both(direct, on("https", 7893)), pacDirect},
		"PAC, closed, then direct":      {scutilProxies(pac), both(dead, direct), pacDirect},
		"PAC, closed, and nothing else": {scutilProxies(pac), both(dead), pacDirect},
		"PAC of no use":                 {scutilProxies(pac), nil, pacDirect},
		"PAC of no use, and HTTPS":      {scutilProxies(pac, https), nil, fixed(on("https", 7891))},
		"PAC closed, and HTTPS":         {scutilProxies(pac, https), both(dead), fixed(on("https", 7891))},
		"PAC before HTTPS":              {scutilProxies(pac, https), both(on("https", 7893)), ways(named(on("https", 7893)), fixed(on("https", 7891)))},
		"PAC with direct before HTTPS":  {scutilProxies(pac, https), both(on("https", 7893), direct), ways(named(on("https", 7893)), pacDirect)},
		"PAC direct for the API alone":  {scutilProxies(pac), [][]OSProxyCandidate{{on("https", 7893)}, {direct}}, duetRoute{Kind: duetRouteDirect, Cause: duetPACDirect, Host: "api.anthropic.com"}},

		"claude.ai excepted":            {excepting("claude.ai", https), nil, excepted},
		"claude.ai FQDN trailing dot":   {excepting("claude.ai.", https), nil, excepted},
		"trailing wildcard claude.*":    {excepting("claude.*", https), nil, excepted},
		"middle+trailing *.anthropic.*": {excepting("*.anthropic.*", https), nil, duetRoute{Kind: duetRouteDirect, Cause: duetHostExcepted, Host: "api.anthropic.com"}},
		"trailing api.anthropic.*":      {excepting("api.anthropic.*", https), nil, duetRoute{Kind: duetRouteDirect, Cause: duetHostExcepted, Host: "api.anthropic.com"}},
		"all of .ai excepted":           {excepting("*.ai", https), nil, excepted},
		"the API excepted":              {excepting("*.anthropic.com", https), nil, duetRoute{Kind: duetRouteDirect, Cause: duetHostExcepted, Host: "api.anthropic.com"}},
		"excepted from a PAC file, too": {excepting("claude.ai", pac), both(on("https", 7893)), excepted},
		"subdomains excepted":           {excepting("*.claude.ai", https), nil, fixed(on("https", 7891))},
		"subdomains, written otherwise": {excepting(".claude.ai", https), nil, fixed(on("https", 7891))},
		"no such patterns: ai":          {excepting("ai", https), nil, fixed(on("https", 7891))},
		"no such patterns: *claude*":    {excepting("*claude*", https), nil, fixed(on("https", 7891))},
		"no such patterns: *":           {excepting("*", https), nil, fixed(on("https", 7891))},
	} {
		s := parseDarwinProxySettings(tc.settings)
		got := s.route(tc.pac, func(p OSProxyCandidate) bool { return p.Port != 9999 })
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %+v, then %+v, want %+v, then %+v", name, got, got.Next, tc.want, tc.want.Next)
		}
		if got.fallsBack() != (strings.HasPrefix(name, "PAC") && !strings.Contains(name, "and HTTPS") && name != "PAC before HTTPS" || got.Kind == duetRouteDirect) {
			t.Errorf("%s: falls back is %v", name, got.fallsBack())
		}
	}

	s := parseDarwinProxySettings(scutilProxies(pac))
	if !s.pac || s.pacURL != "http://127.0.0.1:33331/commands/pac?t=1" || !slices.Equal(s.exceptions, []string{"*.local", "169.254/16"}) {
		t.Errorf("settings: %+v", s)
	}
	// Whoever wants Duet to share Furci's exit sets Furci's own gateway, which counts, too.
	own := parseDarwinProxySettings(scutilProxies("HTTPSEnable : 1\n  HTTPSPort : 17890\n  HTTPSProxy : 127.0.0.1"))
	if len(own.fixed) != 1 || own.fixed[0].Port != 17890 {
		t.Errorf("Furci's gateway: %+v", own)
	}

	// P1-7: route() preserves api.anthropic.com differing proxy or direct fallback on Alt.
	sPAC := parseDarwinProxySettings(scutilProxies(pac, https))
	rDiff := sPAC.route([][]OSProxyCandidate{{on("https", 7893)}, {on("https", 7894), direct}}, func(p OSProxyCandidate) bool { return p.Port != 9999 })
	if rDiff.Proxy.Port != 7893 || rDiff.Alt == nil || rDiff.Alt.Proxy.Port != 7894 || !rDiff.fallsBack() {
		t.Errorf("expected Alt route with fallback for api.anthropic.com, got %+v (alt=%+v)", rDiff, rDiff.Alt)
	}
	rFallback := sPAC.route([][]OSProxyCandidate{{on("https", 7893)}, {on("https", 7893), direct}}, func(p OSProxyCandidate) bool { return p.Port != 9999 })
	if !rFallback.fallsBack() || rFallback.Proxy.Port != 7893 {
		t.Errorf("expected direct fallback preserved when api.anthropic.com falls back, got %+v", rFallback)
	}

	// Inline ProxyAutoConfigJavaScript parsed cleanly without corrupting brace depth.
	inlineOut := scutilProxies(
		"ProxyAutoConfigEnable : 1",
		"ProxyAutoConfigJavaScript : function FindProxyForURL(url, host) {\n    return 'PROXY 127.0.0.1:7893';\n  }",
		https,
	)
	sInline := parseDarwinProxySettings(inlineOut)
	if !sInline.pac || !strings.Contains(sInline.pacJS, "PROXY 127.0.0.1:7893") || len(sInline.fixed) != 1 || sInline.fixed[0].Port != 7891 {
		t.Errorf("inline PAC JS parse mismatch: %+v", sInline)
	}
}

func TestParsePACAnswers(t *testing.T) {
	// As printed on macOS 15.
	out := `[[{"kCFProxyHostNameKey":"127.0.0.1","kCFProxyPortNumberKey":17001,"kCFProxyTypeKey":"kCFProxyTypeHTTPS"},` +
		`{"kCFProxyTypeKey":"kCFProxyTypeSOCKS","kCFProxyPortNumberKey":17003,"kCFStreamPropertySOCKSVersion":"kCFStreamSocketSOCKSVersion5","kCFProxyHostNameKey":"localhost"},` +
		`{"kCFProxyTypeKey":"kCFProxyTypeNone"}],null,[],[{"kCFProxyTypeKey":"kCFProxyTypeFTP","kCFProxyHostNameKey":"192.0.2.1","kCFProxyPortNumberKey":21}]]`
	got, err := parsePACAnswers([]byte(out))
	want := [][]OSProxyCandidate{{{"127.0.0.1", 17001, "https"}, {"localhost", 17003, "socks5"}, {}}, nil, nil, nil}
	if err != nil || !slices.EqualFunc(got, want, slices.Equal) {
		t.Fatalf("%+v %v, want %+v", got, err, want)
	}
	if _, err := parsePACAnswers([]byte("execution error")); err == nil {
		t.Fatal("no JSON, and no error")
	}
}

func TestFetchPAC(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1") // macOS asks no proxy for the file, so Furci must not, either
	answer := map[string]string{"/ok": "function FindProxyForURL() {}", "/latin1": "// caf\xe9", "/big": strings.Repeat("x", 5<<20)}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if text, ok := answer[r.URL.Path]; ok {
			_, _ = w.Write([]byte(text))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	for path, want := range map[string]string{"/ok": answer["/ok"], "/latin1": "// café", "/big": "", "/none": ""} {
		if got, err := fetchPAC(t.Context(), srv.URL+path); string(got) != want || (err == nil) != (want != "") {
			t.Errorf("%s: %q %v", path, got[:min(len(got), 40)], err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	pacFile := filepath.Join(t.TempDir(), "local.pac")
	const pacBody = "function FindProxyForURL(url, host) { return 'PROXY 127.0.0.1:7890'; }"
	if err := os.WriteFile(pacFile, []byte(pacBody), 0o600); err != nil {
		t.Fatal(err)
	}
	pacSlash := filepath.ToSlash(pacFile)
	if !strings.HasPrefix(pacSlash, "/") {
		pacSlash = "/" + pacSlash
	}
	pacFileURL := "file://" + (&url.URL{Path: pacSlash}).EscapedPath()
	if got, err := fetchPAC(ctx, pacFileURL); err != nil || string(got) != pacBody {
		t.Errorf("local file:// PAC failed: got=%q err=%v", string(got), err)
	}
	if _, err := fetchPAC(ctx, "file:///nonexistent/missing-furci-test.pac"); err == nil {
		t.Error("missing local file PAC should fail")
	}
	if _, err := fetchPAC(ctx, "file://remote.example/proxy.pac"); err == nil {
		t.Error("remote host file:// PAC should be rejected")
	}
}

// What the user reads tells the way Duet goes, and what to do if it is a bad one.
func TestDuetRouteTexts(t *testing.T) {
	local := OSProxyCandidate{Host: "localhost", Port: 7890, Scheme: "https"}
	for _, tc := range []struct {
		route duetRoute
		via   string
	}{
		{duetRoute{Kind: duetRouteProxy, Proxy: local}, "系统代理 :7890 "},
		{duetRoute{Kind: duetRouteProxy, Proxy: OSProxyCandidate{Host: "192.0.2.7", Port: 1080}}, "系统代理 192.0.2.7:1080 "},
		{duetRoute{Kind: duetRouteProxy, Proxy: local, PAC: true}, "自动代理（PAC）:7890 "},
		{duetRoute{Kind: duetRouteTUN}, "虚拟网卡"},
	} {
		if got := tc.route.via(); got != tc.via {
			t.Errorf("%+v: %q, want %q", tc.route, got, tc.via)
		}
	}
	for cause, want := range map[duetDirectCause]string{
		duetNoProxySet:    "当前无系统代理且无虚拟网卡",
		duetHTTPProxyOnly: "没设 HTTPS",
		duetPACDirect:     "PAC）没让 claude.ai 走代理",
		duetHostExcepted:  "忽略名单里有 claude.ai",
	} {
		got := duetRoute{Kind: duetRouteDirect, Cause: cause, Host: "claude.ai"}.problem()
		if !strings.Contains(got, want) || !strings.Contains(got, "真实 IP 直连") || !strings.Contains(got, "虚拟网卡") {
			t.Errorf("cause %d: %q", cause, got)
		}
	}
}
