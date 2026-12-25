package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
	"unicode"

	"furci/internal/core"
)

// The protected browser is a window of an installed Chromium browser with a profile of its own that
// goes online through the gateway. People sign in to Claude there, or use claude.ai, from the same
// address as Claude itself, which their everyday browser does not.

const claudeWebURL = "https://claude.ai"

// DuetWebURL is Claude Duet without its app. In the protected browser it has the same exit as Claude,
// which the app may not have, as that follows the system's proxy. The app needs macOS 26.5 on Apple
// silicon; everyone else has only this.
const DuetWebURL = "https://claude.ai/duet"

// Browser is an installed browser the protected one can be a window of. Firefox and Safari cannot
// be started with a proxy and a profile like this.
type Browser struct {
	ID   string // names its directory in browserDir
	Name string
	Path string // the program, or the .app on macOS; "" if it cannot be used
}

// browserAdapter is what the protected browser needs of an adapter.
type browserAdapter interface {
	// FindBrowser returns the browser to use. If the only ones there cannot be, it has no path, and
	// if there are none, no name either.
	FindBrowser() Browser
	// RunningBrowser returns the process of the browser that uses dataDir, and its command line.
	RunningBrowser(dataDir string) (pid int, cmdline string)
	// StartBrowser starts the browser, or has the one that uses the same directory open the page.
	StartBrowser(b Browser, args []string, effectiveTZ string, localeAlign bool) error
	// QuitBrowser has the browser end as if the user quit it, and reports whether it did. With force
	// it is ended if it does not.
	QuitBrowser(pid int, force bool) bool
}

// knownBrowser says where a browser is found below the directories that programs are installed in,
// and where the policies for it are.
type knownBrowser struct {
	id, name      string
	exe, exeKey   string // on Windows, the key being one below SOFTWARE\Policies
	app, bundleID string // on macOS
}

// knownBrowsers are looked for in this order.
var knownBrowsers = []knownBrowser{
	{"chrome", "Chrome", "Google/Chrome/Application/chrome.exe", `Google\Chrome`, "Google Chrome.app", "com.google.Chrome"},
	{"edge", "Edge", "Microsoft/Edge/Application/msedge.exe", `Microsoft\Edge`, "Microsoft Edge.app", "com.microsoft.Edge"},
	{"brave", "Brave", "BraveSoftware/Brave-Browser/Application/brave.exe", `BraveSoftware\Brave`, "Brave Browser.app", "com.brave.Browser"},
	{"vivaldi", "Vivaldi", "Vivaldi/Application/vivaldi.exe", "Vivaldi", "Vivaldi.app", "com.vivaldi.Vivaldi"},
	{"chromium", "Chromium", "Chromium/Application/chrome.exe", "Chromium", "Chromium.app", "org.chromium.Chromium"},
}

// canonicalBrowserPath resolves symlinks and Windows 8.3 short names along the deepest
// existing prefix of p without creating missing directories, so --user-data-dir matches
// Chromium's canonical Chrome_MessageWindow title and SingletonLock checks.
func canonicalBrowserPath(p string) string {
	if p == "" {
		return ""
	}
	p = filepath.Clean(p)
	if resolved, err := filepath.EvalSymlinks(p); err == nil {
		return resolved
	}
	var tail []string
	cur := p
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return resolved
		}
	}
}

func browserDir() string { return canonicalBrowserPath(filepath.Join(core.HomeDir(), "browser")) }

// dataDir is the browser's --user-data-dir. Each browser has one of its own, as none can read the
// sign-ins of another.
func (b Browser) dataDir() string { return canonicalBrowserPath(filepath.Join(browserDir(), b.ID)) }

// findBrowser returns the first of the knownBrowsers that path finds. One that was opened before goes
// first, as the user is signed in there. One whose proxy is set by a policy is of no use, as that goes
// before the switches: it would go online around the gateway.
func findBrowser(path func(knownBrowser) string, proxyByPolicy func(knownBrowser) bool) Browser {
	var found, unusable Browser
	for _, k := range knownBrowsers {
		b := Browser{ID: k.id, Name: k.name, Path: path(k)}
		if b.Path == "" {
			continue
		}
		if proxyByPolicy(k) {
			unusable = Browser{Name: k.name}
			continue
		}
		if _, err := os.Stat(b.dataDir()); err == nil {
			return b
		}
		if found.Path == "" {
			found = b
		}
	}
	if found.Path == "" {
		return unusable
	}
	return found
}

// installedAt returns what is at place below the first of dirs that has it, or "".
func installedAt(place string, dirs ...string) string {
	for _, dir := range dirs {
		if dir == "" {
			continue
		}
		path := filepath.Join(dir, filepath.FromSlash(place))
		if _, err := os.Stat(path); err == nil {
			return path
		}
	}
	return ""
}

// browserArgs are the switches of the protected browser, all but the page to open. What they do was
// checked against Chromium 158 and 159; see writeBrowserSettings for what has no switch.
func browserArgs(dataDir, proxyURL string, localeAlign bool) []string {
	args := []string{
		"--user-data-dir=" + dataDir,
		"--proxy-server=" + proxyURL,
		desktopProxyBypassFlag, // Claude Code's sign-in ends on http://localhost
		// What desktopWebRTCFlag does in Electron; browsers only know it by this name.
		"--webrtc-ip-handling-policy=disable_non_proxied_udp",
		"--disable-quic",
		// An extension could set another proxy. This also makes the browser end with its last window.
		"--disable-extensions",
		// Without what it would do and send on its own: Edge signs in with the Windows account, others
		// ask to, and "只放行 Claude 域名" would count every other request as a blocked one.
		"--no-first-run",
		"--no-default-browser-check",
		"--allow-browser-signin=false",
		"--disable-sync",
		"--disable-background-networking",
		"--disable-component-update",
		"--disable-domain-reliability",
		"--disable-features=msImplicitSignin,AutofillServerCommunication,NetworkTimeServiceQuerying,OptimizationHints",
		"--install-autogenerated-theme=91,91,214", // Furci's color, to tell the window from the user's own
	}
	if localeAlign {
		args = append(args,
			"--lang=en-US",           // on Windows the browser's own language, which pages can tell
			"--accept-lang=en-US,en", // what it asks websites for
		)
	}
	return args
}

// writeBrowserSettings sets in the profile what has no switch. The browser must not be running: it
// keeps these settings in memory, and writes them as it ends.
func writeBrowserSettings(dataDir string) error {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dataDir, "Local State")
	state := make(map[string]any)
	if data, err := os.ReadFile(path); err == nil {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.UseNumber()
		if dec.Decode(&state) != nil || state == nil {
			state = make(map[string]any) // the browser starts anew with a broken file, too
		}
	}
	set := func(section, key string, value any) {
		m, ok := state[section].(map[string]any)
		if !ok {
			m = make(map[string]any)
			state[section] = m
		}
		m[key] = value
	}
	// Chromium asks DNS over HTTPS servers directly, whatever the proxy, and tries on its own whether
	// the computer's DNS server is one.
	set("dns_over_https", "mode", "off")
	// The setting behind Edge's policy ImplicitSignInEnabled, in case it drops msImplicitSignin.
	set("profiles", "edge_implicit_sign_in_enabled", false)
	data, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return core.WriteFileAtomic(path, data, 0o600)
}

// errNoBrowser is that there is no browser for the protected one to be a window of.
var errNoBrowser = errors.New("没有找到可用的浏览器，请先安装 Chrome 或 Edge")

// OpenBrowser opens link, or claude.ai if it is "", in the protected browser, provided that Claude may
// go online through the exit. It returns the browser's name.
func (c *Controller) OpenBrowser(ctx context.Context, link string) (string, error) {
	cfg := core.LoadConfig()
	if !cfg.Enabled {
		return "", errors.New("请先开启防直连保护，再打开网页版")
	}
	if link == "" {
		link = claudeWebURL
	} else if link = core.ClaudeLink(link); link == "" {
		return "", errors.New("这不是 Claude 网站的链接")
	}
	browsers, b, err := c.usableBrowser()
	if err != nil {
		return "", err
	}
	port, exitInfo, err := c.verifyExit(ctx, cfg, openingBrowser, false)
	if err != nil {
		return "", err
	}
	c.resumeOnGoodExit()
	if err := showInBrowser(browsers, b, port, link, core.ResolveEffectiveTimezone(cfg, exitInfo), cfg.LocaleAlign); err != nil {
		return "", err
	}
	core.AppendEvent("info", "打开受保护的浏览器", fmt.Sprintf("%s · %s (%s)", b.Name, exitInfo.CountryName, exitInfo.DisplayIP()))
	return b.Name, nil
}

func (c *Controller) usableBrowser() (browserAdapter, Browser, error) {
	browsers, ok := c.adapter.(browserAdapter)
	if !ok {
		return nil, Browser{}, errNoBrowser
	}
	b := browsers.FindBrowser()
	switch {
	case b.Path != "":
		return browsers, b, nil
	case b.Name != "":
		return nil, Browser{}, fmt.Errorf("%s 的代理由这台电脑的管理策略指定，Furci 改不了，请换用其他浏览器（Chrome、Edge、Brave）", b.Name)
	}
	return nil, Browser{}, errNoBrowser
}

// browserStartTime is how long to wait for the browser. On a slow disk it takes a while.
var browserStartTime = 20 * time.Second

// showInBrowser opens link in the window of the protected browser, which goes online through the
// gateway on port.
func showInBrowser(browsers browserAdapter, b Browser, port int, link, timezone string, localeAlign bool) error {
	_ = os.MkdirAll(browserDir(), 0o700)
	dataDir, proxyURL := b.dataDir(), core.ProxyURL(port, core.ProtoHTTP)
	args := browserArgs(dataDir, proxyURL, localeAlign)
	pid, cmdline := browsers.RunningBrowser(dataDir)
	if pid > 0 && (cmdline == "" || extractProxyServerArg(cmdline) != proxyURL) {
		// The gateway is on another port than when it was opened, or the browser's command line
		// cannot be verified, so fail closed and restart it cleanly on the active gateway.
		if !browsers.QuitBrowser(pid, false) {
			if cmdline == "" {
				return fmt.Errorf("之前打开的 %s 窗口无法确认代理状态，请先关闭它", b.Name)
			}
			return fmt.Errorf("之前打开的 %s 窗口已经断网，请先关闭它", b.Name)
		}
		pid = 0
		args = append(args, "--restore-last-session")
	}
	if pid == 0 {
		if err := writeBrowserSettings(dataDir); err != nil {
			return fmt.Errorf("无法写入浏览器的设置: %w", err)
		}
	}
	launchArgs := args
	if link != "" {
		launchArgs = append(launchArgs, "--", link)
	}
	// All switches also go to one that is running: it may have ended by now.
	if err := browsers.StartBrowser(b, launchArgs, timezone, localeAlign); err != nil {
		return fmt.Errorf("无法启动 %s: %w", b.Name, err)
	}
	for deadline := time.Now().Add(browserStartTime); ; time.Sleep(100 * time.Millisecond) {
		if pid, _ := browsers.RunningBrowser(dataDir); pid > 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s 没有打开，请再试一次", b.Name)
		}
	}
}

// gatewayPortEnv tells OpenLink the gateway of the Claude Code that runs it. That may be one in the
// process that wraps this Claude, which nobody else knows of.
const gatewayPortEnv = "FURCI_GATEWAY_PORT"

// openLinksHere has the Claude Code that is started next open links with this program, see OpenLink,
// by way of $BROWSER. Its sign-in page would otherwise open in the user's everyday browser, which goes
// online past the gateway. A $BROWSER of the user's own is left alone.
func openLinksHere(port int) {
	name := "furci-core"
	if runtime.GOOS == "windows" {
		name = "furci.exe"
	}
	program := filepath.Join(core.BinDir(), name)
	if _, err := os.Stat(program); err != nil {
		return
	}
	program = filepath.ToSlash(program) // some programs take a backslash in $BROWSER for an escape
	if set := os.Getenv("BROWSER"); set != "" && set != program {
		return
	}
	_ = os.Setenv("BROWSER", program)
	_ = os.Setenv(gatewayPortEnv, strconv.Itoa(port))
}

// browserExecCommand is used by openAsUsual to launch the system handler. Tests replace it.
var browserExecCommand = exec.Command

func trimBrowserArg(raw string) string {
	s := strings.TrimSpace(raw)
	for {
		next := strings.TrimSpace(strings.Trim(s, `"`))
		if next == s {
			return s
		}
		s = next
	}
}

// validateExternalHTTPURL ensures raw is a well-formed http:// or https:// URL safe to hand
// to an OS URL handler or browser without flag injection, local path execution, or custom schemes.
func validateExternalHTTPURL(raw string) (string, error) {
	if raw == "" {
		return "", errors.New("链接为空")
	}
	if strings.HasPrefix(raw, "-") {
		return "", errors.New("链接不能以连字符开头")
	}
	if strings.ContainsFunc(raw, func(r rune) bool {
		return r <= 0x20 || r == 0x7f || unicode.IsSpace(r)
	}) {
		return "", errors.New("链接包含非法空白或控制字符")
	}
	if strings.ContainsAny(raw, `\"`) {
		return "", errors.New("链接包含非法字符")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("链接格式无效: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("不支持的链接协议: %s", u.Scheme)
	}
	if u.Host == "" || u.Hostname() == "" {
		return "", errors.New("链接缺少主机名")
	}
	return raw, nil
}

// isClaudeHostURL reports whether raw targets a Claude/Anthropic site even when rejected by
// core.ClaudeLink (e.g. plaintext http:// or carrying userinfo), so it is never opened in an
// unprotected everyday browser.
func isClaudeHostURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(strings.TrimRight(u.Hostname(), "."))
	if host == "" {
		return false
	}
	for _, site := range []string{"claude.ai", "claude.com", "claude.app", "clau.de", "anthropic.com"} {
		if host == site || strings.HasSuffix(host, "."+site) {
			return true
		}
	}
	return false
}

// CalledAsBrowser reports whether arg, the only one this program was started with, is a page to open.
func CalledAsBrowser(arg string) bool {
	arg = trimBrowserArg(arg)
	if arg == "" || strings.HasPrefix(arg, "-") {
		return false
	}
	return strings.Contains(arg, "://") || os.Getenv(gatewayPortEnv) != ""
}

// everydayBrowser opens a page as if Furci was not there. Tests replace it.
var everydayBrowser = openAsUsual

// inSandbox is whether Claude Code runs in one that keeps the programs it starts, and so this one, from
// opening the protected browser.
var inSandbox = runtime.GOOS == "darwin"

// OpenLink opens the page that Claude Code, or a program it runs, wants the user to see: one of
// Claude's own in the protected browser, any other http/https URL in the user's everyday browser.
// Claude links fail closed rather than falling back to an unprotected browser, and non-HTTP(S)
// schemes or local file paths are rejected. It returns the exit code of the process.
func (c *Controller) OpenLink(link string) int {
	link = trimBrowserArg(link)
	claude := core.ClaudeLink(link)
	if claude != "" {
		cleanClaude, err := validateExternalHTTPURL(claude)
		if err != nil {
			core.AppendEvent("warn", "已拒绝打开异常的 Claude 链接", err.Error())
			fmt.Fprintf(os.Stderr, "⛔ [Furci] %v\n", err)
			return 1
		}
		if err := c.openClaudeLink(cleanClaude); err != nil {
			core.AppendEvent("warn", "没能打开 Claude 的登录页", err.Error())
			fmt.Fprintf(os.Stderr, "⛔ [Furci] %v\n", err)
			return 1
		}
		return 0
	}
	cleanURL, err := validateExternalHTTPURL(link)
	if err != nil {
		fmt.Fprintf(os.Stderr, "⛔ [Furci] 已拒绝打开链接: %v\n", err)
		return 1
	}
	if isClaudeHostURL(cleanURL) {
		msg := "Claude 链接必须使用合法的 HTTPS 地址，已阻止在普通浏览器中打开"
		core.AppendEvent("warn", "已拒绝在普通浏览器打开 Claude 链接", msg)
		fmt.Fprintf(os.Stderr, "⛔ [Furci] %s\n", msg)
		return 1
	}
	return everydayBrowser(cleanURL)
}

func (c *Controller) openClaudeLink(link string) error {
	if _, _, err := c.usableBrowser(); err != nil {
		return err
	}
	port, _ := strconv.Atoi(os.Getenv(gatewayPortEnv))
	timezone := os.Getenv("TZ") // Claude's
	if inSandbox {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		return core.RequestOpenLink(ctx, port, link, timezone)
	}
	conn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), time.Second)
	if err != nil {
		return errors.New("Furci 的网关没有在运行")
	}
	_ = conn.Close()
	return c.showLink(port, link, timezone)
}

// showLink opens a link of Claude Code's in the protected browser. The gateway on port checks the exit
// itself.
func (c *Controller) showLink(port int, link, timezone string) error {
	browsers, b, err := c.usableBrowser()
	if err != nil {
		return err
	}
	if err := showInBrowser(browsers, b, port, link, timezone, core.LoadConfig().LocaleAlign); err != nil {
		return err
	}
	core.AppendEvent("info", "打开受保护的浏览器", b.Name+" · 终端 claude 的链接")
	return nil
}

// browserName names the browser that OpenBrowser would use, or is "" if there is none.
func (c *Controller) browserName() string {
	_, b, _ := c.usableBrowser()
	return b.Name
}

// BrowserRunning reports whether the protected browser is open.
func (c *Controller) BrowserRunning() bool {
	return len(c.runningBrowsers()) > 0
}

// runningBrowsers returns the processes of the protected browser. There may be more than one, if
// another browser was installed or removed while it was open.
func (c *Controller) runningBrowsers() []int {
	browsers, ok := c.adapter.(browserAdapter)
	if !ok {
		return nil
	}
	var pids []int
	for _, k := range knownBrowsers {
		if pid, _ := browsers.RunningBrowser(Browser{ID: k.id}.dataDir()); pid > 0 {
			pids = append(pids, pid)
		}
	}
	return pids
}

// removeBrowser ends the protected browser and deletes its profile, sign-ins included.
func (c *Controller) removeBrowser() {
	for _, pid := range c.runningBrowsers() {
		c.adapter.(browserAdapter).QuitBrowser(pid, true)
	}
	// Its helper processes take a moment to end after it, and Windows deletes no file still in use.
	for range 25 {
		if os.RemoveAll(browserDir()) == nil {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}
