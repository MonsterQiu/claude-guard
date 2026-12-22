package platform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"furci/internal/core"
)

// The protected browser is a window of an installed Chromium browser with a profile of its own that
// goes online through the gateway. People sign in to Claude there, or use claude.ai, from the same
// address as Claude itself, which their everyday browser does not.

const claudeWebURL = "https://claude.ai"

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
	StartBrowser(b Browser, args []string, effectiveTZ string) error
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

func browserDir() string { return filepath.Join(core.HomeDir(), "browser") }

// dataDir is the browser's --user-data-dir. Each browser has one of its own, as none can read the
// sign-ins of another.
func (b Browser) dataDir() string { return filepath.Join(browserDir(), b.ID) }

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
	browsers, ok := c.adapter.(browserAdapter)
	if !ok {
		return "", errors.New("这个系统上没有可用的浏览器")
	}
	b := browsers.FindBrowser()
	if b.Path == "" {
		if b.Name != "" {
			return "", fmt.Errorf("%s 的代理由这台电脑的管理策略指定，Furci 改不了，请换用其他浏览器（Chrome、Edge、Brave）", b.Name)
		}
		return "", errors.New("没有找到可用的浏览器，请先安装 Chrome 或 Edge")
	}
	port, exitInfo, err := c.verifyExit(ctx, cfg, openingBrowser, false)
	if err != nil {
		return "", err
	}
	c.resumeOnGoodExit()

	dataDir, proxyURL := b.dataDir(), core.ProxyURL(port, core.ProtoHTTP)
	args := browserArgs(dataDir, proxyURL, cfg.LocaleAlign)
	pid, cmdline := browsers.RunningBrowser(dataDir)
	if pid > 0 && cmdline != "" && extractProxyServerArg(cmdline) != proxyURL {
		// The gateway is on another port than when it was opened, so it has no connection.
		if !browsers.QuitBrowser(pid, false) {
			return "", fmt.Errorf("之前打开的 %s 窗口已经断网，请先关闭它", b.Name)
		}
		pid = 0
		args = append(args, "--restore-last-session")
	}
	if pid == 0 {
		if err := writeBrowserSettings(dataDir); err != nil {
			return "", fmt.Errorf("无法写入浏览器的设置: %w", err)
		}
	}
	// All switches also go to one that is running: it may have ended by now.
	if err := browsers.StartBrowser(b, append(args, link), core.ResolveEffectiveTimezone(cfg, exitInfo)); err != nil {
		return "", fmt.Errorf("无法启动 %s: %w", b.Name, err)
	}
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(100 * time.Millisecond) { // on a slow disk it takes a while
		if pid, _ := browsers.RunningBrowser(dataDir); pid > 0 {
			break
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("%s 没有打开，请再试一次", b.Name)
		}
	}
	core.AppendEvent("info", "打开受保护的浏览器", fmt.Sprintf("%s · %s (%s)", b.Name, exitInfo.CountryName, exitInfo.DisplayIP()))
	return b.Name, nil
}

// browserName names the browser that OpenBrowser would use, or is "" if there is none.
func (c *Controller) browserName() string {
	if browsers, ok := c.adapter.(browserAdapter); ok {
		if b := browsers.FindBrowser(); b.Path != "" {
			return b.Name
		}
	}
	return ""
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
