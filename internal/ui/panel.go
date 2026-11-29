package uiapp

import (
	"context"
	"fmt"
	"image"
	"os"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/egoist/mygo"
	_ "github.com/egoist/mygo/locales/zh-Hans"
	"github.com/egoist/mygo/ui"

	"claude-guard-desktop/internal/core"
	"claude-guard-desktop/internal/platform"
)

const (
	PanelWidth  = 800
	PanelHeight = 640

	minPanelWidth  = 720
	minPanelHeight = 520

	sidebarWidth = 212
	maxEvents    = 60
)

// Pages of the control window.
const (
	pageOverview = "overview"
	pageNetwork  = "network"
	pageProfiles = "profiles"
	pageGuard    = "guard"
	pageDiag     = "diagnostics"
	pageSystem   = "system"
)

type navEntry struct {
	id, title, desc string
	icon            *ui.SVG
}

type navGroup struct {
	title string
	items []navEntry
}

var navGroups = []navGroup{
	{"MONITOR", []navEntry{
		{pageOverview, "概览", "实时防护状态、守护流量与网络环境总览", NavOverviewSVG},
		{pageNetwork, "网络", "专属 IP / 本地代理通道、出口与虚拟时区", NavNetworkSVG},
	}},
	{"DEFENSE", []navEntry{
		{pageProfiles, "分身", "多账号独立会话目录、专属节点与时区隔离", NavProfilesSVG},
		{pageGuard, "防护", "终端 CLI、编辑器插件与桌面端的防直连接管", NavGuardSVG},
		{pageDiag, "诊断", "五合一防漏纯净度自检与运行事件日志", NavDiagSVG},
	}},
	{"SYSTEM", []navEntry{
		{pageSystem, "系统", "版本信息、受限地区与维护操作", NavSystemSVG},
	}},
}

var navOrder = func() []navEntry {
	var all []navEntry
	for _, g := range navGroups {
		all = append(all, g.items...)
	}
	return all
}()

type logEvent struct {
	at   string
	tone tone
	text string
}

// DesktopUI manages the system tray icon, native context menu, and the control window.
type DesktopUI struct {
	ctrl       *platform.Controller
	win        *mygo.Window
	tray       *mygo.Tray
	quitting   bool
	startShown bool

	// UI-thread state
	page              string
	snap              core.StatusSnapshot
	hasSnap           bool
	snapAt            time.Time
	cfg               core.Config
	switchOn          bool
	channelSeg        int // 0 = 本地代理, 1 = 专属 IP
	portMode          int // 0 = 自动识别, 1 = 手动指定
	portInput         string
	tzMode            string
	localeOn          bool
	autoStartOn       bool
	guardDeskOn       bool
	ideProtectOn      bool
	allowClaudeOnlyOn bool
	profiles          []core.AccountProfile
	busy              bool
	testing           bool
	feedback          string
	feedbackTone      tone
	events            []logEvent
	lastTest          *core.SelfTestResult
	lastTestAt        string
	lastTestDuration  time.Duration
	confirmUninstall  bool

	// Dedicated IP modal state
	showUpstreamModal  bool
	upBundled          bool
	upQuickLine        string
	upLabel            string
	upHost             string
	upPort             string
	upUser             string
	upPass             string
	upBackupLine       string
	upBackupConfigured bool
	upClearBackup      bool
	upAllowClaudeOnly  bool
	upProtoSeg         int // 0=自动, 1=HTTP, 2=SOCKS5, 3=HTTPS
	upDialSeg          int // 0=智能兼容, 1=借道梯子, 2=强制直连
	modalBusy          bool
	modalFeedback      string
	modalLevel         int

	// Multi-Account Profile modal state
	showProfileModal     bool
	profEditID           string
	profName             string
	profChanSeg          int // 0=跟随主通道, 1=独立静态 IP
	profProxyLine        string
	profUpstreamLabel    string
	profTZMode           string
	profExistingUpstream core.UpstreamConfig
	profModalFeedback    string
	profModalLevel       int
}

func NewDesktopUI(ctrl *platform.Controller, showOnLaunch bool) *DesktopUI {
	cfg := core.LoadConfig()
	mode := 0
	if !cfg.AutoPort {
		mode = 1
	}
	cseg := 0
	if cfg.ChannelMode == core.ChannelUpstream {
		cseg = 1
	}
	var profs []core.AccountProfile
	if ctrl != nil {
		profs = ctrl.ListProfiles()
	} else {
		profs = core.LoadProfiles()
	}
	d := &DesktopUI{
		ctrl:              ctrl,
		startShown:        showOnLaunch,
		page:              pageOverview,
		cfg:               cfg,
		switchOn:          cfg.Enabled,
		channelSeg:        cseg,
		portMode:          mode,
		portInput:         strconv.Itoa(cfg.CustomPort),
		tzMode:            cfg.TimezoneMode,
		localeOn:          cfg.LocaleAlign,
		autoStartOn:       cfg.AutoStart,
		guardDeskOn:       cfg.GuardDesktopLaunch,
		ideProtectOn:      cfg.ProtectIDEExtensions,
		allowClaudeOnlyOn: cfg.AllowClaudeOnly,
		profiles:          profs,
		events:            loadEventLog(),
	}
	d.loadUpstreamDraft(cfg)
	return d
}

// Preview describes one offscreen rendering of the control window.
type Preview struct {
	Snap              core.StatusSnapshot
	Page              string
	PortMode          int
	Feedback          string
	Tone              int // 0 = neutral, 1 = success, 2 = warning, 3 = danger
	Dark              bool
	OpenUpstreamModal bool
	BundledUpstream   bool
	OpenProfileModal  bool
	Profiles          []core.AccountProfile
	Test              *core.SelfTestResult
	Events            [][3]string // time, tone ("ok"/"warn"/"err"/""), text
}

// RenderPreview generates an offscreen @2x Retina image of the control window for visual verification.
func RenderPreview(pv Preview) *image.RGBA {
	cseg := 0
	if pv.Snap.ChannelMode == core.ChannelUpstream {
		cseg = 1
	}
	tzm := pv.Snap.TimezoneMode
	if tzm == "" {
		tzm = core.TimezoneAuto
	}
	pport := pv.Snap.ProxyPort
	if pport <= 0 {
		pport = 7890
	}
	d := &DesktopUI{
		page:               pv.Page,
		snap:               pv.Snap,
		hasSnap:            true,
		cfg:                core.DefaultConfig(),
		switchOn:           pv.Snap.Enabled,
		channelSeg:         cseg,
		portMode:           pv.PortMode,
		portInput:          strconv.Itoa(pport),
		tzMode:             tzm,
		localeOn:           pv.Snap.LocaleAlign,
		autoStartOn:        pv.Snap.AutoStart,
		guardDeskOn:        pv.Snap.GuardDesktopLaunch,
		ideProtectOn:       pv.Snap.ProtectIDEExtensions,
		allowClaudeOnlyOn:  pv.Snap.AllowClaudeOnly,
		profiles:           pv.Profiles,
		feedback:           pv.Feedback,
		feedbackTone:       tone(pv.Tone),
		lastTest:           pv.Test,
		showUpstreamModal:  pv.OpenUpstreamModal,
		upBundled:          pv.BundledUpstream,
		upBackupConfigured: pv.Snap.BackupConfigured,
		upAllowClaudeOnly:  pv.Snap.AllowClaudeOnly,
		upLabel:            "美西原生独享",
		upHost:             "us-west.isp.example",
		upPort:             "10002",
		upUser:             "example",
		showProfileModal:   pv.OpenProfileModal,
		profName:           "工作账号",
		profChanSeg:        1,
		profTZMode:         core.TimezoneAuto,
		profUpstreamLabel:  "美东原生独享",
	}
	if pv.BundledUpstream {
		d.upHost = ""
		d.upPort = ""
		d.upUser = ""
		d.upPass = ""
	}
	if pv.OpenUpstreamModal {
		d.modalFeedback = "✓ 连通正常：美国 · 198.51.*.* · ISP 住宅 (借道 :7890)"
		d.modalLevel = 1
	}
	if d.page == "" {
		d.page = pageOverview
	}
	if pv.Test != nil {
		d.lastTestAt, d.lastTestDuration = pv.Snap.UpdatedAt, 1240*time.Millisecond
	}
	for _, e := range pv.Events {
		tn := map[string]tone{"ok": toneGood, "warn": toneWarn, "err": toneBad}[e[1]]
		d.events = append(d.events, logEvent{at: e[0], tone: tn, text: e[2]})
	}
	view := d.View
	if pv.Dark {
		view = func(c *ui.Context) {
			c.SetTheme(ui.DarkTheme())
			d.View(c)
		}
	}
	return ui.Render(view, PanelWidth, PanelHeight, 2.0)
}

func (d *DesktopUI) loadUpstreamDraft(cfg core.Config) {
	u := cfg.Upstream
	d.upAllowClaudeOnly = cfg.AllowClaudeOnly
	d.upBackupLine = ""
	d.upBackupConfigured = cfg.BackupUpstream.IsValid()
	d.upClearBackup = false
	d.upLabel = u.Label
	if u.Bundled && (u.IsValid() || strings.TrimSpace(u.SealedSecret) != "") {
		d.upBundled = true
		d.upHost = ""
		d.upPort = ""
		d.upUser = ""
		d.upPass = ""
	} else {
		d.upBundled = false
		d.upHost = u.Host
		if u.Port > 0 {
			d.upPort = strconv.Itoa(u.Port)
		} else {
			d.upPort = ""
		}
		d.upUser = u.Username
		d.upPass = u.Password
	}
	switch strings.ToLower(u.Protocol) {
	case core.UpstreamProtoHTTP:
		d.upProtoSeg = 1
	case core.UpstreamProtoSOCKS5:
		d.upProtoSeg = 2
	case core.UpstreamProtoHTTPS:
		d.upProtoSeg = 3
	default:
		d.upProtoSeg = 0
	}
	switch strings.ToLower(u.DialMode) {
	case core.DialChain:
		d.upDialSeg = 1
	case core.DialDirect:
		d.upDialSeg = 2
	default:
		d.upDialSeg = 0
	}
}

func (d *DesktopUI) applyParsedUpstream(u core.UpstreamConfig) {
	if u.Bundled {
		d.upBundled = true
		d.upHost = ""
		d.upPort = ""
		d.upUser = ""
		d.upPass = ""
		if u.Label != "" {
			d.upLabel = u.Label
		}
		return
	}
	d.upBundled = false
	d.upHost = u.Host
	d.upPort = strconv.Itoa(u.Port)
	d.upUser = u.Username
	d.upPass = u.Password
	switch u.Protocol {
	case core.UpstreamProtoHTTP:
		d.upProtoSeg = 1
	case core.UpstreamProtoSOCKS5:
		d.upProtoSeg = 2
	case core.UpstreamProtoHTTPS:
		d.upProtoSeg = 3
	default:
		d.upProtoSeg = 0
	}
}

func (d *DesktopUI) selectedProtoMode() string {
	switch d.upProtoSeg {
	case 1:
		return core.UpstreamProtoHTTP
	case 2:
		return core.UpstreamProtoSOCKS5
	case 3:
		return core.UpstreamProtoHTTPS
	default:
		return core.UpstreamProtoAuto
	}
}

func (d *DesktopUI) selectedDialMode() string {
	switch d.upDialSeg {
	case 1:
		return core.DialChain
	case 2:
		return core.DialDirect
	default:
		return core.DialAuto
	}
}

func (d *DesktopUI) buildUpstreamFromDraft() (core.UpstreamConfig, error) {
	qline := strings.TrimSpace(d.upQuickLine)
	if strings.TrimSpace(d.upHost) == "" && qline != "" {
		if strings.HasPrefix(strings.ToLower(qline), core.ActivationTokenPrefix) {
			payload, err := core.DecodeActivationToken(qline)
			if err != nil {
				return core.UpstreamConfig{}, err
			}
			u := payload.Upstream
			u.Bundled = true
			if lbl := strings.TrimSpace(d.upLabel); lbl != "" {
				u.Label = lbl
			}
			u.DialMode = d.selectedDialMode()
			return u, nil
		}
		parsed, err := core.ParseProxyLine(qline)
		if err != nil {
			return core.UpstreamConfig{}, err
		}
		d.applyParsedUpstream(parsed)
	}
	if strings.TrimSpace(d.upHost) == "" && d.upBundled {
		cfg := core.LoadConfig()
		if cfg.Upstream.IsValid() {
			u := cfg.Upstream
			u.Bundled = true
			if lbl := strings.TrimSpace(d.upLabel); lbl != "" {
				u.Label = lbl
			}
			u.DialMode = d.selectedDialMode()
			return u, nil
		}
	}
	host := strings.TrimSpace(d.upHost)
	port, err := strconv.Atoi(strings.TrimSpace(d.upPort))
	if host == "" || err != nil || port <= 0 || port > 65535 {
		return core.UpstreamConfig{}, fmt.Errorf("请粘贴 cg1:// 激活码或填写有效的主机地址与端口号")
	}
	return core.UpstreamConfig{
		Protocol: d.selectedProtoMode(),
		Host:     host,
		Port:     port,
		Username: strings.TrimSpace(d.upUser),
		Password: d.upPass,
		Label:    strings.TrimSpace(d.upLabel),
		DialMode: d.selectedDialMode(),
		Bundled:  false,
	}, nil
}

func (d *DesktopUI) openUpstreamEditor() {
	cfg := core.LoadConfig()
	d.loadUpstreamDraft(cfg)
	d.upQuickLine = ""
	d.modalFeedback = ""
	d.modalLevel = 0
	d.showUpstreamModal = true
}

func (d *DesktopUI) openProfileCreator() {
	d.profEditID = ""
	d.profName = fmt.Sprintf("账号 %d", len(d.profiles)+1)
	d.profChanSeg = 0
	d.profProxyLine = ""
	d.profUpstreamLabel = ""
	d.profTZMode = core.TimezoneAuto
	d.profExistingUpstream = core.UpstreamConfig{}
	d.profModalFeedback = ""
	d.profModalLevel = 0
	d.showProfileModal = true
}

func (d *DesktopUI) openProfileEditor(prof core.AccountProfile) {
	d.profEditID = prof.ID
	d.profName = prof.Name
	if prof.ChannelMode == core.ProfileChannelUpstream {
		d.profChanSeg = 1
	} else {
		d.profChanSeg = 0
	}
	d.profProxyLine = ""
	d.profUpstreamLabel = prof.Upstream.Label
	d.profTZMode = prof.TimezoneMode
	if d.profTZMode == "" {
		d.profTZMode = core.TimezoneAuto
	}
	d.profExistingUpstream = prof.Upstream
	d.profModalFeedback = ""
	d.profModalLevel = 0
	d.showProfileModal = true
}

func (d *DesktopUI) popProfileTimezoneMenu() {
	if d.win == nil || d.win.IsDestroyed() {
		return
	}
	var items []*mygo.MenuItem
	for _, opt := range core.TimezoneOptions {
		val := opt.Value
		items = append(items, &mygo.MenuItem{
			Label:   opt.Label,
			Type:    mygo.MenuItemRadio,
			Checked: d.profTZMode == val || (d.profTZMode == "" && val == core.TimezoneAuto),
			Click: func(*mygo.MenuItem, *mygo.Window) {
				d.dispatchUI(func() {
					d.profTZMode = val
				})
			},
		})
	}
	mygo.NewMenu(items).Popup(d.win)
}

func (d *DesktopUI) timezoneSummaryText() string {
	mode := d.tzMode
	if mode == "" {
		mode = core.TimezoneAuto
	}
	if mode == core.TimezoneAuto {
		if d.snap.EffectiveTimezone != "" {
			return "自动 · " + d.snap.EffectiveTimezone
		}
		return "自动跟随节点"
	}
	if mode == core.TimezoneSystem {
		return "保持系统默认"
	}
	return core.TimezoneOptionLabel(mode)
}

func (d *DesktopUI) popTimezoneMenu() {
	if d.win == nil || d.win.IsDestroyed() {
		return
	}
	var items []*mygo.MenuItem
	for _, opt := range core.TimezoneOptions {
		val := opt.Value
		sub := ""
		if val == core.TimezoneAuto && d.snap.EffectiveTimezone != "" {
			sub = "当前匹配: " + d.snap.EffectiveTimezone
		} else if val != core.TimezoneAuto && val != core.TimezoneSystem {
			sub = val
		}
		items = append(items, &mygo.MenuItem{
			Label:    opt.Label,
			Subtitle: sub,
			Type:     mygo.MenuItemRadio,
			Checked:  d.tzMode == val || (d.tzMode == "" && val == core.TimezoneAuto),
			Click: func(*mygo.MenuItem, *mygo.Window) {
				d.triggerTimezoneChange(val)
			},
		})
	}
	mygo.NewMenu(items).Popup(d.win)
}

func (d *DesktopUI) clearAllLogs() {
	d.events = nil
	_ = os.Remove(eventLogPath())
	core.ClearEvents()
}

func (d *DesktopUI) Ready() {
	mygo.App.SetLocale("zh-Hans")

	var err error
	d.tray, err = mygo.NewTray(mygo.TrayOptions{
		Icon:           TrayIconPNG(d.switchOn),
		IconIsTemplate: runtime.GOOS == "darwin",
		ToolTip:        "Claude Guard — 防直连保护",
	})
	if err != nil {
		d.tray = nil
	}

	if d.tray != nil {
		if runtime.GOOS == "linux" {
			d.tray.SetMenu(d.buildTrayMenu())
		} else {
			d.tray.OnClick(d.ToggleWindow)
			d.tray.OnRightClick(func() {
				menu := d.buildTrayMenu()
				d.tray.SetMenu(menu)
				defer d.tray.SetMenu(nil)
				d.tray.PopUpMenu()
			})
		}
		mygo.App.OnWillQuit(func(*mygo.QuitEvent) {
			d.tray.Destroy()
		})
	}

	d.ctrl.SetOnUpdate(func(snap core.StatusSnapshot) {
		d.dispatchUI(func() {
			d.applySnapshot(snap)
		})
	})

	go func() {
		snap := d.ctrl.Init(context.Background())
		cfg := core.LoadConfig()
		profs := d.ctrl.ListProfiles()
		d.dispatchUI(func() {
			d.loadUpstreamDraft(cfg)
			d.profiles = profs
			d.applySnapshot(snap)
		})
	}()

	if d.startShown || d.tray == nil {
		d.ShowWindow()
	}
}

// dispatchUI runs fn on the main thread, which owns all UI state, and redraws
// the window if one is open. Background goroutines never mutate DesktopUI directly.
func (d *DesktopUI) dispatchUI(fn func()) {
	mygo.App.WhenReady(func() {
		if d.win != nil && !d.win.IsDestroyed() {
			d.win.Update(fn)
			return
		}
		fn()
	})
}

func (d *DesktopUI) ensureWindow() *mygo.Window {
	if d.win != nil && !d.win.IsDestroyed() {
		return d.win
	}
	width, height := PanelWidth, PanelHeight
	if wa := mygo.Screen.PrimaryDisplay().WorkArea; wa.Width > 0 && wa.Height > 0 {
		width = max(min(width, wa.Width-48), minPanelWidth)
		height = max(min(height, wa.Height-64), minPanelHeight)
	}
	opts := mygo.WindowOptions{
		Title:             "Claude Guard",
		Width:             width,
		Height:            height,
		MinWidth:          minPanelWidth,
		MinHeight:         minPanelHeight,
		Hidden:            true,
		DisableFullScreen: true,
		Content:           ui.View(d.View),
	}
	if runtime.GOOS == "darwin" {
		opts.TitleBarStyle = mygo.TitleBarHidden
		opts.TrafficLightPosition = &mygo.Point{X: 18, Y: 18}
	}
	win := mygo.NewWindow(opts)
	_ = win.SetIcon(AppIconPNG(256))
	win.OnClosed(func() {
		d.win = nil
		go func() {
			time.Sleep(150 * time.Millisecond)
			runtime.GC()
			debug.FreeOSMemory()
		}()
	})
	d.win = win
	return win
}

func (d *DesktopUI) closeWindowToTray() {
	if d.win == nil || d.win.IsDestroyed() {
		return
	}
	if d.tray == nil {
		d.win.Hide()
		return
	}
	d.win.Close()
}

func (d *DesktopUI) applySnapshot(snap core.StatusSnapshot) {
	prev, had := d.snap, d.hasSnap
	d.snap, d.hasSnap, d.snapAt = snap, true, time.Now()
	d.cfg = core.LoadConfig()
	d.switchOn = snap.Enabled
	if snap.ChannelMode == core.ChannelUpstream {
		d.channelSeg = 1
	} else {
		d.channelSeg = 0
	}
	if snap.AutoPort {
		d.portMode = 0
	} else {
		d.portMode = 1
	}
	if snap.ProxyPort > 0 && d.portMode == 0 && snap.ChannelMode != core.ChannelUpstream {
		d.portInput = strconv.Itoa(snap.ProxyPort)
	}
	if snap.TimezoneMode != "" {
		d.tzMode = snap.TimezoneMode
	}
	d.localeOn = snap.LocaleAlign
	d.autoStartOn = snap.AutoStart
	d.guardDeskOn = snap.GuardDesktopLaunch
	d.ideProtectOn = snap.ProtectIDEExtensions
	d.allowClaudeOnlyOn = snap.AllowClaudeOnly

	if had {
		switch {
		case !prev.ClaudeAppFrozen && snap.ClaudeAppFrozen:
			d.logEvent(toneBad, "检测到节点异常或断开，已急停冻结 Claude 桌面端")
		case prev.ClaudeAppFrozen && !snap.ClaudeAppFrozen:
			d.logEvent(toneGood, "安全代理出口已恢复，Claude 桌面端已自动唤醒")
		}
		if snap.Enabled && prev.Enabled {
			switch {
			case prev.ProxyPortOpen && !snap.ProxyPortOpen:
				d.logEvent(toneWarn, "代理通道已断开，已阻断 Claude 联网")
			case !prev.ProxyPortOpen && snap.ProxyPortOpen:
				d.logEvent(toneGood, fmt.Sprintf("代理通道已恢复监听 (127.0.0.1:%d)", snap.ProxyPort))
			}
		}
	}

	if d.tray != nil {
		d.tray.SetIcon(TrayIconPNG(snap.Enabled), runtime.GOOS == "darwin")
		d.tray.SetToolTip(d.trayStatusLine())
	}
}

func (d *DesktopUI) progress(text string) {
	d.feedback, d.feedbackTone = text, toneNeutral
}

func (d *DesktopUI) report(tn tone, text string) {
	d.feedback, d.feedbackTone = text, tn
	d.logEvent(tn, text)
	if d.win == nil || d.win.IsDestroyed() || !d.win.IsVisible() {
		title := map[tone]string{toneGood: "Claude Guard ✓", toneWarn: "Claude Guard · 注意", toneBad: "Claude Guard · 已拦截"}[tn]
		if title == "" {
			title = "Claude Guard"
		}
		if mygo.NotificationsSupported() {
			_ = mygo.NewNotification(mygo.NotificationOptions{Title: title, Body: text}).Show()
		}
	}
}

func (d *DesktopUI) logEvent(tn tone, text string) {
	now := time.Now()
	d.events = append(d.events, logEvent{at: now.Format("15:04:05"), tone: tn, text: text})
	if len(d.events) > maxEvents {
		d.events = d.events[len(d.events)-maxEvents:]
	}
	appendEventLog(now, tn, text)
}

func (d *DesktopUI) trayStatusLine() string {
	if !d.snap.Enabled {
		return "Claude Guard：未启用保护"
	}
	if d.snap.ClaudeAppFrozen {
		return "Claude Guard：急停保护中（已暂停发包）"
	}
	if !d.snap.ProxyPortOpen {
		return "Claude Guard：已开启（通道未就绪，已阻断联网）"
	}
	if d.snap.ExitReachable {
		tag := "保护中"
		if d.snap.ChannelMode == core.ChannelUpstream {
			tag = "专属IP"
		}
		return fmt.Sprintf("Claude Guard：%s · %s (%s)", tag, d.snap.ExitCountryName, d.snap.ExitIPMasked)
	}
	return "Claude Guard：已开启 · " + d.snap.StatusNote
}

func (d *DesktopUI) buildTrayMenu() *mygo.Menu {
	toggleLabel := "开启防直连保护"
	if d.snap.Enabled {
		toggleLabel = "关闭防直连保护"
	}
	var tzItems []*mygo.MenuItem
	for _, opt := range core.TimezoneOptions {
		val := opt.Value
		tzItems = append(tzItems, &mygo.MenuItem{
			Label:   opt.Label,
			Type:    mygo.MenuItemRadio,
			Checked: d.tzMode == val || (d.tzMode == "" && val == core.TimezoneAuto),
			Click: func(*mygo.MenuItem, *mygo.Window) {
				d.triggerTimezoneChange(val)
			},
		})
	}

	chanItems := []*mygo.MenuItem{
		{
			Label:   "复用本地代理软件",
			Type:    mygo.MenuItemRadio,
			Checked: d.snap.ChannelMode != core.ChannelUpstream,
			Click: func(*mygo.MenuItem, *mygo.Window) {
				d.triggerChannelChange(core.ChannelLocal)
			},
		},
		{
			Label:   "使用专属静态 IP",
			Type:    mygo.MenuItemRadio,
			Checked: d.snap.ChannelMode == core.ChannelUpstream,
			Click: func(*mygo.MenuItem, *mygo.Window) {
				if !d.snap.UpstreamConfigured {
					d.page = pageNetwork
					d.ShowWindow()
					d.openUpstreamEditor()
					return
				}
				d.triggerChannelChange(core.ChannelUpstream)
			},
		},
		mygo.Separator(),
		{
			Label: "配置专属静态 IP…",
			Click: func(*mygo.MenuItem, *mygo.Window) {
				d.page = pageNetwork
				d.ShowWindow()
				d.openUpstreamEditor()
			},
		},
	}

	return mygo.NewMenu([]*mygo.MenuItem{
		{Label: d.trayStatusLine(), Disabled: true},
		mygo.Separator(),
		{Label: toggleLabel, Click: func(*mygo.MenuItem, *mygo.Window) {
			d.triggerToggle(!d.snap.Enabled)
		}},
		{Label: "连接通道", Submenu: chanItems},
		{Label: "虚拟时区", Submenu: tzItems},
		{
			Label:   "开机自动启动",
			Type:    mygo.MenuItemCheckbox,
			Checked: d.snap.AutoStart,
			Click: func(*mygo.MenuItem, *mygo.Window) {
				d.triggerPolicyToggle("autoStart", !d.snap.AutoStart)
			},
		},
		mygo.Separator(),
		{Label: "安全打开 Claude", Click: func(*mygo.MenuItem, *mygo.Window) {
			d.triggerOpenClaude()
		}},
		{Label: "运行防漏自检", Click: func(*mygo.MenuItem, *mygo.Window) {
			d.page = pageDiag
			d.ShowWindow()
			d.triggerSelfTest()
		}},
		{Label: "打开控制面板", Click: func(*mygo.MenuItem, *mygo.Window) {
			d.ShowWindow()
		}},
		mygo.Separator(),
		{Label: "退出 Claude Guard", Click: func(*mygo.MenuItem, *mygo.Window) {
			d.quitting = true
			mygo.App.Quit()
		}},
	})
}

func (d *DesktopUI) ShowWindow() {
	win := d.ensureWindow()
	if !win.IsVisible() {
		win.Center()
	}
	win.Show()
	mygo.App.Focus()
	if d.hasSnap && !d.busy && time.Since(d.snapAt) > 30*time.Second {
		d.triggerRefresh()
	}
}

func (d *DesktopUI) ToggleWindow() {
	if d.win != nil && !d.win.IsDestroyed() && d.win.IsVisible() && d.win.IsFocused() {
		d.closeWindowToTray()
	} else {
		d.ShowWindow()
	}
}

func (d *DesktopUI) MarkQuitting() {
	d.quitting = true
}

func (d *DesktopUI) View(c *ui.Context) {
	base := *c.Theme()
	p := newPalette(base.Dark)
	t := p.theme(base)
	c.SetTheme(&t)
	c.Root().Background(p.window)

	if !d.showUpstreamModal && !d.showProfileModal {
		if c.Shortcut(ui.Cmd, ui.KeyW) || c.Shortcut(0, ui.KeyEscape) {
			d.closeWindowToTray()
		}
	}
	c.OnShortcut(ui.Cmd, ui.KeyQ, func() {
		d.quitting = true
		mygo.App.Quit()
	})
	for i, e := range navOrder {
		if c.Shortcut(ui.Cmd, ui.Key1+ui.Key(i)) {
			d.page = e.id
		}
	}
	if c.Shortcut(ui.Cmd, ui.KeyR) && !d.busy {
		d.triggerRefresh()
	}

	if choice := ui.AlertDialog(c, &d.confirmUninstall,
		"还原并清除保护配置？",
		"将关闭防直连保护、移除终端与编辑器包装器、取消开机自启并清空本地设置，恢复电脑初始状态。",
		"取消", "确认还原",
	); choice == 1 {
		d.triggerUninstall()
	}

	d.upstreamModal(c, p)
	d.profileModal(c, p)

	ui.Column(c).Fill().Children(func() {
		ui.Row(c).Grow(1).AlignItems(ui.Stretch).Children(func() {
			d.sidebar(c, p)
			ui.Column(c).Grow(1).Shrink(1).Children(func() {
				d.pageHeader(c, p)
				ui.Scroll(c.Key("scroll-"+d.page)).Grow(1).Padding(2, 24, 22, 24).Gap(14).Children(func() {
					switch d.page {
					case pageNetwork:
						d.networkPage(c, p)
					case pageProfiles:
						d.profilesPage(c, p)
					case pageGuard:
						d.guardPage(c, p)
					case pageDiag:
						d.diagnosticsPage(c, p)
					case pageSystem:
						d.systemPage(c, p)
					default:
						d.overviewPage(c, p)
					}
				})
			})
		})
		d.statusBar(c, p)
	})
}

func (d *DesktopUI) currentEntry() navEntry {
	for _, e := range navOrder {
		if e.id == d.page {
			return e
		}
	}
	return navOrder[0]
}

func modKey() string {
	if runtime.GOOS == "darwin" {
		return "⌘"
	}
	return "Ctrl+"
}

func shortcutLabel(n int) string {
	return fmt.Sprintf("%s%d", modKey(), n)
}

func (d *DesktopUI) sidebar(c *ui.Context, p palette) {
	bar := c.TitleBar()
	top := float32(18)
	if bar.Bottom > 0 {
		top = bar.Bottom + 16
	}
	sb := ui.Column(c).Width(sidebarWidth).Shrink(0).Background(p.sidebar).
		BorderWidth(0, 1, 0, 0).BorderColor(p.edge).Padding(top, 10, 12, 10)
	if bar.Height > 0 {
		sb.DragWindow()
	}
	sb.Children(func() {
		ui.Row(c).Gap(10).Padding(0, 6, 4, 6).AlignItems(ui.Center).Children(func() {
			ui.Box(c).Size(30, 30).Radius(8).Shrink(0).Center().
				Gradient(p.accent, p.neon, 135).Shadow(0, 3, 10, 0, p.accent.Alpha(0.35)).Children(func() {
				ui.Icon(c, PromptSVG).FontSize(16).TextColor(ui.RGB(255, 255, 255))
			})
			ui.Column(c).Gap(1).Children(func() {
				ui.Text(c, "Claude Guard").FontSize(13.5).FontWeight(semibold).TextColor(p.label).SingleLine()
				mono(c, "v"+core.Version+" · "+runtime.GOOS, 10.5, p.tertiary)
			})
		})

		n := 0
		for _, g := range navGroups {
			eyebrow(c, g.title, p.tertiary).Padding(12, 8, 5, 8)
			for _, e := range g.items {
				n++
				d.navItem(c, p, e, n)
			}
		}

		ui.Spacer(c)
		d.sidebarStatus(c, p)
	})
}

func (d *DesktopUI) navItem(c *ui.Context, p palette, e navEntry, n int) {
	selected := d.page == e.id
	b := ui.ButtonBase(c).Key("nav-"+e.id).Label(e.title).Height(32).Padding(0, 8).Gap(10).Radius(7).
		AlignItems(ui.Center).Cursor(ui.CursorPointer).Margin(1, 0)
	bg := ui.Transparent
	switch {
	case selected:
		bg = p.accent.Alpha(0.14)
	case b.Hovered():
		bg = p.hover
	}
	b.Background(bg).Transition(ui.ElementTransition{Colors: true, Duration: 120 * time.Millisecond})

	iconCol, textCol, weight := p.secondary, p.secondary, 400
	if selected {
		iconCol, textCol, weight = p.accent, p.label, 500
	}
	b.Children(func() {
		ui.Icon(c, e.icon).FontSize(16).TextColor(iconCol)
		ui.Text(c, e.title).FontSize(13).FontWeight(weight).TextColor(textCol).SingleLine().Grow(1)
		if tn := d.navAlert(e.id); tn != toneNeutral {
			base, _ := p.tint(tn)
			ui.Box(c).Size(6, 6).Radius(1).Background(base)
		}
		mono(c, shortcutLabel(n), 10.5, p.tertiary)
	})
	if b.Clicked() {
		d.page = e.id
	}
}

func (d *DesktopUI) navAlert(id string) tone {
	switch id {
	case pageNetwork:
		if d.snap.ExpiryStatus == core.ExpiryStatusExpired {
			return toneBad
		}
		if (d.snap.Enabled && (!d.snap.ProxyPortOpen || d.snap.ExitRestricted)) || d.snap.ExpiryStatus == core.ExpiryStatusSoon {
			return toneWarn
		}
	case pageGuard:
		if d.snap.ClaudeAppFrozen {
			return toneBad
		}
	case pageDiag:
		switch {
		case d.lastTest == nil:
		case (d.lastTest.DirectVerified && !d.lastTest.DirectLeakBlocked) || !d.lastTest.RouteConsistent:
			return toneBad
		case d.lastTest.Purity != nil && d.lastTest.Purity.Checked && d.lastTest.Purity.Score == 0:
			return toneBad
		case !d.lastTest.DirectVerified:
			return toneWarn
		}
	}
	return toneNeutral
}

func (d *DesktopUI) sidebarStatus(c *ui.Context, p palette) {
	tn, word, text := d.statusTone()
	base, fg := p.tint(tn)
	b := ui.ButtonBase(c).Key("sidebar-status").Label("防护状态："+text).Padding(10, 12).Radius(9).
		Cursor(ui.CursorPointer).Border(1, p.cardEdge)
	bg := b.AnimateColor("bg", base.Alpha(0.08), colorEase)
	if b.Hovered() {
		bg = base.Alpha(0.14)
	}
	b.Background(bg).Children(func() {
		ui.Column(c).Grow(1).Gap(5).Children(func() {
			ui.Row(c).Gap(7).AlignItems(ui.Center).Children(func() {
				dot := ui.Box(c).Size(7, 7).Radius(1)
				dot.Background(dot.AnimateColor("dot", base, colorEase))
				eyebrow(c, word, fg).FontWeight(600)
			})
			ui.Text(c, text).FontSize(12).TextColor(p.label).SingleLine()
			channel := "proxy: offline"
			if d.snap.ProxyPortOpen && d.snap.ProxyPort > 0 {
				prefix := "proxy"
				if d.snap.ChannelMode == core.ChannelUpstream {
					prefix = "relay"
				}
				channel = fmt.Sprintf("%s: %d", prefix, d.snap.ProxyPort)
				if d.snap.ExitCountry != "" {
					channel += " → " + d.snap.ExitCountry
				}
			}
			mono(c, channel, 10.5, p.tertiary)
		})
	})
	if b.Clicked() {
		d.page = pageOverview
	}
}

func (d *DesktopUI) pageHeader(c *ui.Context, p palette) {
	e := d.currentEntry()
	h := ui.Row(c).Padding(20, 24, 14, 24).AlignItems(ui.End).Gap(12)
	if c.TitleBar().Height > 0 {
		h.DragWindow()
	}
	h.Children(func() {
		ui.Column(c).Grow(1).Shrink(1).Gap(3).Children(func() {
			mono(c, "~/claude-guard/"+e.id, 11, p.neon)
			ui.Text(c, e.title).FontSize(21).FontWeight(semibold).TextColor(p.label).SingleLine()
			ui.Text(c, e.desc).FontSize(12.5).TextColor(p.secondary).SingleLine()
		})
		ui.Row(c).Gap(8).AlignItems(ui.Center).Children(func() {
			switch d.page {
			case pageOverview, pageNetwork:
				if button(c, p, buttonPlain, RefreshSVG, "刷新", d.busy).Tooltip("刷新状态 (" + modKey() + "R)").Clicked() {
					d.triggerRefresh()
				}
				if d.page == pageOverview {
					if button(c, p, buttonPrimary, LaunchSVG, "安全打开 Claude", d.busy).Clicked() {
						d.triggerOpenClaude()
					}
				}
			case pageProfiles:
				if button(c, p, buttonPrimary, PlusSVG, "新建分身", d.busy).Clicked() {
					d.openProfileCreator()
				}
			case pageGuard:
				if button(c, p, buttonPrimary, LaunchSVG, "安全打开 Claude", d.busy).Clicked() {
					d.triggerOpenClaude()
				}
			case pageDiag:
				if button(c, p, buttonPlain, CopySVG, "复制脱敏诊断单", d.busy).Clicked() {
					d.triggerCopySupportReport()
				}
				if button(c, p, buttonPrimary, PlaySVG, "运行自检", d.busy).Clicked() {
					d.triggerSelfTest()
				}
			}
		})
	})
}

func (d *DesktopUI) statusBar(c *ui.Context, p palette) {
	ui.Row(c).Height(28).Padding(0, 14).Gap(14).AlignItems(ui.Center).Shrink(0).
		Background(p.sidebar).BorderWidth(1, 0, 0, 0).BorderColor(p.edge).Children(func() {
		base, fg := p.tint(d.feedbackTone)
		msg := strings.TrimSpace(strings.TrimPrefix(d.feedback, "✓"))
		if msg == "" {
			msg, fg = "就绪", p.tertiary
		}
		ui.Row(c).Grow(1).Shrink(1).Gap(7).AlignItems(ui.Center).Children(func() {
			if d.busy {
				ui.Spinner(c).Size(12, 12).TextColor(p.secondary)
			} else {
				ui.Box(c).Size(6, 6).Radius(1).Background(base)
			}
			text := ui.Text(c, msg).FontSize(11.5).TextColor(fg).SingleLine().Shrink(1)
			if len([]rune(msg)) > 36 {
				text.Tooltip(msg)
			}
		})

		segment := func(icon *ui.SVG, s string) {
			ui.Row(c).Gap(5).AlignItems(ui.Center).Shrink(0).Children(func() {
				ui.Icon(c, icon).FontSize(12).TextColor(p.tertiary)
				mono(c, s, 11, p.secondary)
			})
		}
		port := "offline"
		if d.snap.ProxyPortOpen && d.snap.ProxyPort > 0 {
			port = fmt.Sprintf("127.0.0.1:%d", d.snap.ProxyPort)
		}
		segment(LinkSVG, port)
		exit := "—"
		if d.snap.ExitReachable && d.snap.ExitCountry != "" {
			exit = d.snap.ExitCountry
			if d.snap.ExitLatencyMs > 0 {
				exit += fmt.Sprintf(" %dms", d.snap.ExitLatencyMs)
			}
		}
		segment(GlobeSVG, exit)
		if d.snap.UpdatedAt != "" {
			segment(ClockSVG, d.snap.UpdatedAt)
		}
	})
}

func (d *DesktopUI) statusTone() (tone, string, string) {
	if !d.snap.Enabled {
		return toneNeutral, "DISARMED", "防直连保护未开启"
	}
	if d.snap.ClaudeAppFrozen {
		return toneBad, "FROZEN", "急停保护中"
	}
	if !d.snap.ProxyPortOpen || !d.snap.ExitReachable || d.snap.ExitRestricted {
		return toneWarn, "BLOCKING", "已阻断风险连接"
	}
	return toneGood, "ARMED", "防直连保护已生效"
}

// Async UI triggers

func (d *DesktopUI) triggerToggle(enable bool) {
	if d.busy {
		d.switchOn = d.snap.Enabled
		return
	}
	d.busy = true
	d.progress("正在切换保护状态…")
	customPort, _ := strconv.Atoi(strings.TrimSpace(d.portInput))
	auto := d.portMode == 0

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		var snap core.StatusSnapshot
		var err error
		if enable {
			snap, err = d.ctrl.Enable(ctx, customPort, auto)
		} else {
			snap, err = d.ctrl.Disable(ctx)
		}
		d.dispatchUI(func() {
			d.busy = false
			d.applySnapshot(snap)
			if err != nil {
				d.report(toneBad, "操作失败："+err.Error())
			} else if enable {
				d.report(toneGood, "已开启防直连保护（终端、桌面端与编辑器插件即刻生效）")
			} else {
				d.report(toneNeutral, "已关闭防直连保护，恢复默认直通")
			}
		})
	}()
}

func (d *DesktopUI) triggerChannelChange(mode string) {
	if d.busy {
		return
	}
	d.busy = true
	d.progress("正在切换连接通道…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		snap, err := d.ctrl.SetChannelMode(ctx, mode)
		d.dispatchUI(func() {
			d.busy = false
			d.applySnapshot(snap)
			if err != nil {
				d.report(toneBad, "通道切换失败："+err.Error())
			} else if mode == core.ChannelUpstream {
				d.report(toneGood, "已切换至 Claude 专属静态 IP 通道（与本机梯子零冲突）")
			} else {
				d.report(toneGood, fmt.Sprintf("已切换为复用本地代理端口 (127.0.0.1:%d)", snap.ProxyPort))
			}
		})
	}()
}

func (d *DesktopUI) triggerTestUpstreamModal() {
	if d.modalBusy {
		return
	}
	u, err := d.buildUpstreamFromDraft()
	if err != nil {
		d.modalFeedback = err.Error()
		d.modalLevel = 2
		return
	}
	d.modalBusy = true
	d.modalFeedback = "正在验证专属 IP 连通性与节点属性…"
	d.modalLevel = 0
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
		defer cancel()
		info, chainPort, err := d.ctrl.TestUpstreamCandidate(ctx, u)
		d.dispatchUI(func() {
			d.modalBusy = false
			if err != nil {
				d.modalFeedback = "测试失败：" + err.Error()
				d.modalLevel = 2
				return
			}
			if !info.Reachable {
				d.modalFeedback = "无法连通：" + info.Message
				d.modalLevel = 2
				return
			}
			via := "直连"
			if chainPort > 0 {
				via = fmt.Sprintf("借道 :%d", chainPort)
			}
			if info.Restricted {
				d.modalFeedback = fmt.Sprintf("警告：该 IP 位于受限区 %s (%s)", info.CountryName, info.MaskedIP)
				d.modalLevel = 2
				return
			}
			nodeTag := info.NodeLabel
			if nodeTag == "" {
				nodeTag = "合规节点"
			}
			d.modalFeedback = fmt.Sprintf("✓ 连通正常：%s · %s · %s (%s)", info.CountryName, info.MaskedIP, nodeTag, via)
			d.modalLevel = 1
		})
	}()
}

func (d *DesktopUI) triggerSaveUpstreamModal() {
	if d.modalBusy {
		return
	}

	var customBackup core.UpstreamConfig
	hasCustomBackup := false
	if bRaw := strings.TrimSpace(d.upBackupLine); bRaw != "" {
		parsedB, bErr := core.ParseProxyLine(bRaw)
		if bErr != nil {
			d.modalFeedback = "备用节点格式错误：" + bErr.Error()
			d.modalLevel = 2
			return
		}
		parsedB.DialMode = d.selectedDialMode()
		customBackup = parsedB
		hasCustomBackup = true
	}

	qline := strings.TrimSpace(d.upQuickLine)
	isActivationToken := strings.TrimSpace(d.upHost) == "" && strings.HasPrefix(strings.ToLower(qline), core.ActivationTokenPrefix)

	var primary core.UpstreamConfig
	if !isActivationToken {
		var err error
		primary, err = d.buildUpstreamFromDraft()
		if err != nil {
			d.modalFeedback = err.Error()
			d.modalLevel = 2
			return
		}
	}

	allowClaudeOnly := d.upAllowClaudeOnly
	clearBackup := d.upClearBackup
	customLabel := strings.TrimSpace(d.upLabel)
	selectedDial := d.selectedDialMode()

	d.modalBusy = true
	d.modalFeedback = "正在保存并启动本地零冲突中转…"
	d.modalLevel = 0
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()

		var snap core.StatusSnapshot
		var err error
		if isActivationToken {
			snap, err = d.ctrl.ImportActivationToken(ctx, qline)
			if err == nil {
				cfg := core.LoadConfig()
				needPatch := false
				if customLabel != "" && customLabel != cfg.Upstream.Label {
					cfg.Upstream.Label = customLabel
					needPatch = true
				}
				if selectedDial != "" && selectedDial != cfg.Upstream.DialMode {
					cfg.Upstream.DialMode = selectedDial
					needPatch = true
				}
				if hasCustomBackup {
					cfg.BackupUpstream = customBackup
					needPatch = true
				} else if clearBackup {
					cfg.BackupUpstream = core.UpstreamConfig{Protocol: core.UpstreamProtoAuto, DialMode: core.DialAuto}
					needPatch = true
				}
				if cfg.AllowClaudeOnly != allowClaudeOnly {
					cfg.AllowClaudeOnly = allowClaudeOnly
					needPatch = true
				}
				if needPatch {
					snap, err = d.ctrl.SaveUpstreamWithBackup(ctx, cfg.Upstream, cfg.BackupUpstream, cfg.AllowClaudeOnly, true)
				}
			}
		} else {
			cfg := core.LoadConfig()
			backup := cfg.BackupUpstream
			if hasCustomBackup {
				backup = customBackup
			} else if clearBackup || (!primary.Bundled && backup.Bundled) {
				backup = core.UpstreamConfig{Protocol: core.UpstreamProtoAuto, DialMode: core.DialAuto}
			}
			snap, err = d.ctrl.SaveUpstreamWithBackup(ctx, primary, backup, allowClaudeOnly, true)
		}

		d.dispatchUI(func() {
			d.modalBusy = false
			d.applySnapshot(snap)
			if err != nil {
				d.modalFeedback = "保存失败：" + err.Error()
				d.modalLevel = 2
				return
			}
			d.showUpstreamModal = false
			if snap.ExitReachable && !snap.ExitRestricted {
				d.report(toneGood, fmt.Sprintf("专属 IP 已就绪：%s (%s)", snap.ExitCountryName, snap.ExitIPMasked))
			} else {
				d.report(toneWarn, "已保存专属 IP："+snap.StatusNote)
			}
		})
	}()
}

func (d *DesktopUI) triggerRefreshSubscription() {
	if d.busy || d.modalBusy {
		return
	}
	d.busy = true
	d.modalBusy = true
	d.progress("正在拉取远程加密订阅…")
	if d.showUpstreamModal {
		d.modalFeedback = "正在同步远程订阅节点与到期时间…"
		d.modalLevel = 0
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		snap, err := d.ctrl.RefreshRemoteSubscription(ctx)
		cfg := core.LoadConfig()
		d.dispatchUI(func() {
			d.busy = false
			d.modalBusy = false
			d.loadUpstreamDraft(cfg)
			d.applySnapshot(snap)
			if err != nil {
				if d.showUpstreamModal {
					d.modalFeedback = "订阅同步失败：" + err.Error()
					d.modalLevel = 2
				}
				d.report(toneBad, "远程订阅同步失败："+err.Error())
				return
			}
			if d.showUpstreamModal {
				d.modalFeedback = "✓ 远程订阅已更新：" + snap.UpstreamSummary
				d.modalLevel = 1
			}
			d.report(toneGood, "已同步远程订阅节点："+snap.UpstreamSummary)
		})
	}()
}

func (d *DesktopUI) triggerCopySupportReport() {
	var report string
	if d.ctrl != nil {
		report = d.ctrl.BuildSupportReport()
	} else {
		var purity *core.PurityResult
		if d.lastTest != nil {
			purity = d.lastTest.Purity
		}
		var evs []string
		for i := len(d.events) - 1; i >= 0 && len(evs) < 3; i-- {
			evs = append(evs, fmt.Sprintf("%s %s", d.events[i].at, d.events[i].text))
		}
		report = core.FormatSupportDiagReport(d.snap, purity, evs)
	}
	mygo.Clipboard.WriteText(report)
	d.report(toneGood, "已复制脱敏诊断单至剪贴板（不含真实 IP 与密钥）")
}

func (d *DesktopUI) triggerSaveProfileModal() {
	name := strings.TrimSpace(d.profName)
	if name == "" {
		name = fmt.Sprintf("账号 %d", len(d.profiles)+1)
	}
	tz := strings.TrimSpace(d.profTZMode)
	if tz == "" {
		tz = core.TimezoneAuto
	}
	prof := core.AccountProfile{
		ID:           d.profEditID,
		Name:         name,
		ChannelMode:  core.ProfileChannelDefault,
		TimezoneMode: tz,
	}
	if d.profChanSeg == 1 {
		prof.ChannelMode = core.ProfileChannelUpstream
		rawLine := strings.TrimSpace(d.profProxyLine)
		if rawLine != "" {
			u, err := core.ParseProxyLine(rawLine)
			if err != nil {
				d.profModalFeedback = "节点格式错误：" + err.Error()
				d.profModalLevel = 2
				return
			}
			if lbl := strings.TrimSpace(d.profUpstreamLabel); lbl != "" {
				u.Label = lbl
			}
			prof.Upstream = u
		} else if d.profExistingUpstream.IsValid() {
			u := d.profExistingUpstream
			if lbl := strings.TrimSpace(d.profUpstreamLabel); lbl != "" {
				u.Label = lbl
			}
			prof.Upstream = u
		} else {
			d.profModalFeedback = "请粘贴分身专属静态 IP 或 cg1:// 激活码"
			d.profModalLevel = 2
			return
		}
	}

	var list []core.AccountProfile
	var err error
	if d.ctrl != nil {
		list, err = d.ctrl.SaveProfile(prof)
	} else {
		list, err = core.UpsertProfile(prof)
	}
	if err != nil {
		d.profModalFeedback = "保存失败：" + err.Error()
		d.profModalLevel = 2
		return
	}
	d.profiles = list
	d.showProfileModal = false
	d.report(toneGood, fmt.Sprintf("已保存账号分身「%s」(%s)", prof.Name, prof.ChannelSummary()))
}

func (d *DesktopUI) triggerDeleteProfile(id string) {
	if d.busy {
		return
	}
	var list []core.AccountProfile
	var err error
	if d.ctrl != nil {
		list, err = d.ctrl.RemoveProfile(id)
	} else {
		list, err = core.DeleteProfile(id)
	}
	if err != nil {
		d.report(toneBad, "删除分身失败："+err.Error())
		return
	}
	d.profiles = list
	d.report(toneNeutral, "已移除账号分身及其独立会话目录")
}

func (d *DesktopUI) triggerLaunchProfile(id string) {
	if d.busy || d.ctrl == nil {
		return
	}
	d.busy = true
	d.progress("正在校验分身通道并启动独立 Claude 实例…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		err := d.ctrl.LaunchProfile(ctx, id)
		profs := d.ctrl.ListProfiles()
		d.dispatchUI(func() {
			d.busy = false
			d.profiles = profs
			if err != nil {
				d.report(toneBad, "分身启动失败："+err.Error())
			} else {
				d.report(toneGood, "已安全启动独立 Claude 桌面分身实例")
			}
		})
	}()
}

func (d *DesktopUI) triggerPortSave(port int, auto bool) {
	if d.busy {
		return
	}
	d.busy = true
	d.progress("正在检测代理通道…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		snap, err := d.ctrl.UpdatePortPreference(ctx, port, auto)
		d.dispatchUI(func() {
			d.busy = false
			d.applySnapshot(snap)
			if err != nil {
				d.report(toneBad, "保存失败："+err.Error())
			} else if auto {
				d.report(toneGood, fmt.Sprintf("已切换为自动识别端口 (127.0.0.1:%d)", snap.ProxyPort))
			} else {
				d.report(toneGood, fmt.Sprintf("已锁定本地端口 127.0.0.1:%d", port))
			}
		})
	}()
}

func (d *DesktopUI) triggerTimezoneChange(mode string) {
	if d.busy {
		return
	}
	d.tzMode = mode
	d.busy = true
	d.progress("正在更新虚拟时区设置…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		snap, err := d.ctrl.UpdateTimezoneMode(ctx, mode)
		d.dispatchUI(func() {
			d.busy = false
			d.applySnapshot(snap)
			if err != nil {
				d.report(toneBad, "时区保存失败："+err.Error())
			} else if mode == core.TimezoneSystem {
				d.report(toneNeutral, "已切换为保持电脑系统默认时区")
			} else if mode == core.TimezoneAuto {
				d.report(toneGood, fmt.Sprintf("已开启自动匹配节点时区 → %s", snap.EffectiveTimezone))
			} else {
				d.report(toneGood, fmt.Sprintf("已固定 Claude 运行时区 → %s", snap.EffectiveTimezone))
			}
		})
	}()
}

func (d *DesktopUI) triggerPolicyToggle(key string, enabled bool) {
	if d.busy {
		return
	}
	d.busy = true
	d.progress("正在更新守护策略…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		snap, err := d.ctrl.UpdateGuardPolicy(ctx, key, enabled)
		d.dispatchUI(func() {
			d.busy = false
			d.applySnapshot(snap)
			if err != nil {
				d.report(toneBad, "策略更新失败："+err.Error())
				return
			}
			d.report(toneGood, "守护策略已更新")
		})
	}()
}

func (d *DesktopUI) triggerRefresh() {
	if d.busy {
		return
	}
	d.busy = true
	d.progress("正在刷新网络与出口状态…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		snap := d.ctrl.RefreshStatus(ctx)
		d.dispatchUI(func() {
			d.busy = false
			d.applySnapshot(snap)
			d.progress("状态已更新")
		})
	}()
}

func (d *DesktopUI) triggerSelfTest() {
	if d.busy {
		return
	}
	d.busy, d.testing = true, true
	d.progress("正在执行五合一防漏与节点纯净度自检…")
	start := time.Now()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		res := d.ctrl.RunSelfTest(ctx)
		d.dispatchUI(func() {
			d.busy, d.testing = false, false
			d.lastTest = &res
			d.lastTestAt = time.Now().Format("15:04:05")
			d.lastTestDuration = time.Since(start)
			switch {
			case res.DirectVerified && !res.DirectLeakBlocked:
				d.report(toneBad, "自检未通过："+res.DirectDetail)
			case !res.RouteConsistent:
				d.report(toneBad, res.RouteDetail)
			case !res.DirectVerified:
				d.report(toneWarn, "裸连阻断未验证 · "+res.DirectDetail)
			case res.ProxyPassOK:
				d.report(toneGood, "自检通过 · 裸连已阻断 · "+res.ProxyDetail)
			case res.ExitRestricted:
				d.report(toneBad, "裸连已阻断 · "+res.ProxyDetail)
			default:
				d.report(toneWarn, "裸连已阻断 · "+res.ProxyDetail)
			}
		})
	}()
}

func (d *DesktopUI) triggerOpenClaude() {
	if d.busy {
		return
	}
	d.busy = true
	d.progress("正在核验代理出口并启动 Claude…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		err := d.ctrl.OpenClaudeDesktop(ctx)
		d.dispatchUI(func() {
			d.busy = false
			if err != nil {
				d.report(toneBad, "已阻止启动："+err.Error())
			} else {
				d.report(toneGood, "已按防直连与虚拟时区参数安全启动 Claude 桌面客户端")
			}
		})
	}()
}

func (d *DesktopUI) triggerUninstall() {
	if d.busy {
		return
	}
	d.busy = true
	d.progress("正在还原配置…")
	go func() {
		_ = d.ctrl.UninstallAll()
		snap := d.ctrl.RefreshStatus(context.Background())
		d.dispatchUI(func() {
			d.busy = false
			d.events = nil
			d.profiles = nil
			d.applySnapshot(snap)
			d.report(toneNeutral, "已还原全部终端、编辑器与本地配置")
		})
	}()
}
