package uiapp

import (
	"context"
	"errors"
	"fmt"
	"image"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/egoist/mygo"
	_ "github.com/egoist/mygo/locales/zh-Hans"
	"github.com/egoist/mygo/ui"

	"furci/internal/core"
	"furci/internal/platform"
)

const (
	PanelWidth  = 800
	PanelHeight = 640

	minPanelWidth  = 720
	minPanelHeight = 520

	sidebarWidth = 196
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
	id, title string
	icon      *ui.SVG
}

// navGroups are the sidebar's pages, in groups set apart by a little space.
var navGroups = [][]navEntry{
	{
		{pageOverview, "概览", NavOverviewSVG},
		{pageNetwork, "网络", NavNetworkSVG},
	},
	{
		{pageProfiles, "分身", NavProfilesSVG},
		{pageGuard, "防护", NavGuardSVG},
		{pageDiag, "诊断", NavDiagSVG},
	},
	{
		{pageSystem, "系统", NavSystemSVG},
	},
}

var navOrder = func() []navEntry {
	var all []navEntry
	for _, g := range navGroups {
		all = append(all, g...)
	}
	return all
}()

// logEvent is a line of the event log.
type logEvent struct {
	at      time.Time
	tone    tone
	blocked bool // the guard recorded that it blocked something
	text    string
}

// DesktopUI manages the system tray icon, native context menu, and the control window.
type DesktopUI struct {
	ctrl       *platform.Controller
	postUI     func(func()) // main-thread scheduler, defaults to mygo.App.WhenReady
	win        *mygo.Window
	tray       *mygo.Tray
	quitting   bool
	startShown bool

	// UI-thread state
	page                  string
	snap                  core.StatusSnapshot
	hasSnap               bool
	snapAt                time.Time
	cfg                   core.Config
	switchOn              bool
	channelSeg            int // 0 = 本地代理, 1 = 专属 IP
	portMode              int // 0 = 自动识别, 1 = 手动指定
	portInput             string
	tzMode                string
	localeOn              bool
	autoStartOn           bool
	guardDeskOn           bool
	ideProtectOn          bool
	fastLaunchOn          bool
	autoUpdateOn          bool
	kernelAutoTaskOn      bool
	allowClaudeOnlyOn     bool
	updateURLInput        string
	savedUpdateURL        string
	savedUpdatePubKey     string
	profiles              []core.AccountProfile
	busy                  bool
	testing               bool
	feedback              string
	feedbackTone          tone
	noticeSeq             int  // bumped by every progress or report
	noticeShown           int  // the noticeSeq last shown as a toast
	noticeBusy            bool // the toast showing is a progress one
	events                []logEvent
	guardEvents           []logEvent // the guard's records, see allEvents
	guardReadAt           time.Time
	eventKind             int // which of eventKinds the diagnostics page shows
	lastTest              *core.SelfTestResult
	lastTestAt            string
	lastTestDuration      time.Duration
	history               []core.SelfTestRecord // self-test results, newest first
	confirmUninstall      bool
	confirmDelete         bool
	deleteTarget          core.AccountProfile
	confirmRestartClaude  bool
	confirmQuitWithClaude bool
	confirmRestartUpdate  bool
	confirmDownloadUpdate bool
	review                updateReview
	updateError           string
	showUpdateHistory     bool
	releaseIndex          int
	cutOff                string // whom the quit being confirmed cuts off, see cutOffByQuit
	duetStopped           bool   // the quit being confirmed lets Claude Duet go on, which Furci has stopped
	restartCutOff         string // whom the update restart being confirmed cuts off
	restartDuetStopped    bool   // Claude Duet is stopped while confirming an update restart
	openedLink            string // the copied link that triggerOpenBrowser opened last
	restartPromptTitle    string
	restartPromptBody     string
	restartPromptConfirm  string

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
	upPoolLines        string
	upPoolConfigured   bool
	upPoolCount        int
	upClearPool        bool
	upAllowClaudeOnly  bool
	upProtoSeg         int // 0=自动, 1=HTTP, 2=SOCKS5, 3=HTTPS, 4=SOCKS5 TLS
	upDialSeg          int // 0=智能兼容, 1=借道梯子, 2=强制直连
	upDialDirty        bool
	upAdvanced         bool
	modalBusy          bool
	modalFeedback      string
	modalLevel         int
	upTest             *core.UpstreamTestResult // the last test of the draft, shown as a card

	// First-use guide (onboarding.go)
	obDone            bool   // finished or skipped in this run
	obDraftLoaded     bool   // the editor's draft was loaded for it
	obParsed          bool   // the pasted code was recognized
	obAction          string // "parse", "test" or "save": which step the editor's feedback belongs to
	obEnableAfterSave bool   // turn protection on once the node is saved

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
	effUpdateURL, _ := core.ResolveEffectiveUpdateSettings(cfg.UpdateURL, cfg.UpdatePublicKey)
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
		fastLaunchOn:      cfg.FastTerminalLaunchEnabled(),
		autoUpdateOn:      cfg.AutoUpdateEnabled(),
		kernelAutoTaskOn:  cfg.KernelAutoTask,
		allowClaudeOnlyOn: cfg.AllowClaudeOnly,
		updateURLInput:    effUpdateURL,
		savedUpdateURL:    effUpdateURL,
		savedUpdatePubKey: cfg.UpdatePublicKey,
		profiles:          profs,
		events:            loadEventLog(),
		history:           core.LoadSelfTestRecords(),
	}
	d.loadUpstreamDraft(cfg)
	return d
}

// Preview describes one offscreen rendering of the control window.
type Preview struct {
	Snap                  core.StatusSnapshot
	Page                  string
	PortMode              int
	Feedback              string
	Tone                  int // 0 = neutral, 1 = success, 2 = warning, 3 = danger
	Dark                  bool
	OpenUpstreamModal     bool
	BundledUpstream       bool
	AdvancedOpen          bool
	PoolDraftLines        string
	OpenProfileModal      bool
	ConfirmRestartClaude  bool
	ConfirmQuitWithClaude bool
	ConfirmRestartUpdate  bool
	CutOff                string
	DuetStopped           bool
	Profiles              []core.AccountProfile
	Test                  *core.SelfTestResult
	UpstreamTest          *core.UpstreamTestResult // shown in the node editor, or in the first-use guide
	OnboardingLine        string                   // a code pasted into the first-use guide
	Events                [][3]string              // time, tone ("ok"/"warn"/"err"/""), text
	GuardEvents           []core.GuardEvent        // newest first, listed with Events on the diagnostics page
	EventKind             int                      // which of eventKinds that page shows
	History               []core.SelfTestRecord
	Width                 int
	Height                int
}

// displayLocalProxyPort returns the detected upstream local proxy port for UI display
// and input defaults, never returning Furci's own guard relay port range (17890–17899).
func displayLocalProxyPort(snap core.StatusSnapshot) int {
	if snap.LocalChainPort > 0 && !core.IsGuardRelayPort(snap.LocalChainPort) {
		return snap.LocalChainPort
	}
	if snap.ProxyPort > 0 && !core.IsGuardRelayPort(snap.ProxyPort) {
		return snap.ProxyPort
	}
	return 0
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
	pport := displayLocalProxyPort(pv.Snap)
	if pport <= 0 {
		pport = 7890
	}
	d := &DesktopUI{
		page:                  pv.Page,
		snap:                  pv.Snap,
		hasSnap:               true,
		cfg:                   core.DefaultConfig(),
		switchOn:              pv.Snap.Enabled,
		channelSeg:            cseg,
		portMode:              pv.PortMode,
		portInput:             strconv.Itoa(pport),
		tzMode:                tzm,
		localeOn:              pv.Snap.LocaleAlign,
		autoStartOn:           pv.Snap.AutoStart,
		guardDeskOn:           pv.Snap.GuardDesktopLaunch,
		ideProtectOn:          pv.Snap.ProtectIDEExtensions,
		fastLaunchOn:          pv.Snap.FastTerminalLaunch,
		autoUpdateOn:          pv.Snap.AutoUpdate,
		kernelAutoTaskOn:      pv.Snap.KernelAutoTask,
		allowClaudeOnlyOn:     pv.Snap.AllowClaudeOnly,
		updateURLInput:        pv.Snap.UpdateURL,
		savedUpdateURL:        pv.Snap.UpdateURL,
		profiles:              pv.Profiles,
		feedback:              pv.Feedback,
		feedbackTone:          tone(pv.Tone),
		lastTest:              pv.Test,
		history:               pv.History,
		confirmRestartClaude:  pv.ConfirmRestartClaude,
		confirmQuitWithClaude: pv.ConfirmQuitWithClaude,
		confirmRestartUpdate:  pv.ConfirmRestartUpdate,
		review:                reviewOf(pv.Snap),
		restartCutOff:         pv.CutOff,
		restartDuetStopped:    pv.DuetStopped,
		cutOff:                pv.CutOff,
		duetStopped:           pv.DuetStopped,
		restartPromptTitle:    "重启 Claude 以切换代理？",
		restartPromptBody:     "当前打开的 Claude 仍在使用 http://127.0.0.1:7890，需要重启才能切换到 http://127.0.0.1:17890（独立账号分身不受影响）。",
		restartPromptConfirm:  "重启并切换",
		showUpstreamModal:     pv.OpenUpstreamModal,
		upBundled:             pv.BundledUpstream,
		upAdvanced:            pv.AdvancedOpen,
		upBackupConfigured:    pv.Snap.BackupConfigured,
		upPoolLines:           pv.PoolDraftLines,
		upPoolConfigured:      pv.Snap.PoolCount > 0,
		upPoolCount:           pv.Snap.PoolCount,
		upAllowClaudeOnly:     pv.Snap.AllowClaudeOnly,
		upLabel:               "美西原生独享",
		upHost:                "us-west.isp.example",
		upPort:                "10002",
		upUser:                "example",
		showProfileModal:      pv.OpenProfileModal,
		profName:              "工作账号",
		profChanSeg:           1,
		profTZMode:            core.TimezoneAuto,
		profUpstreamLabel:     "美东原生独享",
	}
	if pv.BundledUpstream {
		d.upHost = ""
		d.upPort = ""
		d.upUser = ""
		d.upPass = ""
	}
	d.upTest = pv.UpstreamTest
	if pv.OnboardingLine != "" {
		d.obDraftLoaded = true
		d.upQuickLine = pv.OnboardingLine
		d.obParsed = true
		d.obAction = "parse"
		d.modalFeedback, d.modalLevel = "已识别激活码：美西原生独享 · 到期 2027-01-31", 1
	}
	if d.page == "" {
		d.page = pageOverview
	}
	if pv.Feedback != "" {
		d.noticeSeq = 1
	}
	if pv.Test != nil {
		d.lastTestAt, d.lastTestDuration = pv.Snap.UpdatedAt, 1240*time.Millisecond
	}
	now := time.Now()
	for _, e := range pv.Events {
		tn := map[string]tone{"ok": toneGood, "warn": toneWarn, "err": toneBad}[e[1]]
		at, _ := time.ParseInLocation(time.DateTime, now.Format(time.DateOnly)+" "+e[0], time.Local)
		d.events = append(d.events, logEvent{at: at, tone: tn, text: e[2]})
	}
	d.guardEvents, d.guardReadAt = guardLog(pv.GuardEvents, now), now.Add(time.Hour) // never this computer's
	d.eventKind = pv.EventKind
	view := d.View
	if pv.Dark {
		view = func(c *ui.Context) {
			c.SetTheme(ui.DarkTheme())
			d.View(c)
		}
	}
	w, h := pv.Width, pv.Height
	if w <= 0 {
		w = PanelWidth
	}
	if h <= 0 {
		h = PanelHeight
	}
	return ui.Render(view, w, h, 2.0)
}

func protoToSeg(proto string) int {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case core.UpstreamProtoHTTP:
		return 1
	case core.UpstreamProtoSOCKS5:
		return 2
	case core.UpstreamProtoHTTPS:
		return 3
	case core.UpstreamProtoSOCKS5S:
		return 4
	default:
		return 0
	}
}

func dialToSeg(mode string) int {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case core.DialChain:
		return 1
	case core.DialDirect:
		return 2
	default:
		return 0
	}
}

func (d *DesktopUI) loadUpstreamDraft(cfg core.Config) {
	u := cfg.Upstream
	d.upAllowClaudeOnly = cfg.AllowClaudeOnly
	d.upBackupLine = ""
	d.upBackupConfigured = cfg.BackupUpstream.IsValid()
	d.upClearBackup = false
	d.upPoolLines = ""
	d.upPoolCount = len(cfg.UpstreamPool)
	d.upPoolConfigured = d.upPoolCount > 0
	d.upClearPool = false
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
	d.upProtoSeg = protoToSeg(u.Protocol)
	d.upDialSeg = dialToSeg(u.DialMode)
	d.upDialDirty = false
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
		d.upProtoSeg = protoToSeg(u.Protocol)
		d.upDialSeg = dialToSeg(u.DialMode)
		d.upDialDirty = false
		return
	}
	d.upBundled = false
	d.upHost = u.Host
	d.upPort = strconv.Itoa(u.Port)
	d.upUser = u.Username
	d.upPass = u.Password
	d.upProtoSeg = protoToSeg(u.Protocol)
}

func (d *DesktopUI) selectedProtoMode() string {
	switch d.upProtoSeg {
	case 1:
		return core.UpstreamProtoHTTP
	case 2:
		return core.UpstreamProtoSOCKS5
	case 3:
		return core.UpstreamProtoHTTPS
	case 4:
		return core.UpstreamProtoSOCKS5S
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

// dialModeFor returns the dial mode to save node u with. An activation code comes with the mode its
// seller chose. A plain line has none, and gets the one the editor shows: saved as anything else, a
// node could be dialed directly while the editor says it goes through the local proxy.
func (d *DesktopUI) dialModeFor(u core.UpstreamConfig) string {
	switch {
	case !u.Bundled:
		return d.selectedDialMode()
	case strings.TrimSpace(u.DialMode) == "":
		return core.DialAuto
	default:
		return u.DialMode
	}
}

// withDialMode returns a copy of nodes with the plain ones on mode, and whether that changes any. It
// is for nodes saved earlier, when the user picks another mode and leaves their field empty.
func withDialMode(nodes []core.UpstreamConfig, mode string) ([]core.UpstreamConfig, bool) {
	out := append([]core.UpstreamConfig(nil), nodes...)
	changed := false
	for i := range out {
		if !out[i].Bundled && out[i].DialMode != mode {
			out[i].DialMode = mode
			changed = true
		}
	}
	return out, changed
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
			if d.upDialDirty {
				u.DialMode = d.selectedDialMode()
			} else if strings.TrimSpace(u.DialMode) == "" {
				u.DialMode = core.DialAuto
			}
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
			if d.upDialDirty {
				u.DialMode = d.selectedDialMode()
			}
			return u, nil
		}
	}
	host := strings.TrimSpace(d.upHost)
	port, err := strconv.Atoi(strings.TrimSpace(d.upPort))
	if host == "" || err != nil || port <= 0 || port > 65535 {
		return core.UpstreamConfig{}, fmt.Errorf("请粘贴 cg1:// 激活码或填写有效的主机地址与端口号")
	}
	u := core.UpstreamConfig{
		Protocol: d.selectedProtoMode(),
		Host:     host,
		Port:     port,
		Username: strings.TrimSpace(d.upUser),
		Password: d.upPass,
		Label:    strings.TrimSpace(d.upLabel),
		DialMode: d.selectedDialMode(),
		Bundled:  false,
	}
	// The editor has no fields for these two. They belong to the server.
	if saved := core.LoadConfig().Upstream; saved.Port == port && strings.EqualFold(strings.TrimSpace(saved.Host), host) {
		u.SNI, u.SPKIPin = saved.SNI, saved.SPKIPin
	}
	return u, nil
}

func (d *DesktopUI) openUpstreamEditor() {
	cfg := core.LoadConfig()
	d.loadUpstreamDraft(cfg)
	d.upQuickLine = ""
	d.upDialDirty = false
	d.modalFeedback = ""
	d.modalLevel = 0
	d.upTest = nil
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
	d.events, d.guardEvents = nil, nil
	_ = os.Remove(eventLogPath())
	core.ClearEvents()
}

func (d *DesktopUI) Ready() {
	mygo.App.SetLocale("zh-Hans")

	var err error
	d.tray, err = mygo.NewTray(mygo.TrayOptions{
		Icon:           TrayIconPNG(d.switchOn),
		IconIsTemplate: runtime.GOOS == "darwin",
		ToolTip:        "Furci 防直连保护",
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

	d.ctrl.SetOnUpdate(d.receiveSnapshot)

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

// runTrayAction executes a tray/menu action on the UI thread and invalidates any open
// window so state changes repaint immediately even when the window is already visible.
func (d *DesktopUI) runTrayAction(fn func()) {
	run := func() {
		fn()
		if d.win != nil && !d.win.IsDestroyed() {
			d.win.Invalidate()
		}
	}
	if mygo.App.IsReady() {
		d.dispatchUI(run)
		return
	}
	run()
}

// dispatchUI runs fn on the main thread, which owns all UI state, and redraws
// the window if one is open. Background goroutines never mutate DesktopUI directly.
func (d *DesktopUI) dispatchUI(fn func()) {
	post := d.postUI
	if post == nil {
		post = mygo.App.WhenReady
	}
	post(func() {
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
		Title:             "Furci",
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
	// A new window starts without the toasts of the last one: their news,
	// told meanwhile by system notifications, is stale.
	d.noticeShown = d.noticeSeq
	win.OnClosed(func() {
		d.win = nil
		if runtime.GOOS == "darwin" && d.tray != nil && !d.quitting {
			mygo.App.SetActivationPolicy(mygo.ActivationPolicyAccessory)
		}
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

func (d *DesktopUI) receiveSnapshot(snap core.StatusSnapshot) {
	d.dispatchUI(func() { d.applySnapshot(snap) })
}

func (d *DesktopUI) applySnapshot(snap core.StatusSnapshot) {
	// A byte count does not change proxy settings, form drafts or tray icons.
	if snap.UpdateProgressOnly {
		if d.snap.UpdateBusy && d.snap.UpdateManifestID == snap.UpdateManifestID {
			d.snap.UpdateDetail, d.snap.UpdateStatus = snap.UpdateDetail, snap.UpdateStatus
		}
		return
	}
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
	if d.portMode == 0 && snap.ChannelMode != core.ChannelUpstream {
		if lp := displayLocalProxyPort(snap); lp > 0 {
			d.portInput = strconv.Itoa(lp)
		}
	}
	if snap.TimezoneMode != "" {
		d.tzMode = snap.TimezoneMode
	}
	d.localeOn = snap.LocaleAlign
	d.autoStartOn = snap.AutoStart
	d.guardDeskOn = snap.GuardDesktopLaunch
	d.ideProtectOn = snap.ProtectIDEExtensions
	d.fastLaunchOn = snap.FastTerminalLaunch
	d.autoUpdateOn = snap.AutoUpdate
	d.kernelAutoTaskOn = snap.KernelAutoTask
	d.allowClaudeOnlyOn = snap.AllowClaudeOnly
	effURL, _ := core.ResolveEffectiveUpdateSettings(d.cfg.UpdateURL, d.cfg.UpdatePublicKey)
	if snap.UpdateURL != "" && effURL == "" {
		effURL = snap.UpdateURL
	}
	if d.updateURLInput == d.savedUpdateURL {
		d.updateURLInput = effURL
	}
	d.savedUpdateURL = effURL
	d.savedUpdatePubKey = d.cfg.UpdatePublicKey

	if had {
		switch {
		case !prev.ClaudeAppFrozen && snap.ClaudeAppFrozen:
			if r := strings.TrimSpace(snap.FreezeReason); r != "" {
				d.logEvent(toneBad, "已急停暂停 Claude："+r)
			} else {
				d.logEvent(toneBad, "检测到节点异常或断开，已急停冻结 Claude 桌面端")
			}
		case prev.ClaudeAppFrozen && !snap.ClaudeAppFrozen:
			d.logEvent(toneGood, "安全代理出口已恢复，Claude 桌面端已自动唤醒")
		}
		prevWS := strings.ToLower(strings.TrimSpace(prev.WatchdogState))
		currWS := strings.ToLower(strings.TrimSpace(snap.WatchdogState))
		if snap.Enabled && prev.Enabled && prevWS != "degraded" && currWS == "degraded" {
			if r := strings.TrimSpace(snap.RouteDiagReason); r != "" {
				d.logEvent(toneWarn, "通道暂不可用，网关已暂停新连："+r)
			} else {
				d.logEvent(toneWarn, "通道暂不可用，网关已暂停新连")
			}
		}
		if snap.Enabled && prev.Enabled {
			switch {
			case prev.ProxyPortOpen && !snap.ProxyPortOpen:
				d.logEvent(toneWarn, "代理通道已断开，已阻断 Claude 联网")
			case !prev.ProxyPortOpen && snap.ProxyPortOpen:
				if path := strings.TrimSpace(snap.RoutePathSummary); path != "" {
					d.logEvent(toneGood, "代理通道已恢复："+path)
				} else {
					d.logEvent(toneGood, fmt.Sprintf("代理通道已恢复监听 (127.0.0.1:%d)", snap.ProxyPort))
				}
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
	d.noticeSeq++
}

func (d *DesktopUI) report(tn tone, text string) {
	d.feedback, d.feedbackTone = text, tn
	d.noticeSeq++
	d.logEvent(tn, text)
	if d.win == nil || d.win.IsDestroyed() || !d.win.IsVisible() {
		title := map[tone]string{toneGood: "Furci ✓", toneWarn: "Furci · 注意", toneBad: "Furci · 注意"}[tn]
		if title == "" {
			title = "Furci"
		}
		if mygo.NotificationsSupported() {
			_ = mygo.NewNotification(mygo.NotificationOptions{Title: title, Body: text}).Show()
		}
	}
}

func (d *DesktopUI) logEvent(tn tone, text string) {
	now := time.Now()
	d.events = append(d.events, logEvent{at: now, tone: tn, text: text})
	if len(d.events) > maxEvents {
		d.events = d.events[len(d.events)-maxEvents:]
	}
	appendEventLog(now, tn, text)
}

func (d *DesktopUI) trayStatusLine() string {
	if !d.snap.Enabled {
		return "Furci：未启用保护"
	}
	ws := strings.ToLower(strings.TrimSpace(d.snap.WatchdogState))
	if d.snap.ClaudeAppFrozen || ws == "frozen" {
		if r := strings.TrimSpace(d.snap.FreezeReason); r != "" {
			return "Furci：已急停暂停 Claude · " + r
		}
		if ws == "frozen" {
			return "Furci：已急停暂停 Claude"
		}
		return "Furci：急停保护中（已暂停发包）"
	}
	if ws == "settling" {
		return "Furci：网络切换过渡中"
	}
	if ws == "degraded" {
		return "Furci：通道暂不可用 · 网关已暂停新连"
	}
	if !d.snap.ProxyPortOpen {
		return "Furci：已开启（通道未就绪，已阻断联网）"
	}
	if d.snap.ExitReachable {
		tag := "保护中"
		if d.snap.ChannelMode == core.ChannelUpstream {
			tag = "专属IP"
		} else if app := strings.TrimSpace(d.snap.ProxyAppName); app != "" {
			tag = app
		}
		return fmt.Sprintf("Furci：%s · %s (%s)", tag, d.snap.ExitCountryName, d.snap.DisplayExitIP())
	}
	if r := strings.TrimSpace(d.snap.RouteDiagReason); r != "" {
		return "Furci：已开启 · " + r
	}
	return "Furci：已开启 · " + d.snap.StatusNote
}

// cutOffByQuit names the Claudes that go online through Furci and would lose their connection if
// it quit now, or returns "" if there are none.
func (d *DesktopUI) cutOffByQuit() string {
	var who []string
	if d.snap.Enabled && d.snap.ClaudeAppRunning {
		who = append(who, "Claude 桌面端")
	}
	if d.ctrl != nil {
		terminals, editors := d.ctrl.ClaudeSessions()
		if terminals > 0 {
			who = append(who, fmt.Sprintf("终端里的 %d 个 Claude", terminals))
		}
		if editors > 0 {
			who = append(who, fmt.Sprintf("编辑器里的 %d 个 Claude", editors))
		}
		if d.snap.Enabled && d.ctrl.BrowserRunning() {
			who = append(who, "Claude 网页版")
		}
	}
	return strings.Join(who, "、")
}

// quitResumesDuet reports whether Claude Duet, which Furci has stopped, would go on if Furci quit.
func (d *DesktopUI) quitResumesDuet() bool {
	return d.ctrl != nil && d.ctrl.DuetStopped()
}

// ShouldConfirmQuit reports whether quitting Furci right now would cut off a running Claude, in
// its desktop app, a terminal or an editor, or let a stopped one go on, and requires user confirmation.
func (d *DesktopUI) ShouldConfirmQuit() bool {
	return d.cutOffByQuit() != "" || d.quitResumesDuet()
}

// quitWarning is the text of the dialogs that confirm a quit, or a restart into an update. The new
// version takes over a stopped Claude Duet, so quitting warns that Duet will resume while restarting
// explains that Duet stays paused until the updated version checks its exit.
func (d *DesktopUI) quitWarning(restart bool) string {
	const duetQuit = "Claude Duet 正被 Furci 暂停。退出后它会恢复联网，可能用真实 IP 或受限地区的节点访问 Claude。要避免这样，请先按 Option + Command + Esc 强制退出 Claude Duet。"
	const duetRestart = "Claude Duet 正被 Furci 暂停，重启更新期间会保持暂停，待新版本启动后再自动核对出口。"
	if restart {
		if d.restartCutOff == "" && d.restartDuetStopped {
			return duetRestart
		}
		return d.cutOffWarning(true)
	}
	if !d.duetStopped {
		return d.cutOffWarning(false)
	}
	if d.cutOff == "" {
		return duetQuit
	}
	return d.cutOffWarning(false) + "\n\n" + duetQuit
}

func (d *DesktopUI) cutOffWarning(restart bool) string {
	who := d.cutOff
	if restart && d.restartCutOff != "" {
		who = d.restartCutOff
	}
	if who == "" {
		who = "Claude"
	}
	if strings.HasSuffix(who, "Claude") {
		who += " "
	}
	if restart {
		return who + "正在通过 Furci 联网，重启时会断网几秒，正在跑的任务可能中断。"
	}
	return who + "正在通过 Furci 联网，退出后会立即断网，正在跑的任务会中断。"
}

// IsQuitting reports whether an exit or update relaunch has already been confirmed.
func (d *DesktopUI) IsQuitting() bool {
	return d.quitting
}

func (d *DesktopUI) hasOpenModal() bool {
	return d.showUpstreamModal || d.showProfileModal ||
		d.confirmUninstall || d.confirmDelete ||
		d.confirmRestartClaude || d.confirmQuitWithClaude ||
		d.confirmRestartUpdate || d.confirmDownloadUpdate || d.showUpdateHistory
}

func (d *DesktopUI) focusConfirmWindow() {
	if !mygo.App.IsReady() {
		return
	}
	if d.win == nil || d.win.IsDestroyed() || !d.win.IsVisible() {
		d.ShowWindow()
	} else {
		d.win.Invalidate()
		mygo.App.Focus()
	}
}

func (d *DesktopUI) requestQuit() {
	if d.quitting {
		return
	}
	if d.confirmDownloadUpdate || d.confirmRestartUpdate || d.showUpdateHistory || d.confirmQuitWithClaude {
		d.focusConfirmWindow()
		return
	}
	cutOff, duetStopped := d.cutOffByQuit(), d.quitResumesDuet()
	if cutOff != "" || duetStopped {
		d.cutOff, d.duetStopped = cutOff, duetStopped
		d.confirmQuitWithClaude = true
		d.focusConfirmWindow()
		return
	}
	d.quitting = true
	mygo.App.Quit()
}

// RequestQuit triggers a guarded quit on the UI thread (confirming if that cuts off a Claude).
func (d *DesktopUI) RequestQuit() {
	d.dispatchUI(d.requestQuit)
}

// TriggerRefresh triggers a status refresh on the UI thread.
func (d *DesktopUI) TriggerRefresh() {
	d.dispatchUI(d.triggerRefresh)
}

func (d *DesktopUI) handleCloseShortcut() {
	if d.hasOpenModal() {
		return
	}
	d.closeWindowToTray()
}

// HandleCloseShortcut closes the window to the tray on the UI thread when no modal is open.
func (d *DesktopUI) HandleCloseShortcut() {
	d.dispatchUI(d.handleCloseShortcut)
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
				d.runTrayAction(func() {
					d.triggerTimezoneChange(val)
				})
			},
		})
	}

	localLabel := "复用本地代理软件"
	if app := strings.TrimSpace(d.snap.ProxyAppName); app != "" {
		localLabel = "复用 " + app
	}

	chanItems := []*mygo.MenuItem{
		{
			Label:   localLabel,
			Type:    mygo.MenuItemRadio,
			Checked: d.snap.ChannelMode != core.ChannelUpstream,
			Click: func(*mygo.MenuItem, *mygo.Window) {
				d.runTrayAction(func() {
					d.triggerChannelChange(core.ChannelLocal)
				})
			},
		},
		{
			Label:   "使用专属静态 IP",
			Type:    mygo.MenuItemRadio,
			Checked: d.snap.ChannelMode == core.ChannelUpstream,
			Click: func(*mygo.MenuItem, *mygo.Window) {
				d.runTrayAction(func() {
					if !d.snap.UpstreamConfigured {
						d.page = pageNetwork
						d.openUpstreamEditor()
						if mygo.App.IsReady() {
							d.ShowWindow()
						}
						return
					}
					d.triggerChannelChange(core.ChannelUpstream)
				})
			},
		},
		mygo.Separator(),
		{
			Label: "配置专属静态 IP…",
			Click: func(*mygo.MenuItem, *mygo.Window) {
				d.runTrayAction(func() {
					d.page = pageNetwork
					d.openUpstreamEditor()
					if mygo.App.IsReady() {
						d.ShowWindow()
					}
				})
			},
		},
	}

	return mygo.NewMenu([]*mygo.MenuItem{
		{Label: d.trayStatusLine(), Disabled: true},
		mygo.Separator(),
		{Label: toggleLabel, Click: func(*mygo.MenuItem, *mygo.Window) {
			d.runTrayAction(func() {
				d.triggerToggle(!d.snap.Enabled)
			})
		}},
		{Label: "连接通道", Submenu: chanItems},
		{Label: "虚拟时区", Submenu: tzItems},
		{
			Label:   "开机自动启动",
			Type:    mygo.MenuItemCheckbox,
			Checked: d.snap.AutoStart,
			Click: func(*mygo.MenuItem, *mygo.Window) {
				d.runTrayAction(func() {
					d.triggerPolicyToggle("autoStart", !d.snap.AutoStart)
				})
			},
		},
		mygo.Separator(),
		{Label: "安全打开 Claude", Click: func(*mygo.MenuItem, *mygo.Window) {
			d.runTrayAction(d.triggerOpenClaude)
		}},
		{Label: "登录 / 网页版", Click: func(*mygo.MenuItem, *mygo.Window) {
			d.runTrayAction(d.triggerOpenBrowser)
		}},
		{Label: "打开 Duet", Hidden: !d.snap.DuetAppInstalled, Click: func(*mygo.MenuItem, *mygo.Window) {
			d.runTrayAction(d.triggerOpenDuet)
		}},
		{Label: "打开 Duet（网页版）", Click: func(*mygo.MenuItem, *mygo.Window) {
			d.runTrayAction(d.triggerOpenDuetWeb)
		}},
		profilesMenu(d.profiles, d.busy, func(id string) {
			d.runTrayAction(func() {
				d.triggerLaunchProfile(id)
			})
		}),
		{Label: "运行防漏自检", Click: func(*mygo.MenuItem, *mygo.Window) {
			d.runTrayAction(func() {
				d.page = pageDiag
				if mygo.App.IsReady() {
					d.ShowWindow()
				}
				d.triggerSelfTest()
			})
		}},
		{Label: "打开控制面板", Click: func(*mygo.MenuItem, *mygo.Window) {
			d.runTrayAction(func() {
				if mygo.App.IsReady() {
					d.ShowWindow()
				}
			})
		}},
		mygo.Separator(),
		d.trayUpdateItem(),
		{Label: "退出 Furci", Click: func(*mygo.MenuItem, *mygo.Window) {
			d.runTrayAction(d.requestQuit)
		}},
	})
}

// profilesMenu is the tray's submenu that starts a profile, as its button on the 分身 page does. It
// is hidden while there are none.
func profilesMenu(profiles []core.AccountProfile, busy bool, launch func(id string)) *mygo.MenuItem {
	items := make([]*mygo.MenuItem, 0, len(profiles))
	for _, prof := range profiles {
		items = append(items, &mygo.MenuItem{
			Label:    menuName(prof.Name, runtime.GOOS),
			Disabled: busy,
			Click: func(*mygo.MenuItem, *mygo.Window) {
				launch(prof.ID)
			},
		})
	}
	return &mygo.MenuItem{Label: "启动分身", Submenu: items, Hidden: len(items) == 0}
}

// menuName is a name the user chose as a menu shows it: on one line, a long one without its middle,
// as names that begin alike differ at the end. Windows would take a single & for the mark of a
// shortcut key.
func menuName(name, goos string) string {
	const longest, tail = 30, 10
	name = strings.Join(strings.Fields(name), " ")
	if r := []rune(name); len(r) > longest {
		name = string(r[:longest-1-tail]) + "…" + string(r[len(r)-tail:])
	}
	if goos == "windows" {
		name = strings.ReplaceAll(name, "&", "&&")
	}
	return name
}

// The tray opens the same release notes and decision as the window header.
func (d *DesktopUI) trayUpdateItem() *mygo.MenuItem {
	label, actionable := d.updateButtonLabel()
	return &mygo.MenuItem{
		Label:    label,
		Hidden:   label == "",
		Disabled: !actionable || d.busy,
		Click: func(*mygo.MenuItem, *mygo.Window) {
			d.runTrayAction(d.openUpdateReview)
		},
	}
}

func (d *DesktopUI) ShowWindow() {
	if runtime.GOOS == "darwin" && mygo.App.ActivationPolicy() != mygo.ActivationPolicyRegular {
		mygo.App.SetActivationPolicy(mygo.ActivationPolicyRegular)
	}
	win := d.ensureWindow()
	if !win.IsVisible() {
		win.Center()
	}
	win.Show()
	win.Invalidate()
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

	if !d.hasOpenModal() {
		if c.Shortcut(ui.Cmd, ui.KeyW) || c.Shortcut(0, ui.KeyEscape) {
			d.closeWindowToTray()
		}
		c.OnShortcut(ui.Cmd, ui.KeyQ, func() {
			d.requestQuit()
		})
	}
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
		"将关闭保护、移除终端与编辑器包装器、取消开机自启并清空本地设置。分身和「登录 / 网页版」里的登录状态也会删除，无法恢复。",
		"取消", "还原",
	); choice == 1 {
		d.triggerUninstall()
	}
	if choice := ui.AlertDialog(c, &d.confirmDelete,
		fmt.Sprintf("删除分身「%s」？", d.deleteTarget.Name),
		"它的独立会话目录会一并删除，登录状态无法恢复。",
		"取消", "删除",
	); choice == 1 {
		d.triggerDeleteProfile(d.deleteTarget.ID)
	}
	restartConfirmLabel := d.restartPromptConfirm
	if restartConfirmLabel == "" {
		restartConfirmLabel = "重启 Claude"
	}
	if choice := ui.AlertDialog(c, &d.confirmRestartClaude,
		d.restartPromptTitle,
		d.restartPromptBody,
		"取消", restartConfirmLabel,
	); choice == 1 {
		d.triggerRestartClaudeConfirmed()
	}
	if choice := ui.AlertDialog(c, &d.confirmQuitWithClaude,
		"确定退出 Furci？",
		d.quitWarning(false),
		"取消", "仍然退出",
	); choice == 1 {
		d.quitting = true
		mygo.App.Quit()
	}
	d.updateDialog(c, p)
	d.historyDialog(c, p)
	d.upstreamModal(c, p)
	d.profileModal(c, p)
	d.flushNotice(c)
	d.toasts(c, p)

	ui.Row(c).Fill().AlignItems(ui.Stretch).Children(func() {
		d.sidebar(c, p)
		ui.Column(c).Grow(1).Shrink(1).Children(func() {
			d.pageHeader(c, p)
			// Each page fades in as it opens. Only Enter plays: the page's
			// layout follows the window at once as it resizes.
			ui.Scroll(c.Key("scroll-"+d.page)).Grow(1).Padding(4, 28, 28, 28).Gap(sectionGap).
				Transition(ui.ElementTransition{Colors: true, Duration: 180 * time.Millisecond, Enter: &ui.Motion{Y: 6}}).
				Children(func() {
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
}

// noticeData is what a status toast needs for its look.
type noticeData struct {
	tone tone
	busy bool
}

// flushNotice shows the latest progress or result as the window's single
// status toast: a progress toast stays until its result replaces it.
func (d *DesktopUI) flushNotice(c *ui.Context) {
	stale := d.noticeBusy && !d.busy // its operation ended without news
	if d.noticeSeq == d.noticeShown && !stale {
		return
	}
	d.noticeShown = d.noticeSeq
	if (d.confirmRestartUpdate || d.confirmDownloadUpdate) && !d.busy {
		c.CloseToast("notice")
		d.noticeBusy = false
		return
	}
	msg := strings.TrimSpace(strings.TrimPrefix(d.feedback, "✓"))
	if msg == "" {
		return
	}
	timeout := 4 * time.Second
	switch {
	case d.busy:
		timeout = -1
	case d.feedbackTone == toneBad:
		timeout = 8 * time.Second
	case d.feedbackTone == toneWarn:
		timeout = 6 * time.Second
	}
	d.noticeBusy = d.busy
	c.AddToast(ui.Toast{ID: "notice", Title: msg, Timeout: timeout, Data: noticeData{tone: d.feedbackTone, busy: d.busy}})
}

// toasts draws status toasts centered over the page, above its bottom edge.
func (d *DesktopUI) toasts(c *ui.Context, p palette) {
	ui.ToastViewportBase(c, func(viewport ui.Element, toasts []ui.Toast) {
		viewport.Padding(0, 24, 22, sidebarWidth+24).AlignItems(ui.Center).Gap(8)
		for _, t := range toasts {
			nd, _ := t.Data.(noticeData)
			base, _ := p.tint(nd.tone)
			icon := map[tone]*ui.SVG{toneNeutral: InfoSVG, toneGood: PassSVG, toneWarn: WarnSVG, toneBad: FailSVG}[nd.tone]
			face := p.card
			if p.dark {
				face = p.fill
			}
			toast := ui.ToastBase(c, t)
			toast.Root.Row().MaxWidth(460).MinHeight(40).Gap(10).Padding(9, 16, 9, 13).Radius(12).AlignItems(ui.Center).
				Background(face).Border(1, p.cardEdge).Shadow(0, 10, 28, 0, ui.RGBA(0, 0, 0, 0.18)).
				Transition(ui.ElementTransition{Animation: &ui.Snappy, Colors: true, Enter: &ui.Motion{Y: 12, Scale: 0.97}, Exit: &ui.Motion{Y: 8}})
			toast.Root.Children(func() {
				if nd.busy {
					ui.Spinner(c).Size(15, 15).TextColor(p.accent).Shrink(0)
				} else {
					ui.Icon(c, icon).FontSize(17).TextColor(base).Shrink(0)
				}
				ui.Text(c, t.Title).FontSize(13).LineHeight(1.4).TextColor(p.label).MaxLines(2).Shrink(1)
			})
		}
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
	top := float32(20)
	if bar.Bottom > 0 {
		top = bar.Bottom + 14
	}
	sb := ui.Column(c).Width(sidebarWidth).Shrink(0).Background(p.sidebar).
		BorderWidth(0, 1, 0, 0).BorderColor(p.edge).Padding(top, 12, 14, 12).Gap(2)
	if bar.Height > 0 {
		sb.DragWindow()
	}
	sb.Children(func() {
		ui.Row(c).Gap(10).Padding(0, 6, 16, 6).AlignItems(ui.Center).Children(func() {
			ui.Box(c).Size(28, 28).Radius(7.5).Shrink(0).Shadow(0, 2, 6, 0, ui.RGBA(0, 0, 0, 0.18)).Children(func() {
				ui.Image(c, BrandMarkSVG).Size(28, 28)
			})
			ui.Text(c, "Furci").FontSize(15).FontWeight(bold).TextColor(p.label).SingleLine()
		})

		n := 0
		for gi, g := range navGroups {
			if gi > 0 {
				ui.Box(c).Height(12)
			}
			for _, e := range g {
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
	b := ui.ButtonBase(c).Key("nav-"+e.id).Label(e.title).Height(36).Padding(0, 10).Gap(10).Radius(8).
		AlignItems(ui.Center).Cursor(ui.CursorPointer).Tooltip(e.title + "  " + shortcutLabel(n))
	bg := ui.Transparent
	switch {
	case selected:
		bg = p.accent.Alpha(0.13)
	case b.Pressed():
		bg = p.hover.Mix(p.label, 0.05)
	case b.Hovered():
		bg = p.hover
	}
	b.Background(bg).Transition(ui.ElementTransition{Colors: true, Duration: 140 * time.Millisecond})

	iconCol, textCol, weight := p.secondary, p.secondary, 400
	if selected {
		iconCol, textCol, weight = p.accent, p.label, medium
	}
	b.Children(func() {
		ui.Icon(c, e.icon).FontSize(17).TextColor(iconCol)
		ui.Text(c, e.title).FontSize(textBody).FontWeight(weight).TextColor(textCol).SingleLine().Grow(1)
		if tn := d.navAlert(e.id); tn != toneNeutral {
			base, _ := p.tint(tn)
			ui.Box(c).Size(7, 7).Radius(4).Background(base)
		}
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
		if d.lastTest == nil {
			return toneNeutral
		}
		_, routeTone := d.routeCheckVerdict(d.lastTest)
		switch {
		case (d.lastTest.DirectVerified && !d.lastTest.DirectLeakBlocked) || routeTone == toneBad || d.lastTest.ExitRestricted:
			return toneBad
		case d.lastTest.Purity != nil && d.lastTest.Purity.Checked && d.lastTest.Purity.Score == 0:
			return toneBad
		case !d.lastTest.DirectVerified || routeTone == toneWarn || !d.lastTest.ProxyPassOK:
			return toneWarn
		}
	}
	return toneNeutral
}

// sidebarStatus is the protection state at a glance, on every page.
func (d *DesktopUI) sidebarStatus(c *ui.Context, p palette) {
	tn, short, _ := d.statusTone()
	base, fg := p.tint(tn)
	b := ui.ButtonBase(c).Key("sidebar-status").Label("防护状态："+short).Padding(10, 12).Gap(10).Radius(10).
		AlignItems(ui.Center).Cursor(ui.CursorPointer)
	bg := b.AnimateColor("bg", base.Alpha(0.1), colorEase)
	if b.Hovered() {
		bg = base.Alpha(0.16)
	}
	b.Background(bg).Children(func() {
		dot := ui.Box(c).Size(8, 8).Radius(4).Shrink(0)
		dot.Background(dot.AnimateColor("dot", base, colorEase))
		ui.Column(c).Grow(1).Shrink(1).Gap(2).Children(func() {
			ui.Text(c, short).FontSize(13).FontWeight(medium).TextColor(fg).SingleLine()
			if d.snap.Enabled && d.snap.ExitReachable && d.snap.ExitCountryName != "" {
				ui.Text(c, "出口 "+d.snap.ExitCountryName).FontSize(textSmall).TextColor(p.secondary).SingleLine()
			}
		})
	})
	if b.Clicked() {
		d.page = pageOverview
	}
}

// updateButtonLabel names the release to review, or hides the button if none is available.
func (d *DesktopUI) updateButtonLabel() (label string, actionable bool) {
	s := d.snap
	ver := s.UpdateAvailableVersion
	switch {
	case s.UpdateReadyVersion != "":
		return "重启并更新 v" + s.UpdateReadyVersion, true
	case ver == "":
		return "", false
	case s.UpdateDetail.Phase == core.UpdateConfirming:
		return "正在核对更新…", true
	case s.UpdateDetail.Phase == core.UpdateDownloading:
		return fmt.Sprintf("正在下载 %d%%", updatePercent(s.UpdateDetail)), true
	case s.UpdateDetail.Phase == core.UpdatePreparing:
		return "正在校验更新…", true
	case s.UpdateDetail.Phase == core.UpdateFailed:
		return "更新失败 · 重试", true
	case s.UpdateDetail.Phase == core.UpdateManual:
		return "查看安装包", true
	case s.UpdateBusy && strings.HasPrefix(s.UpdateStatus, "正在下载"):
		return "正在下载 v" + ver + "…", false
	case s.UpdateBusy:
		return "正在检查更新…", false
	default:
		return "更新到 v" + ver, true
	}
}

// headerUpdateButton shows a newer release in the page header, beside the
// refresh button, and acts on it. Nothing shows while there is none.
func (d *DesktopUI) headerUpdateButton(c *ui.Context, p palette) {
	label, actionable := d.updateButtonLabel()
	if label == "" {
		return
	}
	tip := d.snap.UpdateStatus
	if actionable {
		tip = "查看更新内容"
	}
	tn := toneGood
	if d.snap.UpdateDetail.Phase == core.UpdateFailed {
		tn = toneBad
		tip = "查看失败原因并重试"
	} else if d.snap.UpdateBusy && actionable {
		tip = "查看更新进度"
	}
	b := pillButton(c, p, tn, UpgradeSVG, label, !actionable || d.busy)
	if tip != "" {
		b.Tooltip(tip)
	}
	if actionable && b.Clicked() {
		d.openUpdateReview()
	}
}

// headerBrowserButtons open the protected browser. They are only icons while there is an update: a small
// window has no room for all three.
func (d *DesktopUI) headerBrowserButtons(c *ui.Context, p palette) {
	update, _ := d.updateButtonLabel()
	clicked := func(icon *ui.SVG, label, tip string) bool {
		if update != "" {
			return iconButton(c, p, icon, label, false, d.busy).Tooltip(label + "\n" + tip).Clicked()
		}
		return button(c, p, buttonPlain, icon, label, d.busy).Tooltip(tip).Clicked()
	}
	if clicked(GlobeSVG, "登录 / 网页版", browserTip) {
		d.triggerOpenBrowser()
	}
	if clicked(ChatSVG, "打开 Duet", d.duetTip()) {
		d.triggerOpenDuet()
	}
}

func (d *DesktopUI) pageHeader(c *ui.Context, p palette) {
	e := d.currentEntry()
	h := ui.Row(c).MinHeight(68).Padding(20, 28, 12, 28).AlignItems(ui.Center).Gap(10)
	if c.TitleBar().Height > 0 {
		h.DragWindow()
	}
	h.Children(func() {
		ui.Text(c, e.title).FontSize(textTitle).FontWeight(bold).TextColor(p.label).SingleLine().Grow(1)
		d.headerUpdateButton(c, p)
		switch d.page {
		case pageOverview, pageNetwork:
			if iconButton(c, p, RefreshSVG, "刷新 ("+modKey()+"R)", false, d.busy).Clicked() {
				d.triggerRefresh()
			}
			if d.page == pageOverview {
				d.headerBrowserButtons(c, p)
				if button(c, p, buttonPrimary, LaunchSVG, "打开 Claude", d.busy).Clicked() {
					d.triggerOpenClaude()
				}
			}
		case pageProfiles:
			if len(d.profiles) > 0 {
				if button(c, p, buttonPrimary, PlusSVG, "新建分身", d.busy).Clicked() {
					d.openProfileCreator()
				}
			}
		case pageGuard:
			if button(c, p, buttonPrimary, LaunchSVG, "打开 Claude", d.busy).Clicked() {
				d.triggerOpenClaude()
			}
		case pageDiag:
			if button(c, p, buttonPlain, CopySVG, "复制诊断单", d.busy).Tooltip("不含真实 IP 和密钥").Clicked() {
				d.triggerCopySupportReport()
			}
			label := "运行自检"
			if d.testing {
				label = "自检中…"
			}
			if button(c, p, buttonPrimary, PlaySVG, label, d.busy).Clicked() {
				d.triggerSelfTest()
			}
		}
	})
}

// statusTone returns the protection state's tone, a short label for the
// sidebar and a sentence for the overview's hero.
func (d *DesktopUI) statusTone() (tone, string, string) {
	if !d.snap.Enabled {
		return toneNeutral, "未开启保护", "防直连保护未开启"
	}
	ws := strings.ToLower(strings.TrimSpace(d.snap.WatchdogState))
	if d.snap.ClaudeAppFrozen || ws == "frozen" {
		return toneBad, "已急停", "已急停暂停 Claude"
	}
	if ws == "settling" {
		return toneWarn, "网络过渡中", "网络切换过渡中"
	}
	if ws == "degraded" {
		return toneWarn, "通道暂不可用", "通道暂不可用 · 网关已暂停新连"
	}
	if !d.snap.ProxyPortOpen || !d.snap.ExitReachable || d.snap.ExitRestricted {
		return toneWarn, "已阻断联网", "已阻断风险连接"
	}
	return toneGood, "保护中", "防直连保护已生效"
}

// Async UI triggers

func (d *DesktopUI) triggerOnboardingLocalEnable() {
	if d.busy {
		return
	}
	d.finishOnboarding()
	if d.ctrl == nil {
		d.switchOn = true
		d.channelSeg = 0
		return
	}
	d.busy = true
	d.switchOn = true
	d.channelSeg = 0
	d.progress("正在开启防直连保护…")
	customPort, _ := strconv.Atoi(strings.TrimSpace(d.portInput))
	auto := d.portMode == 0
	needSwitchChannel := d.snap.ChannelMode != core.ChannelLocal

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		var snap core.StatusSnapshot
		var err error
		if needSwitchChannel {
			snap, err = d.ctrl.SetChannelMode(ctx, core.ChannelLocal)
		}
		if err == nil {
			snap, err = d.ctrl.Enable(ctx, customPort, auto)
		}
		d.dispatchUI(func() {
			d.busy = false
			d.applySnapshot(snap)
			if err != nil {
				d.report(toneBad, "操作失败："+err.Error())
				return
			}
			if app := strings.TrimSpace(snap.ProxyAppName); app != "" {
				d.report(toneGood, "已用 "+app+" 开启防直连保护")
			} else {
				d.report(toneGood, "已用本地代理开启防直连保护")
			}
		})
	}()
}

func (d *DesktopUI) triggerToggle(enable bool) {
	if d.busy {
		d.switchOn = d.snap.Enabled
		return
	}
	d.busy = true
	d.progress("正在切换保护…")
	customPort, _ := strconv.Atoi(strings.TrimSpace(d.portInput))
	auto := d.portMode == 0

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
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
				d.report(toneGood, "已开启防直连保护")
			} else {
				d.report(toneNeutral, "已关闭防直连保护")
			}
		})
	}()
}

func (d *DesktopUI) triggerChannelChange(mode string) {
	if d.busy {
		return
	}
	d.busy = true
	d.progress("正在切换通道…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		snap, err := d.ctrl.SetChannelMode(ctx, mode)
		d.dispatchUI(func() {
			d.busy = false
			d.applySnapshot(snap)
			if err != nil {
				d.report(toneBad, "通道切换失败："+err.Error())
			} else if mode == core.ChannelUpstream {
				d.report(toneGood, "已切换到专属 IP")
			} else if app := strings.TrimSpace(snap.ProxyAppName); app != "" {
				d.report(toneGood, "已切换到 "+app)
			} else if lp := displayLocalProxyPort(snap); lp > 0 {
				d.report(toneGood, fmt.Sprintf("已切换到本地代理 :%d", lp))
			} else {
				d.report(toneGood, "已切换到本地代理")
			}
		})
	}()
}

func (d *DesktopUI) triggerTestUpstreamModal() {
	if d.modalBusy {
		return
	}
	d.upTest = nil
	u, err := d.buildUpstreamFromDraft()
	if err != nil {
		d.modalFeedback = err.Error()
		d.modalLevel = 2
		return
	}
	d.modalBusy = true
	d.modalFeedback = "正在测试连通性和纯净度…"
	d.modalLevel = 0
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 18*time.Second)
		defer cancel()
		res, err := d.ctrl.TestUpstreamCandidate(ctx, u)
		d.dispatchUI(func() {
			d.modalBusy = false
			if err != nil {
				d.modalFeedback = "测试失败：" + err.Error()
				d.modalLevel = 2
				return
			}
			d.modalFeedback = ""
			d.modalLevel = 0
			d.upTest = &res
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
		parsedB.DialMode = d.dialModeFor(parsedB)
		if d.upDialDirty {
			parsedB.DialMode = d.selectedDialMode()
		}
		customBackup = parsedB
		hasCustomBackup = true
	}

	var parsedPool []core.UpstreamConfig
	hasCustomPool := false
	if pRaw := strings.TrimSpace(d.upPoolLines); pRaw != "" {
		poolList, pErr := d.parsePoolDraft(pRaw)
		if pErr != nil {
			d.modalFeedback = "候选节点池格式错误：" + pErr.Error()
			d.modalLevel = 2
			return
		}
		parsedPool = poolList
		hasCustomPool = true
	}

	qline := strings.TrimSpace(d.upQuickLine)
	isActivationToken := strings.TrimSpace(d.upHost) == "" && strings.HasPrefix(strings.ToLower(qline), core.ActivationTokenPrefix)

	var primary core.UpstreamConfig
	if !isActivationToken {
		var err error
		primary, err = d.buildUpstreamFromDraft()
		if err != nil {
			if hasCustomPool && len(parsedPool) > 0 {
				primary = parsedPool[0]
				if !hasCustomBackup && len(parsedPool) > 1 {
					customBackup = parsedPool[1]
					hasCustomBackup = true
				}
			} else {
				d.modalFeedback = err.Error()
				d.modalLevel = 2
				return
			}
		}
	}

	allowClaudeOnly := d.upAllowClaudeOnly
	clearBackup := d.upClearBackup
	clearPool := d.upClearPool
	customLabel := strings.TrimSpace(d.upLabel)
	selectedDial := d.selectedDialMode()
	dialDirty := d.upDialDirty

	d.modalBusy = true
	d.modalFeedback = "正在保存并启动中转…"
	d.modalLevel = 0
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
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
				if dialDirty && selectedDial != "" && selectedDial != cfg.Upstream.DialMode {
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
			} else if dialDirty && !backup.Bundled {
				backup.DialMode = selectedDial
			}
			snap, err = d.ctrl.SaveUpstreamWithBackup(ctx, primary, backup, allowClaudeOnly, true)
		}

		if err == nil {
			if hasCustomPool {
				err = d.ctrl.SaveUpstreamPool(parsedPool)
				snap = d.ctrl.RefreshStatus(ctx)
			} else if clearPool {
				err = d.ctrl.SaveUpstreamPool(nil)
				snap = d.ctrl.RefreshStatus(ctx)
			} else if dialDirty {
				if pool, changed := withDialMode(core.LoadConfig().UpstreamPool, selectedDial); changed {
					err = d.ctrl.SaveUpstreamPool(pool)
					snap = d.ctrl.RefreshStatus(ctx)
				}
			}
		}
		latestCfg := core.LoadConfig()

		d.dispatchUI(func() {
			d.modalBusy = false
			d.loadUpstreamDraft(latestCfg)
			d.applySnapshot(snap)
			if err != nil {
				d.modalFeedback = "保存失败：" + err.Error()
				d.modalLevel = 2
				d.obEnableAfterSave = false
				return
			}
			d.showUpstreamModal = false
			if d.obEnableAfterSave {
				d.obEnableAfterSave = false
				d.finishOnboarding()
				if !snap.Enabled {
					d.switchOn = true
					d.triggerToggle(true)
				}
			}
			if snap.ExitReachable && !snap.ExitRestricted {
				d.report(toneGood, fmt.Sprintf("专属 IP 已就绪：%s (%s)", snap.ExitCountryName, snap.DisplayExitIP()))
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
	d.progress("正在更新订阅…")
	if d.showUpstreamModal {
		d.modalFeedback = "正在更新订阅…"
		d.modalLevel = 0
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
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
				d.report(toneBad, "订阅更新失败："+err.Error())
				return
			}
			if d.showUpstreamModal {
				d.modalFeedback = "订阅已更新：" + snap.UpstreamSummary
				d.modalLevel = 1
			}
			d.report(toneGood, "订阅已更新："+snap.UpstreamSummary)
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
			evs = append(evs, fmt.Sprintf("%s %s", d.events[i].clock(), d.events[i].text))
		}
		report = core.FormatSupportDiagReport(d.snap, purity, evs)
	}
	mygo.Clipboard.WriteText(report)
	d.report(toneGood, "诊断单已复制（不含真实 IP 和密钥）")
}

// triggerExportEvents asks where to save events as a text file and saves them there.
func (d *DesktopUI) triggerExportEvents(events []logEvent) {
	now := time.Now()
	data := exportText(events, runtime.GOOS, now)
	path := "Furci 事件日志 " + now.Format(time.DateOnly) + ".txt"
	if dir, err := desktopDir(); err == nil { // a name alone would put it where the process runs, or nowhere
		path = filepath.Join(dir, path)
	}
	win := d.win
	go func() {
		path, err := mygo.Dialog.Save(mygo.SaveDialogOptions{
			Parent:      win,
			Title:       "导出事件日志",
			DefaultPath: path,
			Filters:     []mygo.FileFilter{{Name: "文本文件", Extensions: []string{"txt"}}},
		})
		if err == nil && path == "" {
			return // canceled
		}
		if err == nil {
			err = writeExport(path, data)
		}
		if pathErr, ok := errors.AsType[*os.PathError](err); ok {
			err = pathErr.Err // the path, which the user has just chosen, would push the reason out of the toast
		}
		d.dispatchUI(func() {
			if err != nil {
				d.report(toneBad, "事件日志导出失败："+err.Error())
				return
			}
			d.report(toneGood, "事件日志已导出")
		})
	}()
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
			d.profModalFeedback = "请填写分身的专属节点"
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
	d.report(toneGood, fmt.Sprintf("已保存分身「%s」", prof.Name))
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
	d.report(toneNeutral, "分身已删除")
}

func (d *DesktopUI) triggerLaunchProfile(id string) {
	if d.busy || d.ctrl == nil {
		return
	}
	d.busy = true
	d.progress("正在启动分身…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		err := d.ctrl.LaunchProfile(ctx, id)
		profs := d.ctrl.ListProfiles()
		d.dispatchUI(func() {
			d.busy = false
			d.profiles = profs
			if err != nil {
				d.report(toneBad, "分身启动失败："+err.Error())
			} else {
				d.report(toneGood, "分身已启动")
			}
		})
	}()
}

func (d *DesktopUI) triggerPortSave(port int, auto bool) {
	if d.busy {
		return
	}
	d.busy = true
	d.progress("正在检测端口…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		snap, err := d.ctrl.UpdatePortPreference(ctx, port, auto)
		d.dispatchUI(func() {
			d.busy = false
			d.applySnapshot(snap)
			if err != nil {
				d.report(toneBad, "保存失败："+err.Error())
			} else if auto {
				if lp := displayLocalProxyPort(snap); lp > 0 {
					d.report(toneGood, fmt.Sprintf("已自动识别端口 :%d", lp))
				} else {
					d.report(toneGood, "已切换为自动识别端口")
				}
			} else {
				d.report(toneGood, fmt.Sprintf("已使用端口 :%d", port))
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
	d.progress("正在切换时区…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		snap, err := d.ctrl.UpdateTimezoneMode(ctx, mode)
		d.dispatchUI(func() {
			d.busy = false
			d.applySnapshot(snap)
			if err != nil {
				d.report(toneBad, "时区保存失败："+err.Error())
			} else if mode == core.TimezoneSystem {
				d.report(toneNeutral, "已改为系统时区")
			} else if mode == core.TimezoneAuto {
				d.report(toneGood, "时区自动跟随出口："+snap.EffectiveTimezone)
			} else {
				d.report(toneGood, "时区已设为 "+snap.EffectiveTimezone)
			}
		})
	}()
}

func (d *DesktopUI) triggerPolicyToggle(key string, enabled bool) {
	if d.busy {
		return
	}
	d.busy = true
	d.progress("正在保存设置…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		snap, err := d.ctrl.UpdateGuardPolicy(ctx, key, enabled)
		d.dispatchUI(func() {
			d.busy = false
			d.applySnapshot(snap)
			if err != nil {
				d.report(toneBad, "设置保存失败："+err.Error())
				return
			}
			d.report(toneGood, "设置已保存")
		})
	}()
}

// recordSelfTest adds the self-test just shown to the diagnostics history.
func (d *DesktopUI) recordSelfTest(res core.SelfTestResult) {
	items := d.checkItems()
	if len(items) == 0 {
		return
	}
	rec := core.SelfTestRecord{Time: time.Now().Format("2006-01-02 15:04"), Total: len(items), Country: res.ExitCountry}
	worst := toneGood
	for _, it := range items {
		if it.tone == toneGood {
			rec.Passed++
		}
		worst = max(worst, it.tone)
	}
	rec.Worst = map[tone]string{toneGood: "ok", toneWarn: "warn", toneBad: "bad"}[worst]
	if res.Purity != nil && res.Purity.Checked {
		rec.PurityScore, rec.LatencyMs = res.Purity.Score, int(res.Purity.LatencyMs)
	}
	core.AppendSelfTestRecord(rec)
	d.history = append([]core.SelfTestRecord{rec}, d.history...)
	if len(d.history) > 30 {
		d.history = d.history[:30]
	}
}

// triggerElevate asks Windows for administrator rights once, for the helper
// that holds the WFP kernel filters; the UAC prompt waits for the user.
func (d *DesktopUI) triggerElevate() {
	if d.busy {
		return
	}
	d.busy = true
	d.progress("正在请求管理员授权…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute) // includes the UAC prompt
		defer cancel()
		snap, err := d.ctrl.EnableElevatedFirewall(ctx)
		d.dispatchUI(func() {
			d.busy = false
			d.applySnapshot(snap)
			if err != nil {
				d.report(toneBad, "内核级拦截未启用："+err.Error())
			} else {
				d.report(toneGood, "已启用内核级拦截")
			}
		})
	}()
}

func (d *DesktopUI) triggerRefresh() {
	if d.busy {
		return
	}
	d.busy = true
	d.progress("正在刷新…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		snap := d.ctrl.RefreshStatus(ctx)
		d.dispatchUI(func() {
			d.busy = false
			d.applySnapshot(snap)
			d.progress("状态已更新")
		})
	}()
}

func (d *DesktopUI) selfTestReport(res core.SelfTestResult) (tone, string) {
	_, routeTone := d.routeCheckVerdict(&res)
	switch {
	case res.DirectVerified && !res.DirectLeakBlocked:
		return toneBad, "自检未通过：" + res.DirectDetail
	case routeTone == toneBad:
		return toneBad, res.RouteDetail
	case res.ExitRestricted:
		return toneBad, "裸连已阻断 · " + res.ProxyDetail
	case res.DuetStatus == core.DuetStatusUnprotected:
		return toneBad, "Claude Duet 没走代理，办法见「诊断」页"
	case res.DuetStatus == core.DuetStatusRestricted:
		return toneBad, "Claude Duet 的出口在受限地区，见「诊断」页"
	case !res.DirectVerified:
		return toneWarn, "裸连阻断未验证 · " + res.DirectDetail
	case routeTone == toneWarn:
		if d.routeCheckUnverified(&res) {
			return toneWarn, "分流一致性未能核验 · " + res.RouteDetail
		}
		return toneWarn, "裸连已阻断 · " + res.ProxyDetail
	case res.ProxyPassOK && res.DesktopDetail != "" && !res.DesktopCovered:
		return toneWarn, "终端的直连已阻断，但 Claude 桌面端更新时会直连，办法见「诊断」页"
	case res.ProxyPassOK && res.DuetStatus == core.DuetStatusMismatch:
		return toneWarn, "终端的直连已阻断，但 Claude Duet 用的是另一个 IP，见「诊断」页"
	case res.ProxyPassOK && res.DuetStatus == core.DuetStatusFallback:
		return toneWarn, "终端的直连已阻断，但代理断线时 Claude Duet 可能直连，办法见「诊断」页"
	case res.ProxyPassOK && res.DuetStatus == core.DuetStatusUnverified:
		return toneWarn, "终端的直连已阻断，但没能核对 Claude Duet 的出口，见「诊断」页"
	case res.ProxyPassOK && d.snap.Platform == "darwin":
		return toneGood, "自检通过，终端的直连已阻断"
	case res.ProxyPassOK:
		return toneGood, "自检通过，直连已阻断"
	default:
		return toneWarn, "裸连已阻断 · " + res.ProxyDetail
	}
}

func (d *DesktopUI) triggerSelfTest() {
	if d.busy {
		return
	}
	d.busy, d.testing = true, true
	d.progress("正在自检…")
	start := time.Now()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		res := d.ctrl.RunSelfTest(ctx)
		var latestSnap core.StatusSnapshot
		hasLatestSnap := false
		if d.ctrl != nil {
			latestSnap = d.ctrl.LastSnapshot()
			hasLatestSnap = latestSnap.Version != "" || latestSnap.UpdatedAt != "" ||
				latestSnap.LeakEnforcedByKernel || latestSnap.RouteConsistentVerified ||
				latestSnap.ExitProbeWarning != ""
		}
		d.dispatchUI(func() {
			d.busy, d.testing = false, false
			if hasLatestSnap {
				if latestSnap.Version != "" || latestSnap.UpdatedAt != "" {
					d.applySnapshot(latestSnap)
				} else {
					d.snap.LeakEnforcedByKernel = latestSnap.LeakEnforcedByKernel
					d.snap.RouteConsistentVerified = latestSnap.RouteConsistentVerified
					d.snap.ExitProbeWarning = latestSnap.ExitProbeWarning
				}
			}
			d.lastTest = &res
			d.lastTestAt = time.Now().Format("15:04:05")
			d.lastTestDuration = time.Since(start)
			d.recordSelfTest(res)
			tn, msg := d.selfTestReport(res)
			d.report(tn, msg)
		})
	}()
}

func (d *DesktopUI) triggerOpenClaude() {
	if d.busy {
		return
	}
	d.busy = true
	d.progress("正在核验出口并启动 Claude…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		outcome, err := d.ctrl.OpenClaudeDesktopInteractive(ctx, false)
		d.dispatchUI(func() {
			d.busy = false
			d.handleOpenClaudeResult(outcome, err)
		})
	}()
}

func (d *DesktopUI) triggerRestartClaudeConfirmed() {
	if d.busy {
		return
	}
	d.busy = true
	d.progress("正在按当前配置安全重启 Claude…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		outcome, err := d.ctrl.ConfirmRestartClaudeDesktop(ctx)
		d.dispatchUI(func() {
			d.busy = false
			d.handleOpenClaudeResult(outcome, err)
		})
	}()
}

func (d *DesktopUI) handleOpenClaudeResult(outcome platform.OpenClaudeOutcome, err error) {
	if err != nil {
		msg := err.Error()
		if strings.HasPrefix(msg, "启动 Claude") || strings.HasPrefix(msg, "激活 Claude") || strings.HasPrefix(msg, "Claude 桌面客户端") {
			d.report(toneBad, msg)
		} else {
			d.report(toneBad, "已阻止启动："+msg)
		}
		return
	}
	if outcome.Action == "confirm_restart" {
		d.restartPromptTitle = outcome.PromptTitle
		d.restartPromptBody = outcome.PromptMessage
		d.restartPromptConfirm = outcome.ConfirmLabel
		d.confirmRestartClaude = true
		d.progress("检测到 Claude 已在运行，请确认是否重启")
		if d.win == nil || d.win.IsDestroyed() || !d.win.IsVisible() {
			d.ShowWindow()
		} else {
			mygo.App.Focus()
		}
		return
	}
	if d.hasSnap {
		d.snap.ClaudeAppRunning = true
		d.snap.ClaudeAppFrozen = false
	}
	switch outcome.Action {
	case "focused":
		d.report(toneGood, "已切回运行中的 Claude 窗口")
	case "restarted":
		d.report(toneGood, "已按当前安全配置重启 Claude")
	default:
		d.report(toneGood, "已安全启动 Claude")
	}
}

const browserTip = "在单独的浏览器窗口里打开 claude.ai，和 Claude 走同一个出口。先复制 Claude 的登录链接再点，会直接打开那个链接"

const (
	duetAppTip = "打开 Claude Duet 桌面版。它跟着系统代理走，打开前会先核对它的出口"
	duetWebTip = "在单独的浏览器窗口里打开网页版 Claude Duet，和 Claude 走同一个出口"
)

// duetTip is what the button for Claude Duet does on this computer.
func (d *DesktopUI) duetTip() string {
	if d.snap.DuetAppInstalled {
		return duetAppTip
	}
	return duetWebTip
}

// openBrowser is what the buttons for the protected browser do. Tests replace it.
var openBrowser = (*platform.Controller).OpenBrowser

// openDuetApp is what the button for Claude Duet does where its app is installed. Tests replace it.
var openDuetApp = (*platform.Controller).OpenClaudeDuet

// triggerOpenBrowser opens claude.ai in the protected browser, or the link to Claude that the user has
// copied, as the one Claude Code shows to sign in. Each is opened once: the next click is for claude.ai.
func (d *DesktopUI) triggerOpenBrowser() {
	if d.busy {
		return
	}
	link := core.ClaudeLink(mygo.Clipboard.ReadText())
	if link == "" || link == d.openedLink {
		d.openInBrowser("", "打开 claude.ai", nil)
		return
	}
	d.openInBrowser(link, "打开你复制的链接", func() { d.openedLink = link })
}

// triggerOpenDuet opens Claude Duet's app, or its web version where there is no app.
func (d *DesktopUI) triggerOpenDuet() {
	if d.busy {
		return
	}
	if !d.snap.DuetAppInstalled {
		d.triggerOpenDuetWeb()
		return
	}
	d.busy = true
	d.progress("正在核对 Claude Duet 的出口…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		installed, err := openDuetApp(d.ctrl, ctx)
		d.dispatchUI(func() {
			d.busy = false
			switch {
			case !installed: // it has been removed just now
				d.triggerOpenDuetWeb()
			case err != nil:
				d.report(toneBad, err.Error())
			default:
				d.report(toneGood, "已打开 Claude Duet")
			}
		})
	}()
}

// triggerOpenDuetWeb opens Claude Duet in the protected browser, whatever the user has copied.
func (d *DesktopUI) triggerOpenDuetWeb() {
	if d.busy {
		return
	}
	d.openInBrowser(platform.DuetWebURL, "打开网页版 Duet", nil)
}

// openInBrowser opens link in the protected browser. Then it tells the user what it did there, and calls
// opened unless that is nil.
func (d *DesktopUI) openInBrowser(link, did string, opened func()) {
	d.busy = true
	d.progress("正在核验出口并打开浏览器…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		name, err := openBrowser(d.ctrl, ctx, link)
		d.dispatchUI(func() {
			d.busy = false
			if err != nil {
				d.report(toneBad, err.Error())
				return
			}
			if opened != nil {
				opened()
			}
			d.report(toneGood, "已在单独的 "+name+" 窗口里"+did)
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
		if err := d.ctrl.UninstallAll(); err != nil {
			d.dispatchUI(func() {
				d.busy = false
				d.report(toneBad, "还原未完成："+core.SanitizeDiagText(err.Error()))
			})
			return
		}
		snap := d.ctrl.RefreshStatus(context.Background())
		d.dispatchUI(func() {
			d.busy = false
			d.events = nil
			d.history = nil
			d.profiles = nil
			d.applySnapshot(snap)
			d.report(toneNeutral, "已还原全部设置")
		})
	}()
}

func formatPoolSelectionToast(sel core.PoolSelection) string {
	pri, ok := sel.Primary()
	if !ok {
		return "节点池测速完成"
	}
	msg := fmt.Sprintf("择优完成：主用 %s（%s）", pri.Label, pri.Summary)
	if bak, bOk := sel.Backup(); bOk {
		if pri.Exit.CountryCode != "" && strings.EqualFold(pri.Exit.CountryCode, bak.Exit.CountryCode) {
			msg += fmt.Sprintf(" · 同国备用 %s", bak.Label)
		} else {
			msg += fmt.Sprintf(" · 备用 %s", bak.Label)
		}
	}
	return msg
}

func (d *DesktopUI) parsePoolDraft(raw string) ([]core.UpstreamConfig, error) {
	list, err := core.ParsePoolLines(raw)
	if err != nil {
		return nil, err
	}
	for i := range list {
		list[i].DialMode = d.dialModeFor(list[i])
	}
	return list, nil
}

func (d *DesktopUI) triggerSelectBestPool(fromModal bool) {
	if d.busy || d.modalBusy || d.ctrl == nil {
		return
	}
	var parsedPool []core.UpstreamConfig
	if fromModal && strings.TrimSpace(d.upPoolLines) != "" {
		list, err := d.parsePoolDraft(d.upPoolLines)
		if err != nil {
			d.modalFeedback = "节点池格式错误：" + err.Error()
			d.modalLevel = 2
			return
		}
		parsedPool = list
	} else if fromModal && (!d.upPoolConfigured || d.upClearPool) {
		d.modalFeedback = "请先在候选节点池中填写至少一个静态 IP 或 cg1:// 激活码"
		d.modalLevel = 2
		return
	} else if fromModal && d.upDialDirty {
		if pool, changed := withDialMode(core.LoadConfig().UpstreamPool, d.selectedDialMode()); changed {
			parsedPool = pool
		}
	}

	d.busy = true
	if fromModal {
		d.modalBusy = true
		d.modalFeedback = "正在并发探测各节点延迟与纯净度…"
		d.modalLevel = 0
	}
	d.progress("正在测速择优候选节点…")

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
		defer cancel()
		if len(parsedPool) > 0 {
			if err := d.ctrl.SaveUpstreamPool(parsedPool); err != nil {
				d.dispatchUI(func() {
					d.busy = false
					d.modalBusy = false
					if fromModal {
						d.modalFeedback = "保存节点池失败：" + err.Error()
						d.modalLevel = 2
					}
					d.report(toneBad, "保存节点池失败："+err.Error())
				})
				return
			}
		}
		sel, err := d.ctrl.SelectBestFromPool(ctx)
		snap := d.ctrl.RefreshStatus(ctx)
		cfg := core.LoadConfig()
		d.dispatchUI(func() {
			d.busy = false
			d.modalBusy = false
			d.loadUpstreamDraft(cfg)
			d.applySnapshot(snap)
			if err != nil {
				if fromModal {
					d.modalFeedback = "择优失败：" + err.Error()
					d.modalLevel = 2
				}
				d.report(toneBad, "节点池择优失败："+err.Error())
				return
			}
			msg := formatPoolSelectionToast(sel)
			if fromModal {
				d.modalFeedback = msg
				d.modalLevel = 1
				d.showUpstreamModal = false
			}
			d.report(toneGood, msg)
		})
	}()
}

func (d *DesktopUI) triggerSaveUpdateURL() {
	if d.busy || d.snap.UpdateBusy || d.ctrl == nil {
		return
	}
	rawURL := strings.TrimSpace(d.updateURLInput)
	pubKey := d.savedUpdatePubKey
	d.busy = true
	d.progress("正在保存更新源…")
	go func() {
		err := d.ctrl.SaveUpdateSettings(rawURL, pubKey)
		snap := d.ctrl.LastSnapshot()
		if snap.Version == "" && err == nil {
			snap = d.ctrl.RefreshStatus(context.Background())
		}
		d.dispatchUI(func() {
			d.busy = false
			if err != nil {
				d.report(toneBad, "更新源保存失败："+err.Error())
				return
			}
			d.savedUpdateURL = snap.UpdateURL
			d.updateURLInput = snap.UpdateURL
			d.applySnapshot(snap)
			d.report(toneGood, "更新源已保存")
		})
	}()
}

func (d *DesktopUI) triggerCheckUpdate() {
	if d.busy || d.ctrl == nil || d.snap.UpdateBusy || d.hasOpenModal() {
		return
	}
	rawURL := strings.TrimSpace(d.updateURLInput)
	needSave := rawURL != strings.TrimSpace(d.savedUpdateURL)
	pubKey := d.savedUpdatePubKey
	d.busy = true
	d.progress("正在检查更新…")
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		if needSave {
			if err := d.ctrl.SaveUpdateSettings(rawURL, pubKey); err != nil {
				d.dispatchUI(func() {
					d.busy = false
					d.report(toneBad, "更新源无效："+err.Error())
				})
				return
			}
		}
		res, err := d.ctrl.CheckAppUpdate(ctx)
		// CheckAppUpdate has already published the update fields. Avoid waiting
		// for unrelated network probes before displaying the release notes.
		snap := d.ctrl.LastSnapshot()
		if snap.Version == "" {
			snap = d.ctrl.RefreshStatus(ctx)
		}
		d.dispatchUI(func() {
			d.busy = false
			d.savedUpdateURL = snap.UpdateURL
			d.updateURLInput = snap.UpdateURL
			d.applySnapshot(snap)
			if err != nil {
				d.report(toneBad, "检查更新失败："+core.SanitizeDiagText(err.Error()))
				return
			}
			if res.Available || snap.UpdateReadyVersion != "" {
				d.openUpdateReview()
				return
			}
			d.report(toneGood, res.Summary)
		})
	}()
}

// Even an idle app asks before relaunching. A running Claude adds a warning to the same dialog.
func (d *DesktopUI) triggerRestartToUpdate() {
	if d.busy || d.quitting || d.hasOpenModal() || d.snap.UpdateReadyVersion == "" {
		return
	}
	d.review = reviewOf(d.snap)
	d.updateError = ""
	d.restartCutOff, d.restartDuetStopped = d.cutOffByQuit(), d.quitResumesDuet()
	d.confirmRestartUpdate = true
	d.focusConfirmWindow()
}

func (d *DesktopUI) performRestartToUpdate() {
	d.quitting = true
	if d.ctrl != nil {
		d.ctrl.RestartIntoUpdate()
	}
	if core.RequestUpdateRelaunch() {
		// macOS: the helper that swaps the app bundle once this process has exited opens the
		// new version; mygo's Relaunch would open the old bundle before the swap.
		mygo.App.Quit()
		return
	}
	// Windows: the new executable is in place already. The argument only keeps the arguments
	// of a launch at login (--tray-only) from hiding the window the user restarts from.
	mygo.App.Relaunch("--after-update")
}

// triggerApplyUpdate downloads the newer release in the background: the System page shows the
// download, and a notification tells when it is ready.
func (d *DesktopUI) triggerApplyUpdate(reviewedID string) {
	if d.busy || d.ctrl == nil {
		return
	}
	d.busy = true
	d.updateError = ""
	go func() {
		err := d.ctrl.StartAppUpdateDownload(reviewedID)
		d.dispatchUI(func() {
			d.busy = false
			if err != nil {
				d.updateError = core.SanitizeDiagText(err.Error())
				if !d.confirmDownloadUpdate {
					d.report(toneBad, d.updateError)
				}
			} else if !d.confirmDownloadUpdate && d.snap.UpdateBusy {
				d.progress("正在后台更新，可点击右上角查看进度")
			}
		})
	}()
}
