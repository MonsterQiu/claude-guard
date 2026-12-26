package platform

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"furci/internal/core"
)

// Automatic updates: shortly after start and then every few hours the guard reads the signed
// update manifest and, when a newer release is out and automatic updates are on, downloads its
// package, verifies it and installs it, to run from the next start. Nothing restarts by itself:
// a restart stops the relay that Claude is using, so the user restarts when it suits them (the
// System page and the tray offer it), or the new version simply runs from the next login.

const (
	updateFirstCheck = 2 * time.Minute  // leaves the network and the relay time to settle
	updateCheckEvery = 6 * time.Hour    // releases are rare; a check is one small request
	updateRetryAfter = 30 * time.Minute // after a failed check or download
	updateCheckLimit = 20 * time.Second
	updateFetchLimit = 10 * time.Minute // a package is 7–13 MB, possibly through a slow proxy
)

// errUpdateBusy is returned while another download of an update runs.
var errUpdateBusy = errors.New("正在下载更新，请稍候")

// updateStatus is what the guard knows of newer releases. Controller.mu guards it.
type updateStatus struct {
	latest     string          // newest verified release newer than this one, "" when up to date
	notes      string          // its release notes
	manifestID string          // signature covers the version, notes and packages
	reviewID   string          // leave a manual decision to the user for this session
	readyNotes string          // a later check can find a different release before restart
	ready      string          // the release installed in place, which runs from the next start
	manual     string          // the release saved for the user to install by hand
	manualNote string          // where it is saved and why, the status while it is the latest
	installing bool            // a download is running
	checking   bool            // a check is running
	status     string          // the outcome of the last check or download
	announced  map[string]bool // the notifications sent, by kind and release
	failLogged string          // the last download failure written to the event log
}

// startUpdateLoop runs automatic update checks until Shutdown or UninstallAll.
func (c *Controller) startUpdateLoop() {
	c.mu.Lock()
	if c.cancelUpdates != nil {
		c.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	kick, ended := make(chan struct{}, 1), make(chan struct{})
	c.cancelUpdates, c.updateKick, c.updateCtx, c.updatesEnded = cancel, kick, ctx, ended
	c.mu.Unlock()

	go func() {
		defer close(ended)
		timer := time.NewTimer(updateFirstCheck)
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-kick:
				timer.Stop()
			case <-timer.C:
			}
			timer.Reset(c.autoUpdateOnce(ctx))
		}
	}()
}

// manualUpdateState tracks manually started background update downloads for a Controller
// so stopUpdateLoop (Shutdown / UninstallAll) cancels and joins them without adding fields to
// Controller in platform.go.
type manualUpdateState struct {
	mu     sync.Mutex
	wg     sync.WaitGroup
	cancel context.CancelFunc
	active bool
}

var manualUpdates sync.Map // map[*Controller]*manualUpdateState

func (c *Controller) manualUpdateTracker(create bool) *manualUpdateState {
	if v, ok := manualUpdates.Load(c); ok {
		return v.(*manualUpdateState)
	}
	if !create {
		return nil
	}
	st, _ := manualUpdates.LoadOrStore(c, &manualUpdateState{})
	return st.(*manualUpdateState)
}

// stopUpdateLoop ends the update loop and any manually started update download. What they are
// doing may go on for a moment, and write to ~/.furci, until the channel returned is closed.
func (c *Controller) stopUpdateLoop() (ended <-chan struct{}) {
	c.mu.Lock()
	cancel, loopEnded := c.cancelUpdates, c.updatesEnded
	c.cancelUpdates, c.updateKick, c.updateCtx = nil, nil, nil
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	var st *manualUpdateState
	if v, ok := manualUpdates.LoadAndDelete(c); ok {
		st = v.(*manualUpdateState)
		st.mu.Lock()
		if st.cancel != nil {
			st.cancel()
		}
		st.mu.Unlock()
	}
	if loopEnded == nil && st == nil { // neither the loop nor a manual download ran
		closed := make(chan struct{})
		close(closed)
		return closed
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if loopEnded != nil {
			<-loopEnded
		}
		if st != nil {
			st.wg.Wait()
		}
	}()
	return done
}

// kickUpdates has the update loop check now, if it runs.
func (c *Controller) kickUpdates() {
	c.mu.Lock()
	c.upd.reviewID = "" // the user just turned automatic updates on
	kick := c.updateKick
	c.mu.Unlock()
	if kick == nil {
		return
	}
	select {
	case kick <- struct{}{}:
	default:
	}
}

// autoUpdateOnce checks for a newer release and installs it when automatic updates are on,
// returning when to check next.
func (c *Controller) autoUpdateOnce(ctx context.Context) time.Duration {
	cfg := core.LoadConfig()
	manifestURL, pubKey := core.ResolveEffectiveUpdateSettings(cfg.UpdateURL, cfg.UpdatePublicKey)
	if manifestURL == "" || pubKey == "" {
		return updateCheckEvery // no update source in this build or config
	}
	res, manifest, err := c.checkForUpdate(ctx, cfg, manifestURL, pubKey, false)
	if err != nil {
		return updateRetryAfter
	}
	if !res.Available || manifest == nil {
		return updateCheckEvery
	}
	if !cfg.AutoUpdateEnabled() {
		ver := core.NormalizeSemver(res.LatestVersion)
		if c.UpdateReady() != ver {
			c.announce("available", ver, "发现 Furci 新版本 v"+ver, "点击窗口右上角的更新按钮查看更新内容。")
		}
		return updateCheckEvery
	}
	if _, err := c.installUpdate(ctx, cfg, *manifest, pubKey, true); err != nil {
		return updateRetryAfter
	}
	return updateCheckEvery
}

// checkForUpdate records a manual review before publishing the offer. A scheduled
// check for the same release must not download it while the user decides.
func (c *Controller) checkForUpdate(ctx context.Context, cfg core.Config, manifestURL, pubKey string, forReview bool) (core.UpdateCheckResult, *core.UpdateManifest, error) {
	c.mu.Lock()
	c.upd.checking = true
	c.mu.Unlock()
	c.publishUpdate()

	checkCtx, cancel := context.WithTimeout(ctx, updateCheckLimit)
	res, manifest, err := core.CheckForUpdate(checkCtx, manifestURL, core.Version, pubKey, c.updateRoute(cfg))
	cancel()

	now := time.Now().Format("01-02 15:04")
	c.mu.Lock()
	c.upd.checking = false
	switch {
	case err != nil:
		c.upd.status = fmt.Sprintf("检查更新失败（%s）：%s", now, err.Error())
	case res.Available:
		c.upd.latest, c.upd.notes = core.NormalizeSemver(res.LatestVersion), res.Notes
		c.upd.manifestID = manifest.Signature
		if forReview {
			c.upd.reviewID = manifest.Signature
		}
		switch c.upd.latest {
		case c.upd.ready: // its status stays
		case c.upd.manual:
			c.upd.status = c.upd.manualNote
		default:
			c.upd.status = fmt.Sprintf("已通过签名校验（%s 检查）", now) // the badge names the version
		}
	default:
		c.upd.latest, c.upd.notes, c.upd.manifestID = "", "", ""
		if c.upd.ready == "" {
			c.upd.status = fmt.Sprintf("已是最新版本（%s 检查）", now)
		}
	}
	c.mu.Unlock()
	c.publishUpdate()
	return res, manifest, err
}

// installUpdate downloads, verifies and installs the release that m describes, unless it is
// installed already, recording the outcome and announcing it once.
func (c *Controller) installUpdate(ctx context.Context, cfg core.Config, m core.UpdateManifest, pubKey string, automatic bool) (core.UpdateStageResult, error) {
	ver := core.NormalizeSemver(m.Version)
	c.mu.Lock()
	switch {
	case automatic && c.upd.reviewID == m.Signature:
		c.mu.Unlock()
		return core.UpdateStageResult{}, nil
	case c.upd.installing:
		c.mu.Unlock()
		return core.UpdateStageResult{}, errUpdateBusy
	case ver == c.upd.ready:
		c.mu.Unlock()
		return core.UpdateStageResult{Applied: true, NeedsRestart: true, Summary: readyText(ver)}, nil
	case ver == c.upd.manual:
		note := c.upd.manualNote
		c.mu.Unlock()
		return core.UpdateStageResult{Summary: note}, nil
	}
	c.upd.installing = true
	c.upd.status = "正在下载 v" + ver + "…"
	c.mu.Unlock()
	c.publishUpdate()

	fetchCtx, cancel := context.WithTimeout(ctx, updateFetchLimit)
	res, err := core.InstallUpdate(fetchCtx, m, pubKey, c.updateRoute(cfg), c.selfExe)
	cancel()

	var kind, title, body string
	logFailure := false
	c.mu.Lock()
	c.upd.installing = false
	switch {
	case err != nil:
		c.upd.status = "更新下载失败：" + err.Error()
		// A download that keeps failing, every half hour, is logged once until it fails otherwise.
		logFailure = c.upd.failLogged != err.Error()
		c.upd.failLogged = err.Error()
	case res.Applied:
		c.upd.ready, c.upd.manual, c.upd.manualNote, c.upd.failLogged = ver, "", "", ""
		c.upd.readyNotes = m.Notes
		c.upd.status = "已下载并通过签名校验，重启后生效" // the badge names the version
		res.Summary = readyText(ver)
		kind, title, body = "ready", "Furci 新版本已就绪", readyText(ver)+"。"
	default:
		c.upd.manual, c.upd.manualNote, c.upd.failLogged = ver, res.Summary, ""
		c.upd.status = res.Summary
		kind, title, body = "manual", "Furci v"+ver+" 需要手动安装", res.Summary
	}
	c.mu.Unlock()
	c.publishUpdate()

	if err != nil {
		if logFailure {
			core.AppendEvent("warn", "更新下载失败", err.Error())
		}
		return res, err
	}
	core.AppendEvent("info", "已下载签名更新包 v"+ver, res.Summary)
	c.announce(kind, ver, title, body)
	return res, nil
}

func readyText(ver string) string {
	return "v" + ver + " 已下载并通过签名校验，重启 Furci 后生效"
}

// announce notifies title and body once for each kind of news ("available", "ready", "manual")
// about each release.
func (c *Controller) announce(kind, ver, title, body string) {
	key := kind + " " + ver
	c.mu.Lock()
	first := !c.upd.announced[key]
	if first {
		if c.upd.announced == nil {
			c.upd.announced = map[string]bool{}
		}
		c.upd.announced[key] = true
	}
	c.mu.Unlock()
	if first && c.notify != nil {
		c.notify(title, body)
	}
}

// publishUpdate hands the UI the last snapshot with the current update state, without the
// probes of a full RefreshStatus.
func (c *Controller) publishUpdate() {
	cfg := core.LoadConfig()
	c.mu.Lock()
	if c.lastSnapshot.Version == "" { // no RefreshStatus yet: the first one carries the state
		c.mu.Unlock()
		return
	}
	snap := c.lastSnapshot
	c.fillUpdateSnapshotLocked(&snap, cfg)
	c.lastSnapshot = snap
	cb := c.onUpdate
	c.mu.Unlock()
	if cb != nil {
		cb(snap)
	}
}

// fillUpdateSnapshotLocked copies the update state into snap. The caller holds c.mu.
func (c *Controller) fillUpdateSnapshotLocked(snap *core.StatusSnapshot, cfg core.Config) {
	manifestURL, pubKey := core.ResolveEffectiveUpdateSettings(cfg.UpdateURL, cfg.UpdatePublicKey)
	u := c.upd
	snap.UpdateURL = manifestURL
	snap.UpdateConfigured = manifestURL != "" && pubKey != ""
	snap.AutoUpdate = cfg.AutoUpdateEnabled()
	snap.UpdateReadyVersion = u.ready
	snap.UpdateAvailableVersion = ""
	if u.latest != "" && u.latest != u.ready {
		snap.UpdateAvailableVersion = u.latest
	}
	snap.UpdateNotes, snap.UpdateManifestID = u.notes, u.manifestID
	if u.ready != "" {
		snap.UpdateNotes, snap.UpdateManifestID = u.readyNotes, ""
	}
	snap.UpdateBusy = u.checking || u.installing
	snap.UpdateStatus = u.status
	switch {
	case u.installing:
		// the status says what downloads
	case u.checking:
		snap.UpdateStatus = "正在检查更新…"
	case snap.UpdateStatus == "" && !snap.UpdateConfigured:
		snap.UpdateStatus = "未配置更新源，无法自动更新"
	}
}

// updateRoute picks the way update requests take: the user's own local proxy when one is open;
// else, with the dedicated IP in use, through it, past the Claude-only domain lock, which keeps
// other apps off the dedicated IP but need not stop the guard's own update (for users without a
// local proxy, the update host may not be reachable directly, and Claude works only through the
// dedicated IP anyway); else directly. An update costs the dedicated IP about 7 MB (Windows) or
// 13 MB (macOS) then.
func (c *Controller) updateRoute(cfg core.Config) core.UpdateRoute {
	if port, open := core.DetectProxyPort(cfg, c.adapter.DetectSystemProxyPort); open && port > 0 {
		return core.UpdateRoute{LocalProxyPort: port}
	}
	if cfg.ChannelMode == core.ChannelUpstream && cfg.Upstream.IsValid() {
		c.mu.RLock()
		r := c.relay
		c.mu.RUnlock()
		if r != nil {
			return core.UpdateRoute{Dial: r.DialUpstream}
		}
	}
	return core.UpdateRoute{}
}

// SaveUpdateSettings validates and persists optional update manifest URL and Ed25519 public key.
func (c *Controller) SaveUpdateSettings(rawURL, pubKey string) error {
	trimmedURL := strings.TrimSpace(rawURL)
	trimmedPub := strings.TrimSpace(pubKey)
	if trimmedPub != "" {
		if _, err := core.ParseUpdatePublicKey(trimmedPub); err != nil {
			return err
		}
	}
	cfg := core.LoadConfig()
	cfg.UpdateURL = core.NormalizeManifestURL(trimmedURL)
	cfg.UpdatePublicKey = trimmedPub
	if err := core.SaveConfig(cfg); err != nil {
		return err
	}
	c.mu.Lock()
	c.upd.latest, c.upd.notes, c.upd.manifestID, c.upd.status = "", "", "", ""
	c.mu.Unlock()
	c.publishUpdate()
	return nil
}

// CheckAppUpdate only checks the signed manifest. A user-initiated check opens
// the release notes for review, even when periodic automatic updates are on.
func (c *Controller) CheckAppUpdate(ctx context.Context) (core.UpdateCheckResult, error) {
	cfg := core.LoadConfig()
	manifestURL, pubKey := core.ResolveEffectiveUpdateSettings(cfg.UpdateURL, cfg.UpdatePublicKey)
	if manifestURL == "" {
		return core.UpdateCheckResult{CurrentVersion: core.Version}, fmt.Errorf("请先填写更新源地址（HTTPS 清单链接）")
	}
	if pubKey == "" {
		return core.UpdateCheckResult{CurrentVersion: core.Version}, core.ErrUpdateKeyMissing
	}
	res, _, err := c.checkForUpdate(ctx, cfg, manifestURL, pubKey, true)
	return res, err
}

// StartAppUpdateDownload downloads and installs the newer release in the background, whether
// automatic updates are on or not. The snapshots it publishes, and its notification, tell how it
// goes; Shutdown and UninstallAll cancel and wait for it via stopUpdateLoop.
func (c *Controller) StartAppUpdateDownload(reviewedID string) error {
	cfg := core.LoadConfig()
	manifestURL, pubKey := core.ResolveEffectiveUpdateSettings(cfg.UpdateURL, cfg.UpdatePublicKey)
	if manifestURL == "" {
		return fmt.Errorf("请先填写更新源地址（HTTPS 清单链接）")
	}
	if pubKey == "" {
		return core.ErrUpdateKeyMissing
	}
	c.mu.Lock()
	if c.upd.checking || c.upd.installing {
		c.mu.Unlock()
		return errUpdateBusy
	}
	if reviewedID == "" || c.upd.manifestID != reviewedID || c.upd.ready != "" {
		c.mu.Unlock()
		return errors.New("更新内容已变化，请重新检查更新")
	}
	parentCtx := c.updateCtx
	if parentCtx == nil { // no update loop (uninstalled, or a test)
		parentCtx = context.Background()
	}
	st := c.manualUpdateTracker(true)
	st.mu.Lock()
	if st.active {
		st.mu.Unlock()
		c.mu.Unlock()
		return errUpdateBusy
	}
	dlCtx, dlCancel := context.WithCancel(parentCtx)
	st.active = true
	st.cancel = dlCancel
	st.wg.Add(1)
	st.mu.Unlock()
	c.upd.checking = true
	c.mu.Unlock()
	c.publishUpdate()

	go func() {
		defer func() {
			dlCancel()
			st.mu.Lock()
			st.active = false
			st.cancel = nil
			st.mu.Unlock()
			st.wg.Done()
		}()
		if dlCtx.Err() != nil {
			c.mu.Lock()
			c.upd.checking = false
			c.mu.Unlock()
			c.publishUpdate()
			return
		}
		res, manifest, err := c.checkForUpdate(dlCtx, cfg, manifestURL, pubKey, true)
		if err == nil && res.Available && manifest != nil && dlCtx.Err() == nil {
			// The feed can change between review and confirmation. Never
			// substitute a different signed release for the one the user saw.
			if manifest.Signature != reviewedID {
				c.mu.Lock()
				c.upd.status = "更新内容已变化，请重新查看后确认"
				c.mu.Unlock()
				c.publishUpdate()
				c.announce("changed", res.LatestVersion, "Furci 更新内容已变化", "请重新查看更新内容后确认下载。")
				return
			}
			_, _ = c.installUpdate(dlCtx, cfg, *manifest, pubKey, false)
		}
	}()
	return nil
}

// ApplyAppUpdate downloads, SHA-256 + Ed25519 verifies, and stages/applies the latest update package.
func (c *Controller) ApplyAppUpdate(ctx context.Context) (string, error) {
	cfg := core.LoadConfig()
	manifestURL, pubKey := core.ResolveEffectiveUpdateSettings(cfg.UpdateURL, cfg.UpdatePublicKey)
	if manifestURL == "" {
		return "", fmt.Errorf("请先填写更新源地址（HTTPS 清单链接）")
	}
	if pubKey == "" {
		return "", core.ErrUpdateKeyMissing
	}
	res, manifest, err := c.checkForUpdate(ctx, cfg, manifestURL, pubKey, false)
	if err != nil {
		return "", err
	}
	if !res.Available || manifest == nil {
		return res.Summary, nil
	}
	stage, err := c.installUpdate(ctx, cfg, *manifest, pubKey, false)
	if err != nil {
		return "", err
	}
	return stage.Summary, nil
}

// UpdateReady reports the release installed to run from the next start, if any.
func (c *Controller) UpdateReady() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.upd.ready
}

// noteStartedVersion records the version now running and tells the user when it is newer than
// the one that ran before, cleaning up what earlier updates left behind.
func (c *Controller) noteStartedVersion() {
	core.CleanupStaleUpdateFiles(c.selfExe)
	core.CleanupStaleBundleSwaps(c.selfExe, time.Now())
	core.CleanupUpdateDownloads(core.Version)
	prev := core.NoteRunningVersion(core.Version)
	if prev == "" {
		return
	}
	core.AppendEvent("info", "已更新至 v"+core.Version, "上一版本 v"+prev)
	if c.notify != nil {
		c.notify("Furci 已更新", fmt.Sprintf("已从 v%s 更新到 v%s。", prev, core.Version))
	}
}
