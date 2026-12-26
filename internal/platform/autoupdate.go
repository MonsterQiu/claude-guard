package platform

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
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

var (
	errUpdateSourceMissing = errors.New("请先填写更新源地址（HTTPS 清单链接）")
	errUpdateBusy          = errors.New("正在处理更新，请稍候")
)

// updateStatus is what the guard knows of newer releases. Controller.mu guards it.
type updateStatus struct {
	latest      string // newest verified release newer than this one, "" when up to date
	notes       string // its release notes
	manifestID  string // signature covers the version, notes and packages
	reviewID    string // leave a manual decision to the user for this session
	readyID     string
	readyNotes  string // a later check can find a different release before restart
	ready       string // the release installed in place, which runs from the next start
	detail      core.UpdateDetail
	readyDetail core.UpdateDetail
	manualID    string // signature of the verified package saved for manual installation
	manualNote  string
	manualPath  string
	cancel      context.CancelFunc
	canceled    bool
	stopped     bool
	status      string          // the outcome of the last check or download
	announced   map[string]bool // the notifications sent, by kind and release
	failLogged  string          // the last download failure written to the event log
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
	c.cancelUpdates, c.updateKick, c.updatesEnded = cancel, kick, ended
	c.upd.stopped = false
	c.mu.Unlock()

	go func() {
		defer close(ended)
		timer := time.NewTimer(nextUpdateDelay(updateFirstCheck))
		defer timer.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-kick:
				timer.Stop()
			case <-timer.C:
			}
			timer.Reset(nextUpdateDelay(c.autoUpdateOnce(ctx)))
		}
	}()
}

// stopUpdateLoop cancels both scheduled and user-initiated work, and lets
// uninstall wait for cleanup before removing the state directory.
func (c *Controller) stopUpdateLoop() <-chan struct{} {
	c.mu.Lock()
	cancel, loopEnded := c.cancelUpdates, c.updatesEnded
	c.cancelUpdates, c.updateKick = nil, nil
	c.upd.stopped = true
	if c.upd.cancel != nil {
		c.upd.cancel()
	}
	c.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if loopEnded != nil {
			<-loopEnded
		}
		// Join even the last snapshot callback of a manual download.
		c.updateMu.Lock()
		c.updateMu.Unlock()
	}()
	return done
}

// An update holds updateMu from reading the source to publishing the result.
// Never hold the controller's main lock during disk or network I/O.
type updateTask struct {
	c                       *Controller
	ctx                     context.Context
	cfg                     core.Config
	manifestURL, pubKey     string
	noticeTitle, noticeBody string
	manual                  bool
}

func (c *Controller) beginUpdate(parent context.Context, reviewedID string) (*updateTask, error) {
	if !c.updateMu.TryLock() {
		return nil, errUpdateBusy
	}
	cfg := core.LoadConfig()
	manifestURL, pubKey := core.ResolveEffectiveUpdateSettings(cfg.UpdateURL, cfg.UpdatePublicKey)
	if manifestURL == "" || pubKey == "" {
		c.updateMu.Unlock()
		if manifestURL == "" {
			return nil, errUpdateSourceMissing
		}
		return nil, core.ErrUpdateKeyMissing
	}
	c.mu.Lock()
	u := &c.upd
	if u.stopped {
		c.mu.Unlock()
		c.updateMu.Unlock()
		return nil, errUpdateBusy
	}
	if reviewedID != "" {
		if u.manifestID != reviewedID || u.ready != "" {
			c.mu.Unlock()
			c.updateMu.Unlock()
			return nil, errors.New("更新内容已变化，请重新检查更新")
		}
		u.detail.Phase = core.UpdateConfirming
		u.detail.Received, u.detail.BytesPerSecond = 0, 0
		u.reviewID = reviewedID
	}
	ctx, cancel := context.WithCancel(parent)
	u.cancel, u.canceled = cancel, false
	c.mu.Unlock()
	c.publishUpdate()
	return &updateTask{c: c, ctx: ctx, cfg: cfg, manifestURL: manifestURL, pubKey: pubKey, manual: reviewedID != ""}, nil
}

func (t *updateTask) finish() {
	c := t.c
	c.mu.Lock()
	u := &c.upd
	stopping := t.ctx.Err() != nil
	u.cancel()
	u.cancel = nil
	if u.canceled {
		u.detail.Phase = core.UpdateCanceled
		u.detail.Received, u.detail.BytesPerSecond = 0, 0
		u.status = "已取消下载"
	} else if stopping && (u.detail.Phase.CanCancel() || u.detail.Phase == core.UpdatePreparing) {
		u.detail.Phase = ""
		u.status = "更新已停止"
	}
	notify := !u.canceled && !u.stopped && t.noticeTitle != "" && c.notify != nil
	c.mu.Unlock()
	c.publishUpdate()
	c.updateMu.Unlock()
	if notify {
		c.notify(t.noticeTitle, t.noticeBody)
	}
}

// CancelAppUpdate only cancels the transfer the user is looking at. The same
// lock closes this window after EOF, before verification and installation.
func (c *Controller) CancelAppUpdate(reviewedID string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	u := &c.upd
	if u.cancel == nil || !u.detail.Phase.CanCancel() || u.canceled || reviewedID == "" || u.manifestID != reviewedID {
		return false
	}
	u.canceled = true
	u.reviewID = reviewedID
	u.cancel()
	return true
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
	task, err := c.beginUpdate(ctx, "")
	if err != nil {
		if err == errUpdateBusy {
			return updateRetryAfter
		}
		return updateCheckEvery
	}
	defer task.finish()
	res, manifest, err := task.checkForUpdate(false)
	if err != nil {
		return updateRetryAfter
	}
	if !res.Available || manifest == nil {
		return updateCheckEvery
	}
	ver := core.NormalizeSemver(res.LatestVersion)
	c.mu.RLock()
	hidden, pending, reviewed := c.upd.latest == "", c.upd.ready != "", c.upd.reviewID == manifest.Signature
	phase := c.upd.detail.Phase
	c.mu.RUnlock()
	if pending || hidden || phase == core.UpdateManual || (reviewed && (phase == core.UpdateCanceled || phase == core.UpdateFailed)) {
		return updateCheckEvery
	}
	if !task.cfg.AutoUpdateEnabled() || reviewed {
		task.announce("available", ver, "发现 Furci 新版本 v"+ver, "点击窗口右上角的更新按钮查看更新内容。")
		return updateCheckEvery
	}
	if _, err := task.installUpdate(*manifest); err != nil && !errors.Is(err, context.Canceled) {
		return updateRetryAfter
	}
	return updateCheckEvery
}

// checkForUpdate records a manual review before publishing the offer. A scheduled
// check for the same release must not download it while the user decides.
func (t *updateTask) checkForUpdate(forReview bool) (core.UpdateCheckResult, *core.UpdateManifest, error) {
	c, ctx := t.c, t.ctx
	checkCtx, cancel := context.WithTimeout(ctx, updateCheckLimit)
	res, manifest, err := core.CheckForUpdate(checkCtx, t.manifestURL, core.Version, t.pubKey, c.updateRoute(t.cfg))
	cancel()

	var target string
	var asset core.UpdateAsset
	var manualOK bool
	if err == nil && res.Available {
		target, asset, _ = core.ResolvePlatformAsset(*manifest, runtime.GOOS, runtime.GOARCH)
		if universal, ok := manifest.Platforms["darwin/universal"]; ok && strings.HasPrefix(target, "darwin/") && universal.SHA256 == asset.SHA256 {
			target = "darwin/universal"
		}
		c.mu.RLock()
		manual, path := c.upd.manualID == manifest.Signature, c.upd.manualPath
		c.mu.RUnlock()
		manualOK = manual && core.MatchesUpdateFile(path, asset.Size, asset.SHA256)
	}
	now := time.Now()
	reminder := readReminder()
	remind := !forReview && err == nil && res.Available && reminder.Version == core.NormalizeSemver(res.LatestVersion)
	if remind && reminder.Until > 0 && now.Unix() >= reminder.Until && ctx.Err() == nil {
		_ = os.Remove(reminderFile())
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	u := &c.upd
	if ctx.Err() != nil {
		return res, nil, ctx.Err()
	}
	switch {
	case err != nil:
		u.status = fmt.Sprintf("检查更新失败（%s）：%s", now.Format("01-02 15:04"), core.SanitizeDiagText(err.Error()))
		if u.detail.Phase == core.UpdateConfirming {
			u.detail.Phase = core.UpdateFailed
			t.noticeTitle, t.noticeBody = "Furci 更新失败", "无法核对更新内容，请检查更新后重试。"
		}
	case !res.Available:
		u.latest, u.notes, u.manifestID = "", "", ""
		u.detail = core.UpdateDetail{}
		if u.ready == "" {
			u.status = fmt.Sprintf("已是最新版本（%s 检查）", now.Format("01-02 15:04"))
		}
	default:
		ver := core.NormalizeSemver(res.LatestVersion)
		if remind && u.ready == "" {
			if reminder.Until == 0 || now.Unix() < reminder.Until {
				u.hideOffer(reminder)
				return res, manifest, nil
			}
			// A reminder is an invitation to review, even with automatic updates enabled.
			u.reviewID = manifest.Signature
		}
		if !forReview && !remind && u.manifestID == manifest.Signature && u.reviewID == manifest.Signature &&
			(u.detail.Phase == core.UpdateCanceled || u.detail.Phase == core.UpdateFailed) {
			return res, manifest, nil
		}
		u.latest, u.notes, u.manifestID = ver, res.Notes, manifest.Signature
		confirming := u.detail.Phase == core.UpdateConfirming
		u.detail = core.UpdateDetail{PublishedAt: manifest.PublishedAt, Size: asset.Size, Target: target}
		if confirming {
			u.detail.Phase = core.UpdateConfirming
		}
		if forReview {
			u.reviewID = manifest.Signature
		}
		switch {
		case u.ready != "":
			u.status = readyText(u.ready)
		case u.manualID == manifest.Signature:
			if manualOK {
				u.detail.Phase, u.detail.ManualPath, u.detail.ManualSHA256 = core.UpdateManual, u.manualPath, asset.SHA256
				u.status = u.manualNote
				break
			}
			u.manualID = ""
			fallthrough
		default:
			u.status = fmt.Sprintf("已通过签名校验（%s 检查）", now.Format("01-02 15:04"))
		}
	}
	return res, manifest, err
}

// Limit progress callbacks to four per second, plus the first and last chunk.
// The streaming loop runs this synchronously; no polling or extra goroutines.
func (c *Controller) updateProgress(ctx context.Context, total int64) func(int64) {
	previous, at := int64(0), time.Now()
	return func(n int64) {
		now := time.Now()
		elapsed := now.Sub(at)
		if n < total && previous != 0 && elapsed < 250*time.Millisecond {
			return
		}
		c.mu.Lock()
		u := &c.upd
		if ctx.Err() != nil {
			c.mu.Unlock()
			return
		}
		u.detail.Received = min(n, total)
		if elapsed > 0 {
			u.detail.BytesPerSecond = int64(float64(n-previous) / elapsed.Seconds())
		}
		if n >= total {
			u.detail.Phase = core.UpdatePreparing
			u.status = "正在校验并准备更新…"
		}
		previous, at = n, now
		snap := c.lastSnapshot
		snap.UpdateDetail, snap.UpdateStatus = u.detail, u.status
		c.lastSnapshot = snap
		cb := c.onUpdate
		c.mu.Unlock()
		if snap.Version != "" && cb != nil {
			snap.UpdateProgressOnly = true
			cb(snap)
		}
	}
}

func (t *updateTask) installUpdate(m core.UpdateManifest) (core.UpdateStageResult, error) {
	c, ctx := t.c, t.ctx
	ver := core.NormalizeSemver(m.Version)
	c.mu.Lock()
	u := &c.upd
	if ctx.Err() != nil {
		c.mu.Unlock()
		return core.UpdateStageResult{}, ctx.Err()
	}
	if u.ready != "" {
		note := readyText(u.ready)
		c.mu.Unlock()
		return core.UpdateStageResult{Applied: true, NeedsRestart: true, Summary: note}, nil
	}
	if u.manualID == m.Signature {
		note := u.manualNote
		c.mu.Unlock()
		return core.UpdateStageResult{Summary: note}, nil
	}
	u.detail.Phase = core.UpdateDownloading
	u.status = "正在下载 v" + ver + "…"
	total := u.detail.Size
	c.mu.Unlock()
	c.publishUpdate()

	fetchCtx, cancel := context.WithTimeout(ctx, updateFetchLimit)
	defer cancel()
	res, err := core.InstallUpdateWithProgress(fetchCtx, m, t.pubKey, c.updateRoute(t.cfg), c.selfExe, c.updateProgress(fetchCtx, total))

	c.mu.Lock()
	if ctx.Err() != nil && err != nil {
		c.mu.Unlock()
		return res, ctx.Err()
	}
	var kind, title, body string
	logFailure := false
	switch {
	case err != nil:
		u.detail.Phase = core.UpdateFailed
		body = core.SanitizeDiagText(err.Error())
		u.status = "更新下载失败：" + body
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			u.status = "更新下载失败，连接超时。请检查网络后重试。"
		case errors.Is(err, os.ErrPermission):
			u.status = "更新下载失败，请检查更新目录的写入权限后重试。"
		}
		logFailure = u.failLogged != body
		u.failLogged = body
	case res.Applied:
		u.ready, u.readyNotes, u.readyID, u.failLogged = ver, m.Notes, m.Signature, ""
		u.detail.Phase = ""
		u.readyDetail = u.detail
		u.status = "已下载并通过签名校验，重启后生效"
		res.Summary = readyText(ver)
		kind, title, body = "ready", "Furci 新版本已就绪", readyText(ver)+"。"
	default:
		_, asset, _ := core.ResolvePlatformAsset(m, runtime.GOOS, runtime.GOARCH)
		u.manualID, u.manualPath, u.failLogged = m.Signature, res.StagedPath, ""
		u.manualNote = "安装包已验证并保存，点击「查看安装包」进行手动安装"
		u.detail.Phase, u.detail.ManualPath, u.detail.ManualSHA256 = core.UpdateManual, res.StagedPath, asset.SHA256
		u.status = u.manualNote
		kind, title, body = "manual", "Furci v"+ver+" 需要手动安装", u.manualNote
	}
	c.mu.Unlock()
	if err != nil {
		if logFailure {
			core.AppendEvent("warn", "更新下载失败", body)
		}
		if logFailure || t.manual {
			t.noticeTitle, t.noticeBody = "Furci 更新失败", "点击更新按钮查看原因并重试。"
		}
		return res, err
	}
	if r := readReminder(); r.Version == ver {
		_ = os.Remove(reminderFile())
	}
	core.AppendEvent("info", "已下载签名更新包 v"+ver, body)
	t.announce(kind, ver, title, body)
	return res, nil
}

func readyText(ver string) string {
	return "v" + ver + " 已下载并通过签名校验，重启 Furci 后生效"
}

// announce notifies title and body once for each kind of news ("available", "ready", "manual")
// about each release.
func (t *updateTask) announce(kind, ver, title, body string) {
	c := t.c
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
	if first {
		t.noticeTitle, t.noticeBody = title, body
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
	if u.ready == "" {
		snap.UpdateAvailableVersion = u.latest
	}
	snap.UpdateNotes, snap.UpdateManifestID, snap.UpdateDetail = u.notes, u.manifestID, u.detail
	if u.ready != "" {
		snap.UpdateNotes, snap.UpdateManifestID, snap.UpdateDetail = u.readyNotes, u.readyID, u.readyDetail
	}
	snap.UpdateBusy = u.cancel != nil
	snap.UpdateStatus = u.status
	switch {
	case u.detail.Phase == core.UpdateConfirming:
		snap.UpdateStatus = "正在核对更新…"
	case snap.UpdateBusy && u.detail.Phase != core.UpdateDownloading && u.detail.Phase != core.UpdatePreparing:
		snap.UpdateStatus = "正在检查更新…"
	case u.ready != "":
		snap.UpdateStatus = readyText(u.ready)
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
	if !c.updateMu.TryLock() {
		return errUpdateBusy
	}
	defer c.updateMu.Unlock()
	c.mu.RLock()
	stopped := c.upd.stopped
	c.mu.RUnlock()
	if stopped {
		return errUpdateBusy
	}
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
	c.upd.detail = core.UpdateDetail{}
	c.upd.reviewID = ""
	c.mu.Unlock()
	c.publishUpdate()
	return nil
}

// CheckAppUpdate only checks the signed manifest. A user-initiated check opens
// the release notes for review, even when periodic automatic updates are on.
func (c *Controller) CheckAppUpdate(ctx context.Context) (core.UpdateCheckResult, error) {
	task, err := c.beginUpdate(ctx, "")
	if err != nil {
		return core.UpdateCheckResult{CurrentVersion: core.Version}, err
	}
	defer task.finish()
	res, _, err := task.checkForUpdate(true)
	return res, err
}

// StartAppUpdateDownload rechecks the exact signed offer before fetching its package.
func (c *Controller) StartAppUpdateDownload(reviewedID string) error {
	if reviewedID == "" {
		return errors.New("请先查看更新内容")
	}
	task, err := c.beginUpdate(context.Background(), reviewedID)
	if err != nil {
		return err
	}
	go func() {
		defer task.finish()
		res, m, err := task.checkForUpdate(true)
		if err != nil || !res.Available || m == nil || task.ctx.Err() != nil {
			return
		}
		if m.Signature != reviewedID {
			c.mu.Lock()
			c.upd.detail.Phase = ""
			c.upd.status = "更新内容已变化，请重新查看后确认"
			c.mu.Unlock()
			task.announce("changed", res.LatestVersion, "Furci 更新内容已变化", "请重新查看更新内容后确认下载。")
			return
		}
		_, _ = task.installUpdate(*m)
	}()
	return nil
}

// ApplyAppUpdate downloads, SHA-256 + Ed25519 verifies, and stages/applies the latest update package.
func (c *Controller) ApplyAppUpdate(ctx context.Context) (string, error) {
	task, err := c.beginUpdate(ctx, "")
	if err != nil {
		return "", err
	}
	defer task.finish()
	res, manifest, err := task.checkForUpdate(true)
	if err != nil {
		return "", err
	}
	if !res.Available || manifest == nil {
		return res.Summary, nil
	}
	stage, err := task.installUpdate(*manifest)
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
