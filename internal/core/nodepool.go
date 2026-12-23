package core

import (
	"cmp"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultPoolProbeConcurrency bounds parallel temporary local RelayServer probes
	// so multi-node pool checks stay fast without exhausting loopback ports or upstream limits.
	DefaultPoolProbeConcurrency = 4

	// StickySwitchDeltaThreshold is the minimum composite score advantage (0..100)
	// required for a challenger node to replace a healthy, compliant current primary node,
	// preventing anti-association risk from minor RTT jitter.
	StickySwitchDeltaThreshold = 18

	// BaselineUncheckedPurityScore is the neutral purity baseline used when secondary
	// purity probing was not performed on a reachable, compliant exit.
	BaselineUncheckedPurityScore = 75

	defaultCandidateProbeTimeout = 15 * time.Second
	defaultExitStepTimeout       = 8 * time.Second
	defaultPurityStepTimeout     = 6500 * time.Millisecond
)

// Indirection hooks kept package-internal so offline tests can exercise real RelayServer +
// SOCKS5/HTTP upstream handshakes without requiring external internet reachability.
var (
	poolProbeExitFn   = ProbeExitViaProxy
	poolProbePurityFn = ProbeIPPurity
)

// PoolCandidateResult captures the outbound exit, IP purity, latency, and composite ranking
// of a single candidate static IP in an upstream node pool.
type PoolCandidateResult struct {
	Index          int            `json:"index"`
	Label          string         `json:"label"`
	Upstream       UpstreamConfig `json:"upstream"`
	Reachable      bool           `json:"reachable"`
	Restricted     bool           `json:"restricted"`
	Exit           ExitInfo       `json:"exit"`
	Purity         PurityResult   `json:"purity"`
	LatencyMs      int64          `json:"latencyMs"`
	CompositeScore int            `json:"compositeScore"`
	Summary        string         `json:"summary"`
}

// PoolSelection holds the sorted evaluation results of an upstream pool along with
// the chosen PrimaryIndex and same-country-preferred BackupIndex (indices into the
// input candidates slice, matching PoolCandidateResult.Index, or -1 if unavailable).
type PoolSelection struct {
	Results      []PoolCandidateResult `json:"results"`
	PrimaryIndex int                   `json:"primaryIndex"`
	BackupIndex  int                   `json:"backupIndex"`
	Switched     bool                  `json:"switched"`
	Reason       string                `json:"reason"`
}

// Primary returns the chosen primary PoolCandidateResult and true when PrimaryIndex >= 0.
func (s PoolSelection) Primary() (PoolCandidateResult, bool) {
	if s.PrimaryIndex < 0 {
		return PoolCandidateResult{}, false
	}
	for _, r := range s.Results {
		if r.Index == s.PrimaryIndex {
			return r, true
		}
	}
	return PoolCandidateResult{}, false
}

// Backup returns the chosen backup PoolCandidateResult and true when BackupIndex >= 0.
func (s PoolSelection) Backup() (PoolCandidateResult, bool) {
	if s.BackupIndex < 0 {
		return PoolCandidateResult{}, false
	}
	for _, r := range s.Results {
		if r.Index == s.BackupIndex {
			return r, true
		}
	}
	return PoolCandidateResult{}, false
}

// ScorePoolCandidate computes a 0..100 composite quality score combining IP purity (70% weight)
// and RTT latency (30% weight). Unreachable or Anthropic-restricted exits always score 0.
func ScorePoolCandidate(exit ExitInfo, purity PurityResult, reachable bool) int {
	if !reachable || !exit.Reachable || exit.Restricted {
		return 0
	}
	if cc := strings.TrimSpace(exit.CountryCode); cc != "" {
		if restricted, _ := IsRestrictedCountry(cc); restricted {
			return 0
		}
	}
	if purity.Checked && purity.Grade == PurityGradeRestricted {
		return 0
	}

	purityScore := BaselineUncheckedPurityScore
	if purity.Checked {
		purityScore = clampScore(purity.Score)
	}

	latMs := exit.LatencyMillis
	if latMs <= 0 && purity.LatencyMs > 0 {
		latMs = purity.LatencyMs
	}
	if latMs < 0 {
		latMs = 0
	}

	var latencyScore int
	switch {
	case latMs <= 120:
		latencyScore = 100
	case latMs <= 250:
		latencyScore = 85
	case latMs <= 450:
		latencyScore = 65
	case latMs <= 800:
		latencyScore = 40
	default:
		latencyScore = 20
	}

	composite := (purityScore*70 + latencyScore*30 + 50) / 100
	return clampScore(composite)
}

// ShouldSwitchStickyPrimary implements anti-association sticky hysteresis:
// it switches away from current ONLY when challenger is compliant & reachable AND
// either current is unreachable/restricted or challenger beats current by >= 18 points.
func ShouldSwitchStickyPrimary(current PoolCandidateResult, challenger PoolCandidateResult) bool {
	if !isCandidateHealthy(challenger) {
		return false
	}
	if !isCandidateHealthy(current) {
		return true
	}
	return challenger.CompositeScore-current.CompositeScore >= StickySwitchDeltaThreshold
}

// PoolEvalOption configures optional runtime hooks for EvaluateUpstreamPoolWithOptions.
type PoolEvalOption func(*poolEvalOptions)

type poolEvalOptions struct {
	tunActiveFn    func() bool
	sysEndpointsFn func() []LocalProxyEndpoint
	customPortFn   func() int
}

// WithPoolTunActiveFunc propagates OS TUN detection to the temporary relays used during pool evaluation
// so direct probes under Shadowrocket/Clash real-IP TUN negotiate SOCKS5 first instead of getting HTTP-sniffed.
func WithPoolTunActiveFunc(fn func() bool) PoolEvalOption {
	return func(o *poolEvalOptions) {
		o.tunActiveFn = fn
	}
}

// WithPoolSysEndpointsFunc propagates rich system proxy endpoints (including non-loopback hosts and SOCKS ports)
// into the temporary relays used during pool evaluation.
func WithPoolSysEndpointsFunc(fn func() []LocalProxyEndpoint) PoolEvalOption {
	return func(o *poolEvalOptions) {
		o.sysEndpointsFn = fn
	}
}

// WithPoolCustomPortFunc propagates the user's configured CustomPort into pool evaluation relays.
func WithPoolCustomPortFunc(fn func() int) PoolEvalOption {
	return func(o *poolEvalOptions) {
		o.customPortFn = fn
	}
}

// EvaluateUpstreamPool probes all candidates via bounded-concurrency temporary local RelayServers,
// scores purity and latency, applies sticky primary hysteresis when current matches a pool candidate,
// and selects PrimaryIndex plus a same-country-preferred BackupIndex.
func EvaluateUpstreamPool(
	ctx context.Context,
	candidates []UpstreamConfig,
	current *UpstreamConfig,
	sysProxyPortFn func() int,
) (PoolSelection, error) {
	return EvaluateUpstreamPoolWithOptions(ctx, candidates, current, sysProxyPortFn)
}

// EvaluateUpstreamPoolWithTun is a convenience wrapper around EvaluateUpstreamPoolWithOptions
// that propagates tunActiveFn to every temporary candidate probe RelayServer.
func EvaluateUpstreamPoolWithTun(
	ctx context.Context,
	candidates []UpstreamConfig,
	current *UpstreamConfig,
	sysProxyPortFn func() int,
	tunActiveFn func() bool,
) (PoolSelection, error) {
	return EvaluateUpstreamPoolWithOptions(ctx, candidates, current, sysProxyPortFn, WithPoolTunActiveFunc(tunActiveFn))
}

// EvaluateUpstreamPoolWithOptions probes all candidates with additional optional runtime hooks
// (such as TUN state and multi-endpoint system proxy discovery).
func EvaluateUpstreamPoolWithOptions(
	ctx context.Context,
	candidates []UpstreamConfig,
	current *UpstreamConfig,
	sysProxyPortFn func() int,
	opts ...PoolEvalOption,
) (PoolSelection, error) {
	var evalOpts poolEvalOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&evalOpts)
		}
	}
	if len(candidates) == 0 {
		return PoolSelection{
			PrimaryIndex: -1,
			BackupIndex:  -1,
			Reason:       "候选节点池为空",
		}, fmt.Errorf("候选节点池为空")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return PoolSelection{
			PrimaryIndex: -1,
			BackupIndex:  -1,
			Reason:       "节点池评估已取消",
		}, err
	}

	rawResults := make([]PoolCandidateResult, len(candidates))
	sem := make(chan struct{}, DefaultPoolProbeConcurrency)
	var wg sync.WaitGroup

	for i := range candidates {
		wg.Add(1)
		go func(idx int, cand UpstreamConfig) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
				defer func() { <-sem }()
			case <-ctx.Done():
				u := normalizePoolCandidate(cand)
				rawResults[idx] = PoolCandidateResult{
					Index:          idx,
					Label:          poolCandidateLabel(u, idx),
					Upstream:       u,
					Reachable:      false,
					Exit:           ExitInfo{Reachable: false, Message: "评估已取消"},
					CompositeScore: 0,
					Summary:        "评估已取消",
				}
				return
			}
			rawResults[idx] = probeSinglePoolCandidate(ctx, idx, cand, sysProxyPortFn, evalOpts)
		}(i, candidates[i])
	}
	wg.Wait()

	sorted := make([]PoolCandidateResult, len(rawResults))
	copy(sorted, rawResults)
	slices.SortFunc(sorted, comparePoolCandidates)

	sel := PoolSelection{
		Results:      sorted,
		PrimaryIndex: -1,
		BackupIndex:  -1,
	}

	if len(sorted) == 0 || !isCandidateHealthy(sorted[0]) || sorted[0].CompositeScore <= 0 {
		hasRestricted := false
		for _, r := range sorted {
			if r.Restricted {
				hasRestricted = true
				break
			}
		}
		if hasRestricted {
			sel.Reason = "候选池内无合规可用节点（受限地区节点已自动排除）"
		} else if err := ctx.Err(); err != nil {
			sel.Reason = "节点池测速超时或已取消"
			return sel, err
		} else {
			sel.Reason = "候选池内所有节点均不可达"
		}
		return sel, nil
	}

	best := sorted[0]
	primaryRes := best

	if current != nil && hasUpstreamIdentity(*current) {
		var matchedCurrent *PoolCandidateResult
		for i := range sorted {
			if sameUpstreamEndpoint(*current, sorted[i].Upstream) {
				matchedCurrent = &sorted[i]
				break
			}
		}
		if matchedCurrent != nil {
			if matchedCurrent.Index == best.Index {
				primaryRes = *matchedCurrent
				sel.Switched = false
				sel.Reason = fmt.Sprintf("保持当前最优主节点 (%s)", primaryRes.Summary)
			} else if ShouldSwitchStickyPrimary(*matchedCurrent, best) {
				primaryRes = best
				sel.Switched = true
				if !isCandidateHealthy(*matchedCurrent) {
					sel.Reason = fmt.Sprintf("原主节点不可用或处于受限区，已切换至最优节点 (%s)", best.Summary)
				} else {
					delta := best.CompositeScore - matchedCurrent.CompositeScore
					sel.Reason = fmt.Sprintf("发现显著更优节点 (+%d分)，已切换主节点 (%s)", delta, best.Summary)
				}
			} else {
				primaryRes = *matchedCurrent
				sel.Switched = false
				delta := best.CompositeScore - matchedCurrent.CompositeScore
				sel.Reason = fmt.Sprintf("防关联粘滞保持当前主节点 (%s，分差 %d < %d)", primaryRes.Summary, delta, StickySwitchDeltaThreshold)
			}
		} else {
			primaryRes = best
			sel.Switched = true
			sel.Reason = fmt.Sprintf("已从节点池择优切换主节点 (%s)", best.Summary)
		}
	} else {
		primaryRes = best
		sel.Switched = true
		sel.Reason = fmt.Sprintf("已择优选定主节点 (%s)", best.Summary)
	}

	sel.PrimaryIndex = primaryRes.Index
	sel.BackupIndex = pickSameCountryPreferredBackup(sorted, primaryRes)
	return sel, nil
}

// ParsePoolLines parses newline-separated static proxy lines or cg1:// activation tokens,
// ignoring blank lines and '#' comments while deduplicating identical endpoints.
func ParsePoolLines(text string) ([]UpstreamConfig, error) {
	if strings.TrimSpace(text) == "" {
		return nil, nil
	}

	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var out []UpstreamConfig
	seen := make(map[string]struct{})

	addUnique := func(u UpstreamConfig) {
		norm := normalizePoolCandidate(u)
		if !norm.IsValid() {
			return
		}
		dk := poolDedupKey(norm)
		if _, exists := seen[dk]; exists {
			return
		}
		seen[dk] = struct{}{}
		out = append(out, norm)
	}

	for idx, rawLine := range lines {
		lineNum := idx + 1
		for _, subLine := range strings.Split(rawLine, "\r") {
			trimmed := strings.TrimSpace(subLine)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}

			body, inlineComment := splitInlinePoolComment(trimmed)
			if body == "" {
				continue
			}

			if strings.HasPrefix(strings.ToLower(body), ActivationTokenPrefix) {
				payload, err := DecodeActivationToken(body)
				if err != nil {
					return nil, fmt.Errorf("第 %d 行激活码解析失败: %w", lineNum, err)
				}
				pri := payload.Upstream
				pri.Bundled = true
				if strings.TrimSpace(pri.Label) == "" && inlineComment != "" {
					pri.Label = inlineComment
				}
				addUnique(pri)
				if payload.BackupUpstream != nil && payload.BackupUpstream.IsValid() {
					bak := *payload.BackupUpstream
					bak.Bundled = true
					addUnique(bak)
				}
				for _, pNode := range payload.UpstreamPool {
					if pNode.IsValid() {
						pNode.Bundled = true
						addUnique(pNode)
					}
				}
				continue
			}

			u, err := ParseProxyLine(body)
			if err != nil {
				return nil, fmt.Errorf("第 %d 行代理格式错误: %w", lineNum, err)
			}
			if strings.TrimSpace(u.Label) == "" && inlineComment != "" {
				u.Label = inlineComment
			}
			addUnique(u)
		}
	}

	return out, nil
}

func probeSinglePoolCandidate(
	ctx context.Context,
	index int,
	candidate UpstreamConfig,
	sysProxyPortFn func() int,
	evalOpts poolEvalOptions,
) PoolCandidateResult {
	u := normalizePoolCandidate(candidate)
	label := poolCandidateLabel(u, index)

	if !u.IsValid() {
		return PoolCandidateResult{
			Index:          index,
			Label:          label,
			Upstream:       u,
			Reachable:      false,
			Restricted:     false,
			Exit:           ExitInfo{Reachable: false, Message: "节点地址或端口无效"},
			CompositeScore: 0,
			Summary:        "配置无效 · 节点地址或端口缺失",
		}
	}

	candCtx, cancelCand := context.WithTimeout(ctx, defaultCandidateProbeTimeout)
	defer cancelCand()

	if candCtx.Err() != nil {
		return PoolCandidateResult{
			Index:          index,
			Label:          label,
			Upstream:       u,
			Reachable:      false,
			Exit:           ExitInfo{Reachable: false, Message: "评估已取消"},
			CompositeScore: 0,
			Summary:        "评估已取消",
		}
	}

	relayOpts := []RelayOption{WithTrafficMeter(newEphemeralProbeMeter())}
	if evalOpts.tunActiveFn != nil {
		relayOpts = append(relayOpts, WithTunActiveFunc(evalOpts.tunActiveFn))
	}
	if evalOpts.sysEndpointsFn != nil {
		relayOpts = append(relayOpts, WithSysEndpointsFunc(evalOpts.sysEndpointsFn))
	}
	if evalOpts.customPortFn != nil {
		relayOpts = append(relayOpts, WithCustomPortFunc(evalOpts.customPortFn))
	}
	srv := NewRelayServer(u, sysProxyPortFn, relayOpts...)
	port, err := srv.Start()
	if err != nil {
		return PoolCandidateResult{
			Index:          index,
			Label:          label,
			Upstream:       u,
			Reachable:      false,
			Exit:           ExitInfo{Reachable: false, Message: err.Error()},
			CompositeScore: 0,
			Summary:        "不可达 · 本地测速中转启动失败",
		}
	}
	defer srv.Stop()

	// Ensure the relay's accept loop is active before any early return can invoke srv.Stop().
	_ = IsLocalPortOpen(port, 150*time.Millisecond)

	exitCtx, cancelExit := context.WithTimeout(candCtx, defaultExitStepTimeout)
	exit := poolProbeExitFn(exitCtx, port)
	cancelExit()

	if !exit.Reachable {
		return PoolCandidateResult{
			Index:          index,
			Label:          label,
			Upstream:       u,
			Reachable:      false,
			Restricted:     false,
			Exit:           exit,
			CompositeScore: 0,
			Summary:        formatCandidateSummary(exit, PurityResult{}, false, false, 0, 0),
		}
	}

	restricted := exit.Restricted
	if !restricted && strings.TrimSpace(exit.CountryCode) != "" {
		restricted, _ = IsRestrictedCountry(exit.CountryCode)
	}
	if restricted {
		exit.Restricted = true
	}

	var purity PurityResult
	if restricted {
		purity = ComputePurityScore(exit, "", 0)
	} else {
		proto := exit.Protocol
		if proto == "" {
			proto = ProtoHTTP
		}
		purityCtx, cancelPurity := context.WithTimeout(candCtx, defaultPurityStepTimeout)
		purity = poolProbePurityFn(purityCtx, port, proto, exit)
		cancelPurity()
		ApplyPurityToExit(&exit, purity)
		if exit.Restricted || purity.Grade == PurityGradeRestricted {
			restricted = true
			exit.Restricted = true
		}
	}

	latMs := exit.LatencyMillis
	if latMs <= 0 && purity.LatencyMs > 0 {
		latMs = purity.LatencyMs
		exit.LatencyMillis = latMs
	}
	if latMs < 0 {
		latMs = 0
	}

	score := ScorePoolCandidate(exit, purity, exit.Reachable)
	summary := formatCandidateSummary(exit, purity, exit.Reachable, restricted, score, latMs)

	return PoolCandidateResult{
		Index:          index,
		Label:          label,
		Upstream:       u,
		Reachable:      exit.Reachable,
		Restricted:     restricted,
		Exit:           exit,
		Purity:         purity,
		LatencyMs:      latMs,
		CompositeScore: score,
		Summary:        summary,
	}
}

func pickSameCountryPreferredBackup(sorted []PoolCandidateResult, primary PoolCandidateResult) int {
	primaryCC := strings.ToUpper(strings.TrimSpace(primary.Exit.CountryCode))
	if primaryCC != "" {
		for _, r := range sorted {
			if r.Index == primary.Index || !isCandidateHealthy(r) || r.CompositeScore <= 0 {
				continue
			}
			if strings.EqualFold(strings.TrimSpace(r.Exit.CountryCode), primaryCC) {
				return r.Index
			}
		}
	}
	for _, r := range sorted {
		if r.Index == primary.Index || !isCandidateHealthy(r) || r.CompositeScore <= 0 {
			continue
		}
		return r.Index
	}
	return -1
}

func comparePoolCandidates(a, b PoolCandidateResult) int {
	aOK := isCandidateHealthy(a) && a.CompositeScore > 0
	bOK := isCandidateHealthy(b) && b.CompositeScore > 0
	if aOK != bOK {
		if aOK {
			return -1
		}
		return 1
	}
	if c := cmp.Compare(b.CompositeScore, a.CompositeScore); c != 0 {
		return c
	}
	if c := cmp.Compare(b.Purity.Score, a.Purity.Score); c != 0 {
		return c
	}
	if a.Purity.IsNative != b.Purity.IsNative {
		if a.Purity.IsNative {
			return -1
		}
		return 1
	}
	if aOK && bOK {
		if c := cmp.Compare(a.LatencyMs, b.LatencyMs); c != 0 {
			return c
		}
	}
	return cmp.Compare(a.Index, b.Index)
}

func isCandidateHealthy(c PoolCandidateResult) bool {
	if !c.Reachable || c.Restricted || c.Exit.Restricted {
		return false
	}
	if cc := strings.TrimSpace(c.Exit.CountryCode); cc != "" {
		if restricted, _ := IsRestrictedCountry(cc); restricted {
			return false
		}
	}
	if c.Purity.Checked && c.Purity.Grade == PurityGradeRestricted {
		return false
	}
	if c.Exit != (ExitInfo{}) && !c.Exit.Reachable {
		return false
	}
	return true
}

func normalizePoolCandidate(u UpstreamConfig) UpstreamConfig {
	unsealUpstreamInPlace(&u)
	u.Host = strings.TrimSpace(u.Host)
	u.Label = strings.TrimSpace(u.Label)
	if strings.TrimSpace(u.Protocol) == "" {
		u.Protocol = UpstreamProtoAuto
	}
	if strings.TrimSpace(u.DialMode) == "" {
		u.DialMode = DialAuto
	}
	return u
}

func poolCandidateLabel(u UpstreamConfig, index int) string {
	if u.Bundled {
		lbl := strings.TrimSpace(u.Label)
		if lbl == "" && strings.TrimSpace(u.SealedSecret) != "" {
			if unsealed, err := UnsealUpstreamSecret(u.SealedSecret); err == nil {
				lbl = strings.TrimSpace(unsealed.Label)
			}
		}
		if lbl == "" {
			return fmt.Sprintf("节点 #%d · 预置加密节点", index+1)
		}
		return fmt.Sprintf("%s · 预置加密节点", lbl)
	}
	if !u.IsValid() {
		return fmt.Sprintf("节点 #%d · 未配置", index+1)
	}
	return u.MaskedSummary()
}

func formatCandidateSummary(
	exit ExitInfo,
	purity PurityResult,
	reachable bool,
	restricted bool,
	score int,
	latMs int64,
) string {
	cc := strings.ToUpper(strings.TrimSpace(exit.CountryCode))
	if restricted {
		if cc != "" {
			return fmt.Sprintf("%s · 受限地区已排除", cc)
		}
		return "受限地区已排除"
	}
	if !reachable || !exit.Reachable {
		return "不可达 · 连接超时或鉴权失败"
	}
	if cc == "" {
		cc = "未知"
	}
	kind := purityKindShortLabel(exit, purity)
	if ip := exit.DisplayIP(); ip != "" {
		return fmt.Sprintf("%s · %s · %s · %d分 · %dms", cc, kind, ip, score, latMs)
	}
	return fmt.Sprintf("%s · %s · %d分 · %dms", cc, kind, score, latMs)
}

func purityKindShortLabel(exit ExitInfo, purity PurityResult) string {
	if purity.Checked && strings.TrimSpace(purity.Grade) != "" {
		if before, _, ok := strings.Cut(purity.Grade, " · "); ok && strings.TrimSpace(before) != "" {
			return strings.TrimSpace(before)
		}
		return strings.TrimSpace(purity.Grade)
	}
	if strings.TrimSpace(exit.NodeLabel) != "" {
		return strings.TrimSpace(exit.NodeLabel)
	}
	return "可用节点"
}

func hasUpstreamIdentity(u UpstreamConfig) bool {
	return u.IsValid() || strings.TrimSpace(u.SealedSecret) != ""
}

func sameUpstreamEndpoint(a, b UpstreamConfig) bool {
	na := normalizePoolCandidate(a)
	nb := normalizePoolCandidate(b)
	if !na.IsValid() || !nb.IsValid() {
		return false
	}
	if na.Key() == nb.Key() {
		return true
	}
	return strings.EqualFold(na.Host, nb.Host) &&
		na.Port == nb.Port &&
		na.Username == nb.Username &&
		na.Password == nb.Password
}

func poolDedupKey(u UpstreamConfig) string {
	proto := strings.ToLower(strings.TrimSpace(u.Protocol))
	if proto == "" {
		proto = UpstreamProtoAuto
	}
	return proto +
		"|" + strings.ToLower(strings.TrimSpace(u.Host)) +
		":" + strconv.Itoa(u.Port) +
		"|" + u.Username +
		"|" + u.Password
}

// splitInlinePoolComment separates an optional trailing " # label" comment from a proxy line.
// A '#' is treated as a comment delimiter ONLY when preceded by whitespace so passwords
// containing '#' in host:port:user:pass remain intact.
func splitInlinePoolComment(line string) (body, comment string) {
	for i := 1; i < len(line); i++ {
		if line[i] == '#' && (line[i-1] == ' ' || line[i-1] == '\t') {
			return strings.TrimSpace(line[:i]), strings.TrimSpace(line[i+1:])
		}
	}
	return line, ""
}

func newEphemeralProbeMeter() *TrafficMeter {
	return &TrafficMeter{
		customPath: filepath.Join(os.TempDir(), "furci-ephemeral-pool-probe-nonexistent", "traffic.json"),
	}
}

func clampScore(v int) int {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}
