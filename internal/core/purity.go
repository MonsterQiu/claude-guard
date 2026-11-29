package core

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const (
	PurityGradeNative     = "原生住宅 · 优"
	PurityGradeBroadcast  = "广播住宅 · 良"
	PurityGradeStandard   = "常规网络 · 良"
	PurityGradeHosting    = "公共机房 · 一般"
	PurityGradeRestricted = "高危受限 · 禁"
)

var (
	purityIPWhoURL = "https://ipwho.is/"
	purityTraceURL = "https://www.cloudflare.com/cdn-cgi/trace"
)

// PurityResult holds the deep IP purity, ASN type, native-vs-broadcast geo consistency,
// and RTT jitter assessment for the active outbound proxy/relay exit.
type PurityResult struct {
	Checked      bool   `json:"checked"`
	Score        int    `json:"score"`
	Grade        string `json:"grade"`
	IsNative     bool   `json:"isNative"`
	NativeDetail string `json:"nativeDetail"`
	ASNType      string `json:"asnType"`
	LatencyMs    int64  `json:"latencyMs"`
	JitterMs     int64  `json:"jitterMs"`
	Summary      string `json:"summary"`
}

// ComputePurityScore deterministically scores an exit node from primary exit metadata,
// an optional secondary geo-IP country code, and measured RTT jitter in milliseconds.
func ComputePurityScore(exit ExitInfo, secondaryCountry string, jitterMs int64) PurityResult {
	jitter := jitterMs
	if jitter < 0 {
		jitter = 0
	}
	lat := exit.LatencyMillis
	if lat < 0 {
		lat = 0
	}

	cc1 := strings.ToUpper(strings.TrimSpace(exit.CountryCode))
	cc2 := strings.ToUpper(strings.TrimSpace(secondaryCountry))

	restricted := exit.Restricted
	if !restricted && cc1 != "" {
		restricted, _ = IsRestrictedCountry(cc1)
	}
	asnType := resolvePurityASNType(exit)

	if restricted {
		if asnType == "" {
			asnType = "isp"
		}
		detail := "出口位于 Anthropic 受限地区"
		if cc1 != "" {
			detail = fmt.Sprintf("出口位于受限高危地区 (%s)", cc1)
		}
		return PurityResult{
			Checked:      true,
			Score:        0,
			Grade:        PurityGradeRestricted,
			IsNative:     false,
			NativeDetail: detail,
			ASNType:      asnType,
			LatencyMs:    lat,
			JitterMs:     jitter,
			Summary:      fmt.Sprintf("%s (0/100) · %s", PurityGradeRestricted, detail),
		}
	}

	if !exit.Reachable && cc1 == "" && exit.NodeType == "" && strings.TrimSpace(exit.Org) == "" {
		return PurityResult{
			Checked:      false,
			Score:        0,
			Grade:        "未检测",
			IsNative:     false,
			NativeDetail: "代理通道不可达",
			LatencyMs:    lat,
			JitterMs:     jitter,
			Summary:      "代理通道不可达，未完成节点纯净度评估",
		}
	}

	var (
		score    int
		grade    string
		isNative bool
		detail   string
	)

	switch asnType {
	case "hosting":
		grade = PurityGradeHosting
		isNative = false
		score = 58
		if jitter > 120 {
			score = 52
		} else if jitter > 60 {
			score = 55
		}
		detail = "数据中心/云主机 ASN，共享出口风控权重偏高"
		if cc1 != "" && cc2 != "" && cc1 != cc2 {
			detail = fmt.Sprintf("广播机房节点 (%s vs %s)", cc1, cc2)
			if score > 50 {
				score -= 4
			}
		} else if cc1 != "" {
			detail = fmt.Sprintf("数据中心/云主机 ASN (%s)", cc1)
		}

	case "isp":
		if cc1 != "" && cc2 != "" {
			if cc1 == cc2 && !isMainlandTimezoneName(exit.Timezone) {
				isNative = true
				grade = PurityGradeNative
				switch {
				case jitter <= 10:
					score = 98
				case jitter <= 25:
					score = 96
				case jitter <= 50:
					score = 94
				default:
					score = 92
				}
				if lat > 380 && score > 92 {
					score--
				}
				detail = fmt.Sprintf("双源地理归属一致 (%s)，ISP 原生住宅特征", cc1)
			} else {
				isNative = false
				grade = PurityGradeBroadcast
				if secRestricted, _ := IsRestrictedCountry(cc2); secRestricted {
					score = 68
					detail = fmt.Sprintf("广播住宅 IP（主源 %s / 次级库归属受限区 %s）", cc1, cc2)
				} else {
					switch {
					case jitter <= 35:
						score = 76
					case jitter <= 80:
						score = 74
					default:
						score = 72
					}
					if cc1 != cc2 {
						detail = fmt.Sprintf("多源地理归属不一致 (%s vs %s)，广播宣告住宅 IP", cc1, cc2)
					} else {
						detail = fmt.Sprintf("出口时区与国家归属异常冲突 (%s)，疑似广播 IP", cc1)
					}
				}
			}
		} else {
			isNative = false
			grade = PurityGradeStandard
			switch {
			case jitter <= 30:
				score = 84
			case jitter <= 80:
				score = 81
			default:
				score = 78
			}
			detail = "ISP 住宅网络（次级地理库超时，按单源评估）"
		}

	default:
		asnType = "isp"
		isNative = false
		grade = PurityGradeStandard
		switch {
		case jitter <= 35:
			score = 82
		case jitter <= 80:
			score = 79
		default:
			score = 76
		}
		detail = "常规出口网络（未获取完整 ASN 机构信息）"
		if cc1 != "" && cc2 != "" && cc1 != cc2 {
			score = 74
			detail = fmt.Sprintf("多源地理归属存在差异 (%s vs %s)", cc1, cc2)
		}
	}

	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}

	summary := fmt.Sprintf("%s (%d/100) · %s · 延迟 %dms / 抖动 %dms", grade, score, detail, lat, jitter)
	return PurityResult{
		Checked:      true,
		Score:        score,
		Grade:        grade,
		IsNative:     isNative,
		NativeDetail: detail,
		ASNType:      asnType,
		LatencyMs:    lat,
		JitterMs:     jitter,
		Summary:      summary,
	}
}

// ProbeIPPurity queries a secondary geo-IP / ASN provider (ipwho.is) and takes a second
// RTT sample against Cloudflare trace via 127.0.0.1:port to assess native vs broadcast residential purity.
// Degrades gracefully if ipwho.is times out or rate-limits.
func ProbeIPPurity(ctx context.Context, port int, proto ProxyProtocol, baseExit ExitInfo) PurityResult {
	if baseExit.Restricted {
		return ComputePurityScore(baseExit, "", 0)
	}
	if cc := strings.TrimSpace(baseExit.CountryCode); cc != "" {
		if restricted, _ := IsRestrictedCountry(cc); restricted {
			return ComputePurityScore(baseExit, "", 0)
		}
	}
	if port <= 0 || (!baseExit.Reachable && strings.TrimSpace(baseExit.CountryCode) == "") {
		return ComputePurityScore(baseExit, "", 0)
	}

	proxyURL, err := url.Parse(ProxyURL(port, proto))
	if err != nil {
		return ComputePurityScore(baseExit, "", 0)
	}

	transport := &http.Transport{
		Proxy:                 http.ProxyURL(proxyURL),
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   2500 * time.Millisecond,
		ResponseHeaderTimeout: 2800 * time.Millisecond,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   3 * time.Second,
	}

	type ipwhoPayload struct {
		Success     *bool  `json:"success"`
		IP          string `json:"ip"`
		CountryCode string `json:"country_code"`
		Connection  struct {
			ISP    string `json:"isp"`
			Domain string `json:"domain"`
		} `json:"connection"`
		Timezone struct {
			ID string `json:"id"`
		} `json:"timezone"`
	}

	var (
		wg       sync.WaitGroup
		whoData  ipwhoPayload
		whoOK    bool
		rtt2Ms   int64
		rtt2Meas bool
	)

	wg.Add(2)
	go func() {
		defer wg.Done()
		whoCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		req, reqErr := http.NewRequestWithContext(whoCtx, http.MethodGet, purityIPWhoURL, nil)
		if reqErr != nil {
			return
		}
		req.Header.Set("User-Agent", "curl/8.7.1")
		req.Header.Set("Accept", "application/json")
		resp, doErr := client.Do(req)
		if doErr != nil {
			return
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return
		}
		var parsed ipwhoPayload
		if json.Unmarshal(body, &parsed) == nil {
			if (parsed.Success == nil || *parsed.Success) && strings.TrimSpace(parsed.CountryCode) != "" {
				whoData = parsed
				whoOK = true
			}
		}
	}()

	go func() {
		defer wg.Done()
		traceCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		req, reqErr := http.NewRequestWithContext(traceCtx, http.MethodGet, purityTraceURL, nil)
		if reqErr != nil {
			return
		}
		req.Header.Set("User-Agent", "curl/8.7.1")
		start := time.Now()
		resp, doErr := client.Do(req)
		if doErr != nil {
			return
		}
		_, _ = io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			rtt2Ms = time.Since(start).Milliseconds()
			rtt2Meas = true
		}
	}()

	wg.Wait()

	enriched := baseExit
	secondaryCC := ""
	if whoOK {
		secondaryCC = strings.ToUpper(strings.TrimSpace(whoData.CountryCode))
		ispCombined := strings.TrimSpace(whoData.Connection.ISP + " " + whoData.Connection.Domain)
		if ispCombined != "" {
			nt, nl := ClassifyASNOrg(ispCombined)
			if enriched.NodeType == "" {
				enriched.NodeType = nt
				enriched.NodeLabel = nl
			} else if nt == "hosting" && enriched.NodeType == "isp" {
				// Secondary ASN/domain check caught a datacenter provider masked on primary
				enriched.NodeType = "hosting"
				enriched.NodeLabel = nl
			}
			if strings.TrimSpace(enriched.Org) == "" {
				enriched.Org = strings.TrimSpace(whoData.Connection.ISP)
			}
		}
	}

	var jitterMs int64
	if rtt2Meas {
		if enriched.LatencyMillis > 0 {
			jitterMs = absInt64(rtt2Ms - enriched.LatencyMillis)
		} else {
			enriched.LatencyMillis = rtt2Ms
			jitterMs = 0
		}
	}

	res := ComputePurityScore(enriched, secondaryCC, jitterMs)
	if whoOK && res.IsNative && timezoneRegionConflict(enriched.CountryCode, enriched.Timezone, whoData.Timezone.ID) {
		res.IsNative = false
		res.Grade = PurityGradeBroadcast
		res.Score = 76
		if jitterMs > 80 {
			res.Score = 72
		} else if jitterMs > 35 {
			res.Score = 74
		}
		res.NativeDetail = fmt.Sprintf("国家码一致 (%s) 但双源时区跨洲冲突，疑似广播 IP", strings.ToUpper(strings.TrimSpace(enriched.CountryCode)))
		res.Summary = fmt.Sprintf("%s (%d/100) · %s · 延迟 %dms / 抖动 %dms", res.Grade, res.Score, res.NativeDetail, res.LatencyMs, res.JitterMs)
	}
	return res
}

func resolvePurityASNType(exit ExitInfo) string {
	switch strings.ToLower(strings.TrimSpace(exit.NodeType)) {
	case "hosting":
		return "hosting"
	case "isp":
		return "isp"
	}
	if strings.TrimSpace(exit.Org) != "" {
		nt, _ := ClassifyASNOrg(exit.Org)
		return nt
	}
	return ""
}

func timezoneRegionConflict(cc, tz1, tz2 string) bool {
	r1 := tzContinent(tz1)
	r2 := tzContinent(tz2)
	if r1 == "" || r2 == "" || r1 == r2 {
		return false
	}
	if strings.EqualFold(strings.TrimSpace(cc), "US") {
		if (r1 == "America" && r2 == "Pacific") || (r1 == "Pacific" && r2 == "America") {
			return false
		}
	}
	return true
}

func tzContinent(tz string) string {
	tz = strings.TrimSpace(tz)
	if idx := strings.IndexByte(tz, '/'); idx > 0 {
		return tz[:idx]
	}
	return ""
}

func absInt64(v int64) int64 {
	if v < 0 {
		return -v
	}
	return v
}
