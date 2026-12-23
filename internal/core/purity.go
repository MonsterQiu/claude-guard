package core

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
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

	PuritySourceIPNetCoffee = "ip.net.coffee"
	PuritySourceMultiGeo    = "multi-geo"
	PuritySourceLocal       = "local"

	purityIPRiskCacheTTL        = 6 * time.Hour
	purityIPRiskCacheMaxEntries = 128
)

var (
	purityIPRiskBaseURL = "https://ip.net.coffee/api/iprisk/"
	purityIPWhoURL      = "https://ipwho.is/"
	purityTraceURL      = "https://1.1.1.1/cdn-cgi/trace"

	purityCacheMu   sync.RWMutex
	purityRiskCache = make(map[string]cachedIPRiskEntry)
	purityNow       = time.Now
)

type ipriskPayload struct {
	IP             string
	CIDR           string
	IsDatacenter   *bool
	IsResidential  *bool
	IsBroadcast    *bool
	IsVPN          *bool
	IsProxy        *bool
	IsTor          *bool
	IsCrawler      *bool
	IsAbuser       *bool
	IsMobile       *bool
	CompanyType    string
	CompanyName    string
	AbuserScore    string
	DatacenterName string
	ASN            int
	ASOrganization string
	Country        string
	CountryCode    string
	Region         string
	City           string
	Timezone       string
	TrustScore     *int
}

type cachedIPRiskEntry struct {
	Payload  ipriskPayload
	CachedAt time.Time
}

// PurityResult holds the deep IP purity, ASN type, risk flags, native-vs-broadcast
// geo consistency, and RTT jitter assessment for the active outbound proxy/relay exit.
type PurityResult struct {
	Checked       bool     `json:"checked"`
	Score         int      `json:"score"`
	Grade         string   `json:"grade"`
	IsNative      bool     `json:"isNative"`
	NativeDetail  string   `json:"nativeDetail"`
	ASNType       string   `json:"asnType"`
	LatencyMs     int64    `json:"latencyMs"`
	JitterMs      int64    `json:"jitterMs"`
	Summary       string   `json:"summary"`
	Source        string   `json:"source,omitempty"`
	IsResidential *bool    `json:"isResidential,omitempty"`
	IsDatacenter  *bool    `json:"isDatacenter,omitempty"`
	IsBroadcast   *bool    `json:"isBroadcast,omitempty"`
	IsVPN         *bool    `json:"isVpn,omitempty"`
	IsProxy       *bool    `json:"isProxy,omitempty"`
	IsTor         *bool    `json:"isTor,omitempty"`
	IsCrawler     *bool    `json:"isCrawler,omitempty"`
	IsAbuser      *bool    `json:"isAbuser,omitempty"`
	AbuserScore   string   `json:"abuserScore,omitempty"`
	CompanyType   string   `json:"companyType,omitempty"`
	RiskFlags     []string `json:"riskFlags,omitempty"`
}

func resetPurityCacheForTest() {
	purityCacheMu.Lock()
	purityRiskCache = make(map[string]cachedIPRiskEntry)
	purityNow = time.Now
	purityCacheMu.Unlock()
}

func setPurityNowForTest(fn func() time.Time) {
	purityCacheMu.Lock()
	if fn == nil {
		purityNow = time.Now
	} else {
		purityNow = fn
	}
	purityCacheMu.Unlock()
}

func currentPurityTime() time.Time {
	purityCacheMu.RLock()
	fn := purityNow
	purityCacheMu.RUnlock()
	return fn()
}

func cloneBoolPtr(b *bool) *bool {
	if b == nil {
		return nil
	}
	v := *b
	return &v
}

func cloneIntPtr(n *int) *int {
	if n == nil {
		return nil
	}
	v := *n
	return &v
}

func boolPtrTrue(b *bool) bool {
	return b != nil && *b
}

func cloneIPRiskPayload(p ipriskPayload) ipriskPayload {
	p.IsDatacenter = cloneBoolPtr(p.IsDatacenter)
	p.IsResidential = cloneBoolPtr(p.IsResidential)
	p.IsBroadcast = cloneBoolPtr(p.IsBroadcast)
	p.IsVPN = cloneBoolPtr(p.IsVPN)
	p.IsProxy = cloneBoolPtr(p.IsProxy)
	p.IsTor = cloneBoolPtr(p.IsTor)
	p.IsCrawler = cloneBoolPtr(p.IsCrawler)
	p.IsAbuser = cloneBoolPtr(p.IsAbuser)
	p.IsMobile = cloneBoolPtr(p.IsMobile)
	p.TrustScore = cloneIntPtr(p.TrustScore)
	return p
}

func lookupCachedIPRisk(rawIP string, now time.Time) (ipriskPayload, bool) {
	ip := strings.TrimSpace(rawIP)
	if ip == "" {
		return ipriskPayload{}, false
	}
	purityCacheMu.RLock()
	entry, ok := purityRiskCache[ip]
	purityCacheMu.RUnlock()
	if !ok || now.Sub(entry.CachedAt) > purityIPRiskCacheTTL {
		return ipriskPayload{}, false
	}
	return cloneIPRiskPayload(entry.Payload), true
}

func storeCachedIPRisk(rawIP string, payload ipriskPayload, now time.Time) {
	ip := strings.TrimSpace(rawIP)
	if ip == "" || payload.TrustScore == nil {
		return
	}
	purityCacheMu.Lock()
	defer purityCacheMu.Unlock()

	if _, exists := purityRiskCache[ip]; !exists && len(purityRiskCache) >= purityIPRiskCacheMaxEntries {
		for k, v := range purityRiskCache {
			if now.Sub(v.CachedAt) > purityIPRiskCacheTTL {
				delete(purityRiskCache, k)
			}
		}
		if len(purityRiskCache) >= purityIPRiskCacheMaxEntries {
			var oldestKey string
			var oldestAt time.Time
			for k, v := range purityRiskCache {
				if oldestKey == "" || v.CachedAt.Before(oldestAt) {
					oldestKey = k
					oldestAt = v.CachedAt
				}
			}
			if oldestKey != "" {
				delete(purityRiskCache, oldestKey)
			}
		}
	}

	purityRiskCache[ip] = cachedIPRiskEntry{
		Payload:  cloneIPRiskPayload(payload),
		CachedAt: now,
	}
}

func buildIPRiskEndpointURL(rawIP string) string {
	base := strings.TrimRight(strings.TrimSpace(purityIPRiskBaseURL), "/")
	return base + "/" + url.PathEscape(strings.TrimSpace(rawIP))
}

func parseIPRiskPayload(body []byte) (ipriskPayload, bool) {
	var wire struct {
		IP                string          `json:"ip"`
		CIDR              string          `json:"cidr"`
		IsDatacenter      *bool           `json:"is_datacenter"`
		IsResidential     *bool           `json:"isResidential"`
		IsResidentialAlt  *bool           `json:"is_residential"`
		IsBroadcast       *bool           `json:"isBroadcast"`
		IsBroadcastAlt    *bool           `json:"is_broadcast"`
		IsVPN             *bool           `json:"is_vpn"`
		IsProxy           *bool           `json:"is_proxy"`
		IsTor             *bool           `json:"is_tor"`
		IsCrawler         *bool           `json:"is_crawler"`
		IsAbuser          *bool           `json:"is_abuser"`
		IsMobile          *bool           `json:"is_mobile"`
		CompanyType       string          `json:"company_type"`
		CompanyName       string          `json:"company_name"`
		AbuserScore       json.RawMessage `json:"abuser_score"`
		DatacenterName    string          `json:"datacenter_name"`
		ASN               json.RawMessage `json:"asn"`
		ASOrganization    string          `json:"asOrganization"`
		ASOrganizationAlt string          `json:"as_organization"`
		Country           string          `json:"country"`
		CountryCode       string          `json:"countryCode"`
		CountryCodeAlt    string          `json:"country_code"`
		Region            string          `json:"region"`
		City              string          `json:"city"`
		Timezone          string          `json:"timezone"`
		TrustScore        json.RawMessage `json:"trust_score"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		return ipriskPayload{}, false
	}

	isRes := wire.IsResidential
	if isRes == nil {
		isRes = wire.IsResidentialAlt
	}
	isBroad := wire.IsBroadcast
	if isBroad == nil {
		isBroad = wire.IsBroadcastAlt
	}
	asOrg := strings.TrimSpace(wire.ASOrganization)
	if asOrg == "" {
		asOrg = strings.TrimSpace(wire.ASOrganizationAlt)
	}
	cc := strings.TrimSpace(wire.CountryCode)
	if cc == "" {
		cc = strings.TrimSpace(wire.CountryCodeAlt)
	}

	return ipriskPayload{
		IP:             strings.TrimSpace(wire.IP),
		CIDR:           strings.TrimSpace(wire.CIDR),
		IsDatacenter:   wire.IsDatacenter,
		IsResidential:  isRes,
		IsBroadcast:    isBroad,
		IsVPN:          wire.IsVPN,
		IsProxy:        wire.IsProxy,
		IsTor:          wire.IsTor,
		IsCrawler:      wire.IsCrawler,
		IsAbuser:       wire.IsAbuser,
		IsMobile:       wire.IsMobile,
		CompanyType:    strings.TrimSpace(wire.CompanyType),
		CompanyName:    strings.TrimSpace(wire.CompanyName),
		AbuserScore:    parseOptionalRawString(wire.AbuserScore),
		DatacenterName: strings.TrimSpace(wire.DatacenterName),
		ASN:            parseOptionalASNInt(wire.ASN),
		ASOrganization: asOrg,
		Country:        strings.TrimSpace(wire.Country),
		CountryCode:    cc,
		Region:         strings.TrimSpace(wire.Region),
		City:           strings.TrimSpace(wire.City),
		Timezone:       strings.TrimSpace(wire.Timezone),
		TrustScore:     parseOptionalInt(wire.TrustScore),
	}, true
}

func parseOptionalInt(raw json.RawMessage) *int {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return nil
	}
	var n int
	if json.Unmarshal(raw, &n) == nil {
		return &n
	}
	var f float64
	if json.Unmarshal(raw, &f) == nil {
		rounded := int(math.Round(f))
		return &rounded
	}
	return nil
}

func parseOptionalRawString(raw json.RawMessage) string {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "null" {
		return ""
	}
	var decoded string
	if json.Unmarshal(raw, &decoded) == nil {
		return strings.TrimSpace(decoded)
	}
	return strings.Trim(s, `"`)
}

func parseOptionalASNInt(raw json.RawMessage) int {
	if n := parseOptionalInt(raw); n != nil {
		return *n
	}
	s := strings.ToUpper(parseOptionalRawString(raw))
	s = strings.TrimPrefix(s, "AS")
	if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		return n
	}
	return 0
}

func collectRiskFlags(risk ipriskPayload) []string {
	var flags []string
	if boolPtrTrue(risk.IsVPN) {
		flags = append(flags, "VPN")
	}
	if boolPtrTrue(risk.IsProxy) {
		flags = append(flags, "代理")
	}
	if boolPtrTrue(risk.IsTor) {
		flags = append(flags, "Tor")
	}
	if boolPtrTrue(risk.IsCrawler) {
		flags = append(flags, "爬虫")
	}
	if boolPtrTrue(risk.IsAbuser) {
		flags = append(flags, "滥用记录")
	}
	return flags
}

// ApplyPurityToExit updates ExitInfo's NodeType, NodeLabel, Restricted flag, and
// missing LatencyMillis from a completed PurityResult without ever overwriting
// ExitInfo.Timezone. When RawIP and CountryCode are known, the in-memory per-IP
// metadata cache is refreshed so subsequent watchdog checks retain the refined type.
func ApplyPurityToExit(exit *ExitInfo, purity PurityResult) {
	if exit == nil || !purity.Checked {
		return
	}
	if purity.Grade == PurityGradeRestricted {
		exit.Restricted = true
	}
	switch {
	case boolPtrTrue(purity.IsResidential):
		exit.NodeType = "isp"
		exit.NodeLabel = "ISP 住宅"
	case boolPtrTrue(purity.IsDatacenter) || purity.ASNType == "hosting":
		exit.NodeType = "hosting"
		exit.NodeLabel = "机房节点"
	case isNoHome(purity.IsResidential, purity.CompanyType):
		exit.NodeType = "isp"
		exit.NodeLabel = noHomeNetwork(purity.CompanyType)
	case exit.NodeType == "" && purity.ASNType == "isp":
		exit.NodeType = "isp"
		exit.NodeLabel = "ISP 住宅"
	}
	if exit.LatencyMillis <= 0 && purity.LatencyMs > 0 {
		exit.LatencyMillis = purity.LatencyMs
	}
	if strings.TrimSpace(exit.RawIP) != "" && strings.TrimSpace(exit.CountryCode) != "" {
		storeCachedIPMeta(*exit, currentProbeTime())
	}
}

// isNoHome reports whether the risk service says an IP is no home connection. That it is in no
// data center either does not make it one: it may be a company's or a school's.
func isNoHome(isResidential *bool, companyType string) bool {
	if isResidential != nil {
		return !*isResidential
	}
	switch strings.ToLower(strings.TrimSpace(companyType)) {
	case "business", "banking", "education", "government":
		return true
	}
	return false
}

// noHomeNetwork names the network of such an IP.
func noHomeNetwork(companyType string) string {
	switch strings.ToLower(strings.TrimSpace(companyType)) {
	case "business", "banking":
		return "企业网络"
	case "education":
		return "教育网络"
	case "government":
		return "政府网络"
	}
	return "ISP 网络"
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
	source := PuritySourceLocal
	if cc2 != "" {
		source = PuritySourceMultiGeo
	}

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
			Source:       source,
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

	score = clampScore(score)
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
		Source:       source,
	}
}

func scoreFromIPRisk(baseExit ExitInfo, risk ipriskPayload, whoCC string, jitterMs int64) PurityResult {
	jitter := jitterMs
	if jitter < 0 {
		jitter = 0
	}
	lat := baseExit.LatencyMillis
	if lat < 0 {
		lat = 0
	}

	cc1 := strings.ToUpper(strings.TrimSpace(baseExit.CountryCode))
	riskCC := strings.ToUpper(strings.TrimSpace(risk.CountryCode))
	cc2 := riskCC
	if cc2 == "" {
		cc2 = strings.ToUpper(strings.TrimSpace(whoCC))
	}

	var asnType string
	switch {
	case boolPtrTrue(risk.IsResidential):
		asnType = "isp"
	case boolPtrTrue(risk.IsDatacenter) || strings.EqualFold(strings.TrimSpace(risk.CompanyType), "hosting"):
		asnType = "hosting"
	default:
		asnType = resolvePurityASNType(baseExit)
		if asnType == "" {
			if strings.TrimSpace(risk.DatacenterName) != "" {
				asnType = "hosting"
			} else if org := strings.TrimSpace(risk.ASOrganization + " " + risk.CompanyName); org != "" {
				asnType, _ = ClassifyASNOrg(org)
			}
		}
		if asnType == "" {
			asnType = "isp"
		}
	}

	riskFlags := collectRiskFlags(risk)
	out := PurityResult{
		Checked:       true,
		ASNType:       asnType,
		LatencyMs:     lat,
		JitterMs:      jitter,
		Source:        PuritySourceIPNetCoffee,
		IsResidential: cloneBoolPtr(risk.IsResidential),
		IsDatacenter:  cloneBoolPtr(risk.IsDatacenter),
		IsBroadcast:   cloneBoolPtr(risk.IsBroadcast),
		IsVPN:         cloneBoolPtr(risk.IsVPN),
		IsProxy:       cloneBoolPtr(risk.IsProxy),
		IsTor:         cloneBoolPtr(risk.IsTor),
		IsCrawler:     cloneBoolPtr(risk.IsCrawler),
		IsAbuser:      cloneBoolPtr(risk.IsAbuser),
		AbuserScore:   strings.TrimSpace(risk.AbuserScore),
		CompanyType:   strings.TrimSpace(risk.CompanyType),
		RiskFlags:     riskFlags,
	}

	restricted := baseExit.Restricted
	restrictedCC := ""
	if !restricted && cc1 != "" {
		if r, _ := IsRestrictedCountry(cc1); r {
			restricted = true
			restrictedCC = cc1
		}
	}
	if !restricted && riskCC != "" {
		if r, _ := IsRestrictedCountry(riskCC); r {
			restricted = true
			restrictedCC = riskCC
		}
	}
	if restricted {
		if restrictedCC == "" {
			if riskCC != "" {
				restrictedCC = riskCC
			} else {
				restrictedCC = cc1
			}
		}
		detail := "出口位于 Anthropic 受限地区"
		if restrictedCC != "" {
			detail = fmt.Sprintf("出口位于受限高危地区 (%s)", restrictedCC)
		}
		out.Score = 0
		out.Grade = PurityGradeRestricted
		out.IsNative = false
		out.NativeDetail = detail
		out.Summary = fmt.Sprintf("%s (0/100) · %s", PurityGradeRestricted, detail)
		return out
	}

	score := 0
	if risk.TrustScore != nil {
		score = clampScore(*risk.TrustScore)
	}
	broadcast := boolPtrTrue(risk.IsBroadcast) || (cc1 != "" && cc2 != "" && cc1 != cc2)

	var (
		isNative bool
		grade    string
		detail   string
	)
	home := asnType == "isp" && !isNoHome(risk.IsResidential, risk.CompanyType)

	switch {
	case home && !broadcast && !isMainlandTimezoneName(baseExit.Timezone):
		isNative = true
		grade = PurityGradeNative
		if len(riskFlags) == 0 {
			detail = "家庭住宅 IP · 无 VPN/代理/滥用记录"
		} else {
			detail = fmt.Sprintf("家庭住宅 IP · 检测到风险标记：%s", strings.Join(riskFlags, "、"))
		}
	case home:
		isNative = false
		grade = PurityGradeBroadcast
		prefix := "广播住宅 IP"
		if cc1 != "" && cc2 != "" && cc1 != cc2 {
			prefix = fmt.Sprintf("广播住宅 IP (%s vs %s)", cc1, cc2)
		}
		if len(riskFlags) == 0 {
			detail = prefix + " · 无 VPN/代理/滥用记录"
		} else {
			detail = fmt.Sprintf("%s · 检测到风险标记：%s", prefix, strings.Join(riskFlags, "、"))
		}
	case asnType == "hosting":
		isNative = false
		grade = PurityGradeHosting
		if len(riskFlags) == 0 {
			detail = "数据中心机房 IP · 共享出口风控权重偏高"
		} else {
			detail = fmt.Sprintf("数据中心机房 IP · 检测到风险标记：%s", strings.Join(riskFlags, "、"))
		}
	default:
		isNative = false
		grade = PurityGradeStandard
		prefix := noHomeNetwork(risk.CompanyType) + " IP，非家庭住宅"
		if cc1 != "" && cc2 != "" && cc1 != cc2 {
			prefix += fmt.Sprintf(" (%s vs %s)", cc1, cc2)
		}
		if len(riskFlags) == 0 {
			detail = prefix + " · 无 VPN/代理/滥用记录"
		} else {
			detail = fmt.Sprintf("%s · 检测到风险标记：%s", prefix, strings.Join(riskFlags, "、"))
		}
	}

	out.Score = score
	out.Grade = grade
	out.IsNative = isNative
	out.NativeDetail = detail
	out.Summary = fmt.Sprintf("%s (%d/100) · %s · 延迟 %dms / 抖动 %dms", grade, score, detail, lat, jitter)
	return out
}

// ProbeIPPurity evaluates exit IP purity and risk flags via ip.net.coffee/api/iprisk/{ip}
// (with a 6-hour per-IP in-memory cache), supplemented by ipwho.is and a DNS-free Cloudflare
// RTT jitter sample via 127.0.0.1:port. Degrades gracefully to ComputePurityScore if iprisk
// fails, times out, or omits trust_score.
func ProbeIPPurity(ctx context.Context, port int, proto ProxyProtocol, baseExit ExitInfo) PurityResult {
	rawIP := strings.TrimSpace(baseExit.RawIP)
	if port <= 0 || (!baseExit.Reachable && strings.TrimSpace(baseExit.CountryCode) == "" && rawIP == "") {
		return ComputePurityScore(baseExit, "", 0)
	}

	proxyURL, err := url.Parse(ProxyURL(port, proto))
	if err != nil {
		return ComputePurityScore(baseExit, "", 0)
	}

	tlsTimeout := 4500 * time.Millisecond
	hdrTimeout := 5000 * time.Millisecond
	reqTimeout := 6 * time.Second
	if IsGuardRelayPort(port) {
		b := probeTimeouts(port)
		tlsTimeout = b.tlsHandshake
		hdrTimeout = b.responseHeader
		reqTimeout = b.responseHeader + 1500*time.Millisecond
	}

	transport := &http.Transport{
		Proxy:                 http.ProxyURL(proxyURL),
		DisableKeepAlives:     true,
		TLSHandshakeTimeout:   tlsTimeout,
		ResponseHeaderTimeout: hdrTimeout,
	}
	if IsGuardRelayPort(port) {
		transport.ProxyConnectHeader = http.Header{probeHeader: {probeToken}}
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Transport: transport,
		Timeout:   reqTimeout,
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

	now := currentPurityTime()
	riskData, riskOK := lookupCachedIPRisk(rawIP, now)
	riskFromCache := riskOK

	needWho := !riskFromCache || (strings.TrimSpace(baseExit.CountryCode) == "" && strings.TrimSpace(riskData.CountryCode) == "")

	var (
		coreWg   sync.WaitGroup
		whoWg    sync.WaitGroup
		whoData  ipwhoPayload
		whoOK    bool
		rtt2Ms   int64
		rtt2Meas bool
	)

	whoCtx, cancelWho := context.WithTimeout(ctx, reqTimeout)
	defer cancelWho()

	if !riskFromCache && rawIP != "" {
		coreWg.Add(1)
		go func() {
			defer coreWg.Done()
			riskCtx, cancelRisk := context.WithTimeout(ctx, reqTimeout)
			defer cancelRisk()
			req, reqErr := http.NewRequestWithContext(riskCtx, http.MethodGet, buildIPRiskEndpointURL(rawIP), nil)
			if reqErr != nil {
				return
			}
			req.Header.Set("User-Agent", "curl/8.7.1")
			req.Header.Set("Accept", "application/json")
			resp, doErr := client.Do(req)
			if doErr != nil {
				return
			}
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 16384))
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return
			}
			if parsed, ok := parseIPRiskPayload(body); ok && parsed.TrustScore != nil {
				riskData = parsed
				riskOK = true
				storeCachedIPRisk(rawIP, parsed, currentPurityTime())
			}
		}()
	}

	coreWg.Add(1)
	go func() {
		defer coreWg.Done()
		traceCtx, cancelTrace := context.WithTimeout(ctx, reqTimeout)
		defer cancelTrace()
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

	if needWho {
		whoWg.Add(1)
		go func() {
			defer whoWg.Done()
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
	}

	coreWg.Wait()
	if riskOK && (strings.TrimSpace(baseExit.CountryCode) != "" || strings.TrimSpace(riskData.CountryCode) != "") &&
		(strings.TrimSpace(baseExit.Org) != "" || strings.TrimSpace(riskData.ASOrganization) != "" || strings.TrimSpace(riskData.CompanyName) != "") {
		// iprisk + trace already succeeded and country/org metadata is complete; do not stall on a slow ipwho.is.
		cancelWho()
	}
	whoWg.Wait()

	enriched := baseExit
	secondaryCC := ""
	if whoOK {
		secondaryCC = strings.ToUpper(strings.TrimSpace(whoData.CountryCode))
		if strings.TrimSpace(enriched.CountryCode) == "" && secondaryCC != "" {
			enriched.CountryCode = secondaryCC
			enriched.CountryName = CountryDisplayName(secondaryCC)
		}
		if strings.TrimSpace(enriched.Timezone) == "" && strings.TrimSpace(whoData.Timezone.ID) != "" {
			enriched.Timezone = strings.TrimSpace(whoData.Timezone.ID)
		}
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

	if riskOK {
		if strings.TrimSpace(enriched.CountryCode) == "" && strings.TrimSpace(riskData.CountryCode) != "" {
			enriched.CountryCode = strings.ToUpper(strings.TrimSpace(riskData.CountryCode))
			enriched.CountryName = CountryDisplayName(enriched.CountryCode)
		}
		if strings.TrimSpace(enriched.Org) == "" {
			org := strings.TrimSpace(riskData.ASOrganization)
			if org == "" {
				org = strings.TrimSpace(riskData.CompanyName)
			}
			if riskData.ASN > 0 && org != "" && !strings.HasPrefix(strings.ToUpper(org), "AS") {
				org = fmt.Sprintf("AS%d %s", riskData.ASN, org)
			}
			enriched.Org = org
		}
		// CRITICAL: ip.net.coffee aggregates by /24 and often returns America/Los_Angeles for
		// East Coast US IPs. Never overwrite an existing ExitInfo.Timezone resolved by ipinfo.io/ipwho.is!
		if strings.TrimSpace(enriched.Timezone) == "" && strings.TrimSpace(riskData.Timezone) != "" {
			enriched.Timezone = strings.TrimSpace(riskData.Timezone)
		}
		res := scoreFromIPRisk(enriched, riskData, secondaryCC, jitterMs)
		// Preserve baseExit.Timezone when refreshing the in-memory per-IP metadata cache.
		metaExit := enriched
		if strings.TrimSpace(baseExit.Timezone) != "" {
			metaExit.Timezone = baseExit.Timezone
		}
		ApplyPurityToExit(&metaExit, res)
		return res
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
