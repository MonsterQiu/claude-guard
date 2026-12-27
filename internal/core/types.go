package core

import (
	"strings"
	"time"
)

// Version is the dev-build fallback; release builds inject the version via
// -ldflags "-X furci/internal/core.Version=…" (scripts/package.sh),
// taken from the git tag or mygo.json.
var Version = "1.6.9"

const (
	TimezoneAuto   = "auto"
	TimezoneSystem = "system"
)

const (
	ChannelLocal    = "local"
	ChannelUpstream = "upstream"
)

const (
	UpstreamProtoAuto    = "auto"
	UpstreamProtoHTTP    = "http"
	UpstreamProtoHTTPS   = "https"
	UpstreamProtoSOCKS5  = "socks5"
	UpstreamProtoSOCKS5S = "socks5s"
)

// ValidProtocols enumerates all supported UpstreamConfig.Protocol values.
var ValidProtocols = []string{
	UpstreamProtoAuto,
	UpstreamProtoHTTP,
	UpstreamProtoHTTPS,
	UpstreamProtoSOCKS5,
	UpstreamProtoSOCKS5S,
}

const (
	DialAuto   = "auto"   // 智能兼容：检测到本地代理则借道前置中转，无本地代理或失败则直连
	DialChain  = "chain"  // 仅借道本地代理中转（适合纯海外静态住宅 IP）
	DialDirect = "direct" // 强制直连（适合国内中转专线静态 IP）
)

// RelayPortStart defines the non-conflicting loopback port range (17890..17899)
// used by Furci's built-in upstream relay so it never collides with Clash/Shadowrocket/v2rayN/dev servers.
const (
	RelayPortStart = 17890
	RelayPortEnd   = 17899
)

// TimezoneOption defines a selectable timezone mode for the UI and config.
type TimezoneOption struct {
	Value string
	Label string
}

// TimezoneOptions lists user-selectable timezone presets in display order.
var TimezoneOptions = []TimezoneOption{
	{Value: TimezoneAuto, Label: "自动跟随节点"},
	{Value: "America/Los_Angeles", Label: "美西时间 (Los Angeles)"},
	{Value: "America/New_York", Label: "美东时间 (New York)"},
	{Value: "Asia/Tokyo", Label: "日本时间 (Tokyo)"},
	{Value: "Asia/Singapore", Label: "新加坡时间 (Singapore)"},
	{Value: "Asia/Taipei", Label: "台北时间 (Taipei)"},
	{Value: "Europe/London", Label: "英国时间 (London)"},
	{Value: "Europe/Berlin", Label: "欧洲中部 (Berlin)"},
	{Value: TimezoneSystem, Label: "保持系统默认"},
}

// CountryDefaultTimezones maps ISO-3166-1 alpha-2 country codes to standard IANA timezones
// when the probe source only returns a country code without city-level timezone metadata.
var CountryDefaultTimezones = map[string]string{
	"US": "America/Los_Angeles",
	"CA": "America/Toronto",
	"JP": "Asia/Tokyo",
	"SG": "Asia/Singapore",
	"KR": "Asia/Seoul",
	"TW": "Asia/Taipei",
	"GB": "Europe/London",
	"IE": "Europe/Dublin",
	"DE": "Europe/Berlin",
	"FR": "Europe/Paris",
	"NL": "Europe/Amsterdam",
	"CH": "Europe/Zurich",
	"SE": "Europe/Stockholm",
	"AU": "Australia/Sydney",
	"NZ": "Pacific/Auckland",
	"IN": "Asia/Kolkata",
	"BR": "America/Sao_Paulo",
	"AT": "Europe/Vienna",
	"BE": "Europe/Brussels",
	"BG": "Europe/Sofia",
	"CZ": "Europe/Prague",
	"DK": "Europe/Copenhagen",
	"EE": "Europe/Tallinn",
	"ES": "Europe/Madrid",
	"FI": "Europe/Helsinki",
	"GR": "Europe/Athens",
	"HR": "Europe/Zagreb",
	"HU": "Europe/Budapest",
	"IS": "Atlantic/Reykjavik",
	"IT": "Europe/Rome",
	"LT": "Europe/Vilnius",
	"LU": "Europe/Luxembourg",
	"LV": "Europe/Riga",
	"MD": "Europe/Chisinau",
	"NO": "Europe/Oslo",
	"PL": "Europe/Warsaw",
	"PT": "Europe/Lisbon",
	"RO": "Europe/Bucharest",
	"RS": "Europe/Belgrade",
	"SI": "Europe/Ljubljana",
	"SK": "Europe/Bratislava",
	"TR": "Europe/Istanbul",
	"UA": "Europe/Kiev", // the name every tzdata version knows
	"AE": "Asia/Dubai",
	"BD": "Asia/Dhaka",
	"GE": "Asia/Tbilisi",
	"ID": "Asia/Jakarta",
	"IL": "Asia/Jerusalem",
	"KH": "Asia/Phnom_Penh",
	"KZ": "Asia/Almaty",
	"LK": "Asia/Colombo",
	"MN": "Asia/Ulaanbaatar",
	"MY": "Asia/Kuala_Lumpur",
	"NP": "Asia/Kathmandu",
	"PH": "Asia/Manila",
	"PK": "Asia/Karachi",
	"QA": "Asia/Qatar",
	"SA": "Asia/Riyadh",
	"TH": "Asia/Bangkok",
	"VN": "Asia/Ho_Chi_Minh",
	"AR": "America/Argentina/Buenos_Aires",
	"CL": "America/Santiago",
	"CO": "America/Bogota",
	"CR": "America/Costa_Rica",
	"EC": "America/Guayaquil",
	"MX": "America/Mexico_City",
	"PA": "America/Panama",
	"PE": "America/Lima",
	"PR": "America/Puerto_Rico",
	"UY": "America/Montevideo",
	"EG": "Africa/Cairo",
	"KE": "Africa/Nairobi",
	"NG": "Africa/Lagos",
	"ZA": "Africa/Johannesburg",
}

// RestrictedRegions lists regions blocked or high-risk under Anthropic's regional policy.
var RestrictedRegions = map[string]string{
	"CN": "中国大陆",
	"HK": "中国香港",
	"MO": "中国澳门",
	"RU": "俄罗斯",
	"BY": "白俄罗斯",
	"IR": "伊朗",
	"KP": "朝鲜",
	"SY": "叙利亚",
	"CU": "古巴",
}

// RegionNames maps common ISO-3166-1 alpha-2 codes to readable Chinese names.
var RegionNames = map[string]string{
	"US": "美国",
	"JP": "日本",
	"SG": "新加坡",
	"KR": "韩国",
	"TW": "中国台湾",
	"GB": "英国",
	"DE": "德国",
	"CA": "加拿大",
	"AU": "澳大利亚",
	"NL": "荷兰",
	"FR": "法国",
	"CH": "瑞士",
	"SE": "瑞典",
	"CN": "中国大陆",
	"HK": "中国香港",
	"MO": "中国澳门",
	"RU": "俄罗斯",
}

// UpstreamConfig stores dedicated static IP / proxy credentials (never exposed in plain text on the main panel).
type UpstreamConfig struct {
	Protocol     string `json:"protocol"` // "auto" | "http" | "https" | "socks5" | "socks5s"
	Host         string `json:"host,omitempty"`
	Port         int    `json:"port,omitempty"`
	Username     string `json:"username,omitempty"`
	Password     string `json:"password,omitempty"`
	SNI          string `json:"sni,omitempty"`
	SPKIPin      string `json:"spkiPin,omitempty"`
	Label        string `json:"label,omitempty"`
	DialMode     string `json:"dialMode"` // "auto" | "chain" | "direct"
	Bundled      bool   `json:"bundled,omitempty"`
	SealedSecret string `json:"sealedSecret,omitempty"`
}

// LocalProxyEndpoint describes a candidate local or system-configured proxy endpoint.
type LocalProxyEndpoint struct {
	Host   string        `json:"host"`
	Port   int           `json:"port"`
	Proto  ProxyProtocol `json:"proto,omitempty"`
	Source string        `json:"source,omitempty"` // "system" | "custom" | "scan"
}

// RelayHealthSnapshot captures zero-overhead passive telemetry observed by RelayServer.
type RelayHealthSnapshot struct {
	LastDialOKAt       time.Time `json:"lastDialOkAt,omitempty"`
	LastUpstreamRxAt   time.Time `json:"lastUpstreamRxAt,omitempty"`
	LastClaudeRxAt     time.Time `json:"lastClaudeRxAt,omitempty"` // from Claude's own sites, without Furci's checks
	ConsecDialFails    int       `json:"consecDialFails"`
	ZeroByteTunnels    int       `json:"zeroByteTunnels"`
	RouteGeneration    uint64    `json:"routeGeneration"`
	ActiveRouteSummary string    `json:"activeRouteSummary,omitempty"`
	LastDialErr        string    `json:"lastDialErr,omitempty"`
	ActiveLocalPort    int       `json:"activeLocalPort,omitempty"`
	ActiveLocalHost    string    `json:"activeLocalHost,omitempty"`
	SoftBlocked        bool      `json:"softBlocked"`
}

// ActiveLocalProxy returns the local proxy ("host:port") the relay last went through, "" if none.
func (h RelayHealthSnapshot) ActiveLocalProxy() string {
	if h.ActiveLocalPort <= 0 {
		return ""
	}
	return ProxyProfile{Host: h.ActiveLocalHost, Port: h.ActiveLocalPort}.Addr()
}

// PresetBundle represents an out-of-the-box IP bundle packaged by a distributor into preset.json or binary trailer.
type PresetBundle struct {
	BundleID             string           `json:"bundleId"`
	AutoEnable           bool             `json:"autoEnable"`
	ChannelMode          string           `json:"channelMode"`
	Upstream             UpstreamConfig   `json:"upstream"`
	BackupUpstream       UpstreamConfig   `json:"backupUpstream,omitempty"`
	UpstreamPool         []UpstreamConfig `json:"upstreamPool,omitempty"`
	AllowClaudeOnly      bool             `json:"allowClaudeOnly,omitempty"`
	ExpiresAt            string           `json:"expiresAt,omitempty"`
	SubscriptionURL      string           `json:"subscriptionUrl,omitempty"`
	UpdateURL            string           `json:"updateUrl,omitempty"`
	UpdatePublicKey      string           `json:"updatePublicKey,omitempty"`
	TimezoneMode         string           `json:"timezoneMode,omitempty"`
	LocaleAlign          *bool            `json:"localeAlign,omitempty"`
	AutoStart            *bool            `json:"autoStart,omitempty"`
	GuardDesktopLaunch   *bool            `json:"guardDesktopLaunch,omitempty"`
	ProtectIDEExtensions *bool            `json:"protectIdeExtensions,omitempty"`
}

// Config represents persisted user preferences stored in ~/.furci/config.json.
type Config struct {
	Enabled                bool             `json:"enabled"`
	ChannelMode            string           `json:"channelMode"` // "local" | "upstream"
	Upstream               UpstreamConfig   `json:"upstream"`
	BackupUpstream         UpstreamConfig   `json:"backupUpstream"`
	UpstreamPool           []UpstreamConfig `json:"upstreamPool,omitempty"`
	AllowClaudeOnly        bool             `json:"allowClaudeOnly"`
	ExpiresAt              string           `json:"expiresAt,omitempty"`
	SubscriptionURL        string           `json:"subscriptionUrl,omitempty"`
	UpdateURL              string           `json:"updateUrl,omitempty"`
	UpdatePublicKey        string           `json:"updatePublicKey,omitempty"`
	AutoPort               bool             `json:"autoPort"`
	CustomPort             int              `json:"customPort"`
	BlockRestrictedRegions bool             `json:"blockRestrictedRegions"`
	TimezoneMode           string           `json:"timezoneMode"`
	LocaleAlign            bool             `json:"localeAlign"`
	AutoStart              bool             `json:"autoStart"`
	GuardDesktopLaunch     bool             `json:"guardDesktopLaunch"`
	ProtectIDEExtensions   bool             `json:"protectIdeExtensions"`
	FastTerminalLaunch     *bool            `json:"fastTerminalLaunch,omitempty"`
	AutoUpdate             *bool            `json:"autoUpdate,omitempty"`
	KernelAutoTask         bool             `json:"kernelAutoTask,omitempty"`
	// OnboardingDone is set once the first-use guide was finished or skipped.
	OnboardingDone  bool   `json:"onboardingDone,omitempty"`
	AppliedBundleID string `json:"appliedBundleId,omitempty"`
	SafeTimezone    string `json:"safeTimezone,omitempty"`
}

// FastTerminalLaunchEnabled reports whether terminal CLI launches may reuse a
// fresh (<60s) verified exit cache when the local proxy/relay port is open.
// Defaults to true when unset so upgrades from earlier configs benefit automatically.
func (c Config) FastTerminalLaunchEnabled() bool {
	return c.FastTerminalLaunch == nil || *c.FastTerminalLaunch
}

// SetFastTerminalLaunch sets FastTerminalLaunch without mutating any shared bool pointer.
func (c *Config) SetFastTerminalLaunch(enabled bool) {
	v := enabled
	c.FastTerminalLaunch = &v
}

// Automatic installation is opt-in. An unset preference still checks for updates.
func (c Config) AutoUpdateEnabled() bool {
	return c.AutoUpdate != nil && *c.AutoUpdate
}

// SetAutoUpdate sets AutoUpdate without mutating any shared bool pointer.
func (c *Config) SetAutoUpdate(enabled bool) {
	v := enabled
	c.AutoUpdate = &v
}

func DefaultConfig() Config {
	fastLaunch := true
	return Config{
		Enabled:                false,
		ChannelMode:            ChannelLocal,
		Upstream:               UpstreamConfig{Protocol: UpstreamProtoAuto, DialMode: DialAuto},
		BackupUpstream:         UpstreamConfig{Protocol: UpstreamProtoAuto, DialMode: DialAuto},
		AllowClaudeOnly:        true,
		AutoPort:               true,
		CustomPort:             7890,
		BlockRestrictedRegions: true,
		TimezoneMode:           TimezoneAuto,
		LocaleAlign:            true,
		AutoStart:              false,
		GuardDesktopLaunch:     true,
		ProtectIDEExtensions:   true,
		FastTerminalLaunch:     &fastLaunch,
		KernelAutoTask:         false,
	}
}

// GuardEvent records an interception, emergency freeze, bare-launch takeover, or self-test event.
type GuardEvent struct {
	Time   string `json:"time"`
	Level  string `json:"level"` // "info" | "warn" | "block"
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

// ExitInfo holds the result of a read-only outbound probe via the active local proxy/relay port.
type ExitInfo struct {
	Reachable     bool          `json:"reachable"`
	RawIP         string        `json:"-"`
	MaskedIP      string        `json:"maskedIp"`
	CountryCode   string        `json:"countryCode"`
	CountryName   string        `json:"countryName"`
	Timezone      string        `json:"timezone"`
	Org           string        `json:"org,omitempty"`
	NodeType      string        `json:"nodeType,omitempty"`  // "isp" | "hosting" | ""
	NodeLabel     string        `json:"nodeLabel,omitempty"` // "ISP 住宅" | "机房节点" | ""
	Restricted    bool          `json:"restricted"`
	Message       string        `json:"message"`
	LatencyMillis int64         `json:"latencyMs"`
	Protocol      ProxyProtocol `json:"protocol"`

	// Via is the local proxy ("host:port") this is the exit of, in ChannelLocal, as far as known.
	Via string `json:"via,omitempty"`
}

// DisplayIP returns the full unmasked exit IP when available, falling back to MaskedIP.
func (e ExitInfo) DisplayIP() string {
	if ip := strings.TrimSpace(e.RawIP); ip != "" {
		return ip
	}
	return strings.TrimSpace(e.MaskedIP)
}

// UpdatePhase describes a user-initiated check of a reviewed release or a transfer.
// An empty phase is the normal idle, available or restart-ready state.
type UpdatePhase string

const (
	UpdateConfirming  UpdatePhase = "confirming"
	UpdateDownloading UpdatePhase = "downloading"
	UpdatePreparing   UpdatePhase = "preparing"
	UpdateFailed      UpdatePhase = "failed"
	UpdateCanceled    UpdatePhase = "canceled"
	UpdateManual      UpdatePhase = "manual"
)

func (p UpdatePhase) CanCancel() bool {
	return p == UpdateConfirming || p == UpdateDownloading
}

// UpdateDetail is local to the desktop. Never include the staging path in CLI reports.
type UpdateDetail struct {
	Phase                          UpdatePhase
	PublishedAt, Target            string
	Size, Received, BytesPerSecond int64
	ManualPath, ManualSHA256       string
}

// StatusSnapshot represents the full runtime state exposed to Tray, UI, and --json CLI.
type StatusSnapshot struct {
	Version                 string   `json:"version"`
	Platform                string   `json:"platform"`
	Enabled                 bool     `json:"enabled"`
	ChannelMode             string   `json:"channelMode"`
	UpstreamConfigured      bool     `json:"upstreamConfigured"`
	UpstreamSummary         string   `json:"upstreamSummary"`
	UpstreamDialMode        string   `json:"upstreamDialMode"`
	UsingBackupIP           bool     `json:"usingBackupIp"`
	BackupConfigured        bool     `json:"backupConfigured"`
	AllowClaudeOnly         bool     `json:"allowClaudeOnly"`
	ExpiresAt               string   `json:"expiresAt,omitempty"`
	DaysRemaining           int      `json:"daysRemaining,omitempty"`
	ExpiryStatus            string   `json:"expiryStatus,omitempty"`
	SubscriptionURL         string   `json:"subscriptionUrl,omitempty"`
	TodayTrafficBytes       int64    `json:"todayTrafficBytes"`
	TotalTrafficBytes       int64    `json:"totalTrafficBytes"`
	BlockedDomainCount      int64    `json:"blockedDomainCount"`
	RelayPort               int      `json:"relayPort"`
	RelayActive             bool     `json:"relayActive"`
	LocalChainPort          int      `json:"localChainPort"`
	WatchdogActive          bool     `json:"watchdogActive"`
	KernelLockMode          string   `json:"kernelLockMode"`
	ProxyPort               int      `json:"proxyPort"`
	ProxyPortOpen           bool     `json:"proxyPortOpen"`
	ProxyProtocol           string   `json:"proxyProtocol"`
	AutoPort                bool     `json:"autoPort"`
	TunInterface            string   `json:"tunInterface"`
	TunActive               bool     `json:"tunActive"`
	ExitReachable           bool     `json:"exitReachable"`
	ExitIP                  string   `json:"exitIp,omitempty"`
	ExitIPMasked            string   `json:"exitIpMasked"`
	ExitCountry             string   `json:"exitCountry"`
	ExitCountryName         string   `json:"exitCountryName"`
	ExitTimezone            string   `json:"exitTimezone"`
	ExitOrg                 string   `json:"exitOrg,omitempty"`
	ExitNodeType            string   `json:"exitNodeType,omitempty"`
	ExitNodeLabel           string   `json:"exitNodeLabel,omitempty"`
	ExitLatencyMs           int64    `json:"exitLatencyMs"`
	ExitIPCount             int      `json:"exitIpCount,omitempty"` // addresses Claude was seen from in the last 24 hours, in ChannelLocal
	TimezoneMode            string   `json:"timezoneMode"`
	EffectiveTimezone       string   `json:"effectiveTimezone"`
	LocaleAlign             bool     `json:"localeAlign"`
	AutoStart               bool     `json:"autoStart"`
	GuardDesktopLaunch      bool     `json:"guardDesktopLaunch"`
	ProtectIDEExtensions    bool     `json:"protectIdeExtensions"`
	FastTerminalLaunch      bool     `json:"fastTerminalLaunch"`
	KernelAutoTask          bool     `json:"kernelAutoTask,omitempty"`
	OnboardingDone          bool     `json:"onboardingDone,omitempty"`
	PoolCount               int      `json:"poolCount"`
	UpdateAvailableVersion  string   `json:"updateAvailableVersion,omitempty"`
	UpdateReadyVersion      string   `json:"updateReadyVersion,omitempty"` // installed, takes effect after a restart
	UpdateNotes             string   `json:"updateNotes,omitempty"`
	UpdateManifestID        string   `json:"-"`                      // identifies the exact signed release shown for review
	UpdateStatus            string   `json:"updateStatus,omitempty"` // the last check or download, for the System page
	UpdateBusy              bool     `json:"updateBusy,omitempty"`   // a check or download is running
	UpdateConfigured        bool     `json:"updateConfigured"`       // an update URL and signing key are set
	AutoUpdate              bool     `json:"autoUpdate"`
	UpdateURL               string   `json:"updateUrl,omitempty"`
	ProtectedIDEs           []string `json:"protectedIdes,omitempty"`
	ExitRestricted          bool     `json:"exitRestricted"`
	StatusNote              string   `json:"statusNote"`
	ClaudeCLIPath           string   `json:"claudeCliPath"`
	ClaudeAppPath           string   `json:"claudeAppPath"`
	ClaudeAppInstalled      bool     `json:"claudeAppInstalled"`
	ClaudeAppRunning        bool     `json:"claudeAppRunning"`
	ClaudeAppFrozen         bool     `json:"claudeAppFrozen"`
	BrowserName             string   `json:"browserName"`                  // for the protected browser, "" without one
	DuetAppInstalled        bool     `json:"duetAppInstalled"`             // Claude Duet's app, which there is for the Mac
	ElevationAvailable      bool     `json:"elevationAvailable,omitempty"` // kernel filters need administrator rights (Windows)
	LastEventSummary        string   `json:"lastEventSummary,omitempty"`
	EventCount              int      `json:"eventCount"`
	UpdatedAt               string   `json:"updatedAt"`
	ProxyAppName            string   `json:"proxyAppName,omitempty"`
	RoutePathSummary        string   `json:"routePathSummary,omitempty"`
	RouteDiagReason         string   `json:"routeDiagReason,omitempty"`
	RouteDiagAction         string   `json:"routeDiagAction,omitempty"`
	LastDialError           string   `json:"lastDialError,omitempty"`
	FreezeReason            string   `json:"freezeReason,omitempty"`
	WatchdogState           string   `json:"watchdogState,omitempty"`
	LeakEnforcedByKernel    bool     `json:"leakEnforcedByKernel,omitempty"`
	RouteConsistentVerified bool     `json:"routeConsistentVerified,omitempty"`
	ExitProbeWarning        string   `json:"exitProbeWarning,omitempty"`

	UpdateDetail       UpdateDetail `json:"-"`
	UpdateProgressOnly bool         `json:"-"` // callback hint, never persisted in LastSnapshot
}

// DisplayExitIP returns the full unmasked exit IP when available, falling back to ExitIPMasked.
func (s StatusSnapshot) DisplayExitIP() string {
	if ip := strings.TrimSpace(s.ExitIP); ip != "" {
		return ip
	}
	return strings.TrimSpace(s.ExitIPMasked)
}

// Claude Duet consistency check statuses reported in SelfTestResult.DuetStatus.
const (
	DuetStatusMatched     = "matched"
	DuetStatusMismatch    = "mismatch"
	DuetStatusRestricted  = "restricted"
	DuetStatusUnprotected = "unprotected"
	DuetStatusUnverified  = "unverified"
	DuetStatusFallback    = "fallback" // matched, but it may go online directly once the proxy fails
)

// SelfTestResult holds the result of a comprehensive 5-point anti-leak and IP purity drill.
type SelfTestResult struct {
	// DirectLeakBlocked is true only when the kernel was seen refusing a
	// direct connection; DirectVerified is false when the drill could not
	// tell either way (e.g. Windows without kernel sandbox or offline), which is never a pass.
	DirectLeakBlocked bool          `json:"directLeakBlocked"`
	DirectVerified    bool          `json:"directVerified"`
	IPv6LeakBlocked   bool          `json:"ipv6LeakBlocked"`
	IPv6Verified      bool          `json:"ipv6Verified"`
	ProxyPassOK       bool          `json:"proxyPassOk"`
	RouteConsistent   bool          `json:"routeConsistent"`
	ChannelMode       string        `json:"channelMode"`
	ProxyPort         int           `json:"proxyPort"`
	ExitCountry       string        `json:"exitCountry"`
	ExitCountryName   string        `json:"exitCountryName"`
	ExitIP            string        `json:"exitIp,omitempty"`
	ExitIPMasked      string        `json:"exitIpMasked"`
	ExitNodeLabel     string        `json:"exitNodeLabel,omitempty"`
	EffectiveTimezone string        `json:"effectiveTimezone"`
	ExitRestricted    bool          `json:"exitRestricted"`
	DirectDetail      string        `json:"directDetail"`
	IPv6Detail        string        `json:"ipv6Detail"`
	ProxyDetail       string        `json:"proxyDetail"`
	RouteDetail       string        `json:"routeDetail"`
	Purity            *PurityResult `json:"purity,omitempty"`
	// DesktopDetail is what to know of Claude Desktop where the kernel does not keep it from going
	// online directly, as on macOS, and "" elsewhere. DesktopCovered: what it sends past the gateway
	// goes through the system's proxy or a TUN.
	DesktopDetail  string `json:"desktopDetail,omitempty"`
	DesktopCovered bool   `json:"desktopCovered,omitempty"`
	DuetStatus     string `json:"duetStatus,omitempty"`
	DuetDetail     string `json:"duetDetail,omitempty"`
}
