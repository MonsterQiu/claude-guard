package core

const Version = "1.1.0"

const (
	TimezoneAuto   = "auto"
	TimezoneSystem = "system"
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

// Config represents persisted user preferences stored in ~/.claude-guard/config.json.
type Config struct {
	Enabled                bool   `json:"enabled"`
	AutoPort               bool   `json:"autoPort"`
	CustomPort             int    `json:"customPort"`
	BlockRestrictedRegions bool   `json:"blockRestrictedRegions"`
	TimezoneMode           string `json:"timezoneMode"`
	SafeTimezone           string `json:"safeTimezone,omitempty"`
}

func DefaultConfig() Config {
	return Config{
		Enabled:                false,
		AutoPort:               true,
		CustomPort:             7890,
		BlockRestrictedRegions: true,
		TimezoneMode:           TimezoneAuto,
	}
}

// ExitInfo holds the result of a read-only outbound probe via the local proxy port.
type ExitInfo struct {
	Reachable     bool   `json:"reachable"`
	RawIP         string `json:"-"`
	MaskedIP      string `json:"maskedIp"`
	CountryCode   string `json:"countryCode"`
	CountryName   string `json:"countryName"`
	Timezone      string `json:"timezone"`
	Restricted    bool   `json:"restricted"`
	Message       string `json:"message"`
	LatencyMillis int64  `json:"latencyMs"`
}

// StatusSnapshot represents the full runtime state exposed to Tray, UI, and --json CLI.
type StatusSnapshot struct {
	Version            string `json:"version"`
	Platform           string `json:"platform"`
	Enabled            bool   `json:"enabled"`
	WatchdogActive     bool   `json:"watchdogActive"`
	KernelLockMode     string `json:"kernelLockMode"`
	ProxyPort          int    `json:"proxyPort"`
	ProxyPortOpen      bool   `json:"proxyPortOpen"`
	AutoPort           bool   `json:"autoPort"`
	TunInterface       string `json:"tunInterface"`
	TunActive          bool   `json:"tunActive"`
	ExitReachable      bool   `json:"exitReachable"`
	ExitIPMasked       string `json:"exitIpMasked"`
	ExitCountry        string `json:"exitCountry"`
	ExitCountryName    string `json:"exitCountryName"`
	ExitTimezone       string `json:"exitTimezone"`
	TimezoneMode       string `json:"timezoneMode"`
	EffectiveTimezone  string `json:"effectiveTimezone"`
	ExitRestricted     bool   `json:"exitRestricted"`
	StatusNote         string `json:"statusNote"`
	ClaudeCLIPath      string `json:"claudeCliPath"`
	ClaudeAppPath      string `json:"claudeAppPath"`
	ClaudeAppInstalled bool   `json:"claudeAppInstalled"`
	ClaudeAppRunning   bool   `json:"claudeAppRunning"`
	ClaudeAppFrozen    bool   `json:"claudeAppFrozen"`
	UpdatedAt          string `json:"updatedAt"`
}

// SelfTestResult holds the result of an active non-Anthropic leak drill.
type SelfTestResult struct {
	DirectLeakBlocked bool   `json:"directLeakBlocked"`
	ProxyPassOK       bool   `json:"proxyPassOk"`
	ProxyPort         int    `json:"proxyPort"`
	ExitCountry       string `json:"exitCountry"`
	ExitCountryName   string `json:"exitCountryName"`
	ExitIPMasked      string `json:"exitIpMasked"`
	EffectiveTimezone string `json:"effectiveTimezone"`
	ExitRestricted    bool   `json:"exitRestricted"`
	DirectDetail      string `json:"directDetail"`
	ProxyDetail       string `json:"proxyDetail"`
}
