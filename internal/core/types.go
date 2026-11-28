package core

// Version is the dev-build fallback; release builds inject the real version with
// -ldflags "-X claude-guard-desktop/internal/core.Version=…" (scripts/package.sh),
// taken from the git tag or mygo.json.
var Version = "1.0.0"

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
	SafeTimezone           string `json:"safeTimezone"`
}

func DefaultConfig() Config {
	return Config{
		Enabled:                false,
		AutoPort:               true,
		CustomPort:             7890,
		BlockRestrictedRegions: true,
		SafeTimezone:           "Asia/Singapore",
	}
}

// ExitInfo holds the result of a read-only outbound probe via the local proxy port.
type ExitInfo struct {
	Reachable     bool          `json:"reachable"`
	RawIP         string        `json:"-"`
	MaskedIP      string        `json:"maskedIp"`
	CountryCode   string        `json:"countryCode"`
	CountryName   string        `json:"countryName"`
	Restricted    bool          `json:"restricted"`
	Message       string        `json:"message"`
	LatencyMillis int64         `json:"latencyMs"`
	Protocol      ProxyProtocol `json:"protocol"`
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
	ProxyProtocol      string `json:"proxyProtocol"`
	AutoPort           bool   `json:"autoPort"`
	TunInterface       string `json:"tunInterface"`
	TunActive          bool   `json:"tunActive"`
	ExitReachable      bool   `json:"exitReachable"`
	ExitIPMasked       string `json:"exitIpMasked"`
	ExitCountry        string `json:"exitCountry"`
	ExitCountryName    string `json:"exitCountryName"`
	ExitRestricted     bool   `json:"exitRestricted"`
	ExitLatencyMs      int64  `json:"exitLatencyMs"`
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
	// DirectLeakBlocked is true only when the kernel was seen refusing a
	// direct connection; DirectVerified is false when the drill could not
	// tell either way, which is never a pass.
	DirectLeakBlocked bool   `json:"directLeakBlocked"`
	DirectVerified    bool   `json:"directVerified"`
	ProxyPassOK       bool   `json:"proxyPassOk"`
	ProxyPort         int    `json:"proxyPort"`
	ExitCountry       string `json:"exitCountry"`
	ExitCountryName   string `json:"exitCountryName"`
	ExitIPMasked      string `json:"exitIpMasked"`
	ExitRestricted    bool   `json:"exitRestricted"`
	DirectDetail      string `json:"directDetail"`
	ProxyDetail       string `json:"proxyDetail"`
}
