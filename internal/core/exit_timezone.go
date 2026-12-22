package core

import (
	"slices"
	"strings"
)

// coloTimezones tells where in a country with several timezones an exit is, by the Cloudflare data
// center it reaches, named by airport code: nearly always one close by, at times across the border.
var coloTimezones = map[string]map[string]string{
	"US": {
		"America/New_York":    "ATL BGR BOS BUF CLE CLT CMH DTW EWR IAD IND JAX JFK MCO MIA ORF PHL PIT RDU RIC TLH TPA YOW YUL YYZ",
		"America/Chicago":     "AUS BNA DFW FSD IAH MCI MEM MFE MGM MSP OKC OMA ORD SAT STL YWG",
		"America/Denver":      "ABQ DEN SLC YYC",
		"America/Phoenix":     "PHX",
		"America/Los_Angeles": "LAS LAX PDX SAN SEA SFO SJC SMF YVR",
		"America/Anchorage":   "ANC",
		"Pacific/Honolulu":    "HNL",
	},
	"CA": {
		"America/Halifax":   "YHZ",
		"America/Toronto":   "BOS BUF CLE DTW EWR IAD ORD YOW YUL YYZ",
		"America/Winnipeg":  "MSP YWG",
		"America/Regina":    "YXE",
		"America/Edmonton":  "DEN YEG YYC",
		"America/Vancouver": "SEA YVR",
	},
	"AU": {
		"Australia/Sydney":    "CBR SYD",
		"Australia/Melbourne": "MEL",
		"Australia/Brisbane":  "BNE",
		"Australia/Hobart":    "HBA",
		"Australia/Adelaide":  "ADL",
		"Australia/Perth":     "PER",
	},
}

// GuessExitTimezone returns the timezone of an exit in country cc that reaches the Cloudflare data
// center colo, which may be "". It is sure of it only if the country has a single timezone: else
// a lookup of the exit IP knows better, where there is one.
func GuessExitTimezone(cc, colo string) (tz string, sure bool) {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	colo = strings.ToUpper(strings.TrimSpace(colo))
	zones, several := coloTimezones[cc]
	if colo != "" {
		for tz, colos := range zones {
			if slices.Contains(strings.Fields(colos), colo) {
				return tz, false
			}
		}
	}
	_, known := CountryDefaultTimezones[cc]
	return DefaultTimezoneForCountry(cc), known && !several
}
