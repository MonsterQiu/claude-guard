package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// maxSelfTestRecords is how many self-test results the history keeps.
const maxSelfTestRecords = 30

// SelfTestRecord is one self-test's outcome in the diagnostics history: how
// the exit node fared over time, for the user and for support.
type SelfTestRecord struct {
	Time        string `json:"time"`              // "2006-01-02 15:04"
	Passed      int    `json:"passed"`            // checks passed
	Total       int    `json:"total"`             // checks run
	Worst       string `json:"worst"`             // "ok", "warn" or "bad"
	Country     string `json:"country,omitempty"` // exit country code
	LatencyMs   int    `json:"latencyMs,omitempty"`
	PurityScore int    `json:"purityScore,omitempty"` // 0 when not rated
}

var selfTestMu sync.Mutex

// SelfTestHistoryPath is ~/.claude-guard/selftests.jsonl, one record a line, oldest first.
func SelfTestHistoryPath() string {
	return filepath.Join(HomeDir(), "selftests.jsonl")
}

// AppendSelfTestRecord adds rec to the history, keeping the newest
// maxSelfTestRecords. It never recreates ~/.claude-guard after "还原并卸载".
func AppendSelfTestRecord(rec SelfTestRecord) {
	selfTestMu.Lock()
	defer selfTestMu.Unlock()
	if st, err := os.Stat(HomeDir()); err != nil || !st.IsDir() {
		return
	}
	records := append(loadSelfTestRecordsLocked(), rec)
	if len(records) > maxSelfTestRecords {
		records = records[len(records)-maxSelfTestRecords:]
	}
	var sb strings.Builder
	for _, r := range records {
		if b, err := json.Marshal(r); err == nil {
			sb.Write(b)
			sb.WriteByte('\n')
		}
	}
	tmp := SelfTestHistoryPath() + ".tmp"
	if os.WriteFile(tmp, []byte(sb.String()), 0o600) == nil {
		_ = os.Rename(tmp, SelfTestHistoryPath())
	}
}

// LoadSelfTestRecords returns the history, newest first.
func LoadSelfTestRecords() []SelfTestRecord {
	selfTestMu.Lock()
	defer selfTestMu.Unlock()
	records := loadSelfTestRecordsLocked()
	for i, j := 0, len(records)-1; i < j; i, j = i+1, j-1 {
		records[i], records[j] = records[j], records[i]
	}
	return records
}

func loadSelfTestRecordsLocked() []SelfTestRecord {
	data, err := os.ReadFile(SelfTestHistoryPath())
	if err != nil {
		return nil
	}
	var out []SelfTestRecord
	for _, line := range strings.Split(string(data), "\n") {
		var r SelfTestRecord
		if line = strings.TrimSpace(line); line != "" && json.Unmarshal([]byte(line), &r) == nil && r.Time != "" {
			out = append(out, r)
		}
	}
	return out
}
