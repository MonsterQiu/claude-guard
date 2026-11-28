package uiapp

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"claude-guard-desktop/internal/core"
)

// The activity log persists to ~/.claude-guard/events.log, one event per line:
// "2006-01-02 15:04:05<TAB>TAG<TAB>text". It is trimmed to its newest half past
// eventLogMax, and never recreates ~/.claude-guard after "还原并卸载".
const eventLogMax = 256 << 10

var toneTags = map[tone]string{toneNeutral: "INFO", toneGood: "OK", toneWarn: "WARN", toneBad: "ERR"}

func eventLogPath() string { return filepath.Join(core.HomeDir(), "events.log") }

func appendEventLog(when time.Time, tn tone, text string) {
	if st, err := os.Stat(core.HomeDir()); err != nil || !st.IsDir() {
		return
	}
	path := eventLogPath()
	if st, err := os.Stat(path); err == nil && st.Size() > eventLogMax {
		trimEventLog(path)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	text = strings.NewReplacer("\n", " ", "\r", " ", "\t", " ").Replace(text)
	fmt.Fprintf(f, "%s\t%s\t%s\n", when.Format("2006-01-02 15:04:05"), toneTags[tn], text)
}

// trimEventLog keeps the newest half of the file's lines.
func trimEventLog(path string) {
	lines := readLines(path)
	lines = lines[len(lines)/2:]
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err == nil {
		_ = os.Rename(tmp, path)
	}
}

// loadEventLog returns the newest maxEvents events, oldest first.
func loadEventLog() []logEvent {
	lines := readLines(eventLogPath())
	if len(lines) > maxEvents {
		lines = lines[len(lines)-maxEvents:]
	}
	today := time.Now().Format("2006-01-02")
	var events []logEvent
	for _, line := range lines {
		parts := strings.SplitN(line, "\t", 3)
		if len(parts) != 3 || len(parts[0]) != len("2006-01-02 15:04:05") {
			continue
		}
		at := parts[0][11:]
		if parts[0][:10] != today {
			at = parts[0][5:16] // "01-02 15:04"
		}
		tn := toneNeutral
		for t, tag := range toneTags {
			if tag == parts[1] {
				tn = t
			}
		}
		events = append(events, logEvent{at: at, tone: tn, text: parts[2]})
	}
	return events
}

func readLines(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var lines []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if line := sc.Text(); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}
