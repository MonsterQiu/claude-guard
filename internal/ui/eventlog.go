package uiapp

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"

	"furci/internal/core"
)

// eventKinds are the kinds of events the diagnostics page can show alone, after all of them.
var eventKinds = []string{"全部", "拦截", "警告", "信息"}

const (
	kindAll = iota
	kindBlock
	kindWarn
	kindInfo
)

// kind is which of eventKinds e is. Only the guard records that it blocked something: a red line
// of the UI's own says that an action failed, whichever it was.
func (e logEvent) kind() int {
	switch {
	case e.blocked:
		return kindBlock
	case e.tone == toneWarn || e.tone == toneBad:
		return kindWarn
	default:
		return kindInfo
	}
}

// clock is when e was, as the lists show it: the time, or for an earlier day the date too.
func (e logEvent) clock() string {
	if e.at.Format(time.DateOnly) == time.Now().Format(time.DateOnly) {
		return e.at.Format(time.TimeOnly)
	}
	return e.at.Format("01-02 15:04")
}

// allEvents is what the diagnostics page lists, newest first: what the UI told the user, and the
// guard's own records, which alone tell of a claude blocked in a terminal. That is a process of its
// own, so the records are read again, at most once a second.
func (d *DesktopUI) allEvents() []logEvent {
	if now := time.Now(); now.Sub(d.guardReadAt) > time.Second {
		d.guardEvents, d.guardReadAt = guardLog(core.LoadEvents(), now), now
	}
	all := slices.Clone(d.events)
	slices.Reverse(all)
	all = append(all, d.guardEvents...)
	slices.SortStableFunc(all, func(a, b logEvent) int { return b.at.Compare(a.at) })
	return all
}

// ofKind returns the events of a kind.
func ofKind(events []logEvent, kind int) []logEvent {
	if kind == kindAll {
		return events
	}
	return slices.DeleteFunc(slices.Clone(events), func(e logEvent) bool { return e.kind() != kind })
}

// guardLog returns the guard's records as lines of the log.
func guardLog(records []core.GuardEvent, now time.Time) []logEvent {
	events := make([]logEvent, 0, len(records))
	for _, r := range records {
		e := logEvent{at: recordTime(r.Time, now), text: r.Title}
		if r.Detail != "" {
			e.text += " · " + r.Detail
		}
		switch r.Level {
		case "block":
			e.tone, e.blocked = toneBad, true
		case "warn":
			e.tone = toneWarn
		}
		events = append(events, e)
	}
	return events
}

// recordTime reads the time of a record, which has no year: one that would be yet to come, or does
// not exist this year, was last year. A day's grace is for a clock that was set back.
func recordTime(s string, now time.Time) time.Time {
	at, err := time.ParseInLocation(time.DateTime, strconv.Itoa(now.Year())+"-"+s, now.Location())
	if err != nil || at.After(now.AddDate(0, 0, 1)) {
		at, _ = time.ParseInLocation(time.DateTime, strconv.Itoa(now.Year()-1)+"-"+s, now.Location())
	}
	return at
}

// exportText is the file with events that the user sends to support: one a line, without what would
// lead to a node or tell the whole exit IP. The byte order mark lets Notepad, and whatever else
// would have to guess, know that this is UTF-8.
func exportText(events []logEvent, goos string, now time.Time) []byte {
	lines := []string{
		"Furci 事件日志",
		"版本：v" + strings.TrimPrefix(core.Version, "v"),
		"系统：" + goos + "/" + runtime.GOARCH,
		"导出时间：" + now.Format(time.DateTime),
		fmt.Sprintf("共 %d 条，最新的在前；完整 IP、节点地址、账号和密码已隐藏", len(events)),
		"",
	}
	for _, e := range events {
		lines = append(lines, e.at.Format(time.DateTime)+"  "+eventKinds[e.kind()]+"  "+core.SanitizeDiagText(e.text))
	}
	eol := "\n"
	if goos == "windows" {
		eol = "\r\n"
	}
	return []byte("\ufeff" + strings.Join(lines, eol) + eol)
}

// writeExport writes data where the save dialog said. On Windows that may be a name as it was typed,
// without an extension, which no program would open.
func writeExport(path string, data []byte) error {
	mode := os.O_TRUNC // the dialog has asked whether to replace a file
	if filepath.Ext(path) == "" {
		path, mode = path+".txt", os.O_EXCL // though not about this one
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|mode, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	return errors.Join(err, f.Close())
}

// The activity log persists to ~/.furci/events.log, one event per line:
// "2006-01-02 15:04:05<TAB>TAG<TAB>text". It is trimmed to its newest half past
// eventLogMax, and never recreates ~/.furci after "还原并卸载".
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
	_ = core.WriteFileAtomic(path, []byte(strings.Join(lines, "\n")+"\n"), 0o600)
}

// loadEventLog returns the newest maxEvents events, oldest first.
func loadEventLog() []logEvent {
	lines := readLines(eventLogPath())
	if len(lines) > maxEvents {
		lines = lines[len(lines)-maxEvents:]
	}
	var events []logEvent
	for _, line := range lines {
		parts := strings.SplitN(line, "\t", 3)
		if len(parts) != 3 {
			continue
		}
		at, err := time.ParseInLocation(time.DateTime, parts[0], time.Local)
		if err != nil {
			continue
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
