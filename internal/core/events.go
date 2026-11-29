package core

import (
	"encoding/json"
	"os"
	"strings"
	"sync"
	"time"
)

const maxGuardEvents = 30

var eventsMu sync.Mutex

// AppendEvent records a new protection event into ~/.claude-guard/events.jsonl (capped at the latest 30 entries).
func AppendEvent(level, title, detail string) {
	eventsMu.Lock()
	defer eventsMu.Unlock()

	existing := loadEventsLocked()
	ev := GuardEvent{
		Time:   time.Now().Format("01-02 15:04:05"),
		Level:  level,
		Title:  strings.TrimSpace(title),
		Detail: strings.TrimSpace(detail),
	}
	existing = append([]GuardEvent{ev}, existing...)
	if len(existing) > maxGuardEvents {
		existing = existing[:maxGuardEvents]
	}
	saveEventsLocked(existing)
}

// LoadEvents returns recent protection events in newest-first order.
func LoadEvents() []GuardEvent {
	eventsMu.Lock()
	defer eventsMu.Unlock()
	return loadEventsLocked()
}

// ClearEvents deletes all recorded events.
func ClearEvents() {
	eventsMu.Lock()
	defer eventsMu.Unlock()
	_ = os.Remove(EventsPath())
}

func loadEventsLocked() []GuardEvent {
	data, err := os.ReadFile(EventsPath())
	if err != nil || len(data) == 0 {
		return nil
	}
	var out []GuardEvent
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev GuardEvent
		if json.Unmarshal([]byte(line), &ev) == nil && ev.Title != "" {
			out = append(out, ev)
		}
	}
	return out
}

func saveEventsLocked(events []GuardEvent) {
	// Never recreate ~/.claude-guard after "还原并卸载" removed it
	if st, err := os.Stat(HomeDir()); err != nil || !st.IsDir() {
		return
	}
	var sb strings.Builder
	for _, ev := range events {
		if b, err := json.Marshal(ev); err == nil {
			sb.Write(b)
			sb.WriteByte('\n')
		}
	}
	tmp := EventsPath() + ".tmp"
	if os.WriteFile(tmp, []byte(sb.String()), 0o600) == nil {
		_ = os.Rename(tmp, EventsPath())
	}
}
