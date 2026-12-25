package platform

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"furci/internal/core"
)

// Claude in a terminal or an editor runs in a process of its own and goes online through the app's
// relay: it is cut off when the app quits. The app does not see it as it does Claude Desktop, so
// each such process leaves a note in ~/.furci/sessions/<pid>.json, good for as long as it runs.
type sessionNote struct {
	Kind  string    `json:"kind"`
	Since time.Time `json:"since"`
}

const (
	terminalSession = "terminal"
	editorSession   = "editor"
)

func sessionsDir() string { return filepath.Join(core.HomeDir(), "sessions") }

func sessionPath(pid int) string {
	return filepath.Join(sessionsDir(), strconv.Itoa(pid)+".json")
}

// noteSession leaves the note of this process, which is about to become Claude (macOS) or to wait
// for it (Windows). It never recreates ~/.furci after "还原并卸载" removed it.
func noteSession(kind string) {
	if st, err := os.Stat(core.HomeDir()); err != nil || !st.IsDir() {
		return
	}
	liveSessions() // clears out the notes of sessions that ended
	data, err := json.Marshal(sessionNote{Kind: kind, Since: time.Now()})
	if err != nil || os.MkdirAll(sessionsDir(), 0o700) != nil {
		return
	}
	_ = os.Chmod(sessionsDir(), 0o700)
	_ = core.WriteFileAtomic(sessionPath(os.Getpid()), data, 0o600)
}

// liveSessions counts the sessions still running by kind, and removes the notes of the others.
func liveSessions() map[string]int {
	live := make(map[string]int)
	entries, _ := os.ReadDir(sessionsDir())
	for _, e := range entries {
		pid, err := strconv.Atoi(strings.TrimSuffix(e.Name(), ".json"))
		if err != nil {
			continue // not a note, or one being written
		}
		var note sessionNote
		data, err := os.ReadFile(sessionPath(pid))
		if err != nil || json.Unmarshal(data, &note) != nil || !runsSince(pid, note.Since) {
			_ = os.Remove(sessionPath(pid))
			continue
		}
		live[note.Kind]++
	}
	return live
}

// processStartFn queries process start time and liveness; tests replace it.
var processStartFn = processStart

// runsSince reports whether process pid is still the one that was there at the given time. A
// process that started later was only given the same pid. If the start time cannot be read (e.g.
// Windows ERROR_ACCESS_DENIED when an elevated/SYSTEM process reused the PID), treat it as not
// our user-level CLI/IDE session rather than letting a zero timestamp match forever.
func runsSince(pid int, at time.Time) bool {
	started, running := processStartFn(pid)
	return running && !started.IsZero() && started.Before(at.Add(5*time.Second))
}

// ClaudeSessions counts the Claudes in terminals and in editors that go online through this app.
func (c *Controller) ClaudeSessions() (terminals, editors int) {
	live := liveSessions()
	return live[terminalSession], live[editorSession]
}
