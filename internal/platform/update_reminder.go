package platform

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"time"

	"furci/internal/core"
)

// A reminder belongs to one release, even when that version is signed again.
// Keep this preference separate from account and relay configuration.
type updateReminder struct {
	Version string `json:"version"`
	Until   int64  `json:"until,omitempty"` // local tomorrow at 09:00 as Unix time, zero skips the version
}

func reminderFile() string {
	return filepath.Join(core.HomeDir(), "update-reminder.json")
}

func readReminder() updateReminder {
	var r updateReminder
	if data, err := os.ReadFile(reminderFile()); err == nil && json.Unmarshal(data, &r) == nil {
		return r
	}
	return updateReminder{}
}

func tomorrowMorning(now time.Time) time.Time {
	return time.Date(now.Year(), now.Month(), now.Day()+1, 9, 0, 0, 0, now.Location())
}

// The periodic interval is shorter than the time to tomorrow morning. On each
// check (including startup) shorten the next interval if a reminder is due.
func nextUpdateDelay(delay time.Duration) time.Duration {
	if until := readReminder().Until; until > 0 {
		if remaining := time.Until(time.Unix(until, 0)); remaining > 0 {
			return min(delay, remaining)
		}
	}
	return delay
}

// DeferAppUpdate hides the exact offer on the screen. A manual check can always
// bring it back. A different version will be offered normally.
func (c *Controller) DeferAppUpdate(reviewedID string, tomorrow bool) error {
	if !c.updateMu.TryLock() {
		return errUpdateBusy
	}
	defer c.updateMu.Unlock()
	c.mu.RLock()
	u := &c.upd
	if u.stopped || u.ready != "" || u.latest == "" || reviewedID == "" || u.manifestID != reviewedID {
		c.mu.RUnlock()
		return errors.New("更新状态已变化，请重新查看")
	}
	r := updateReminder{Version: u.latest}
	c.mu.RUnlock()
	if tomorrow {
		r.Until = tomorrowMorning(time.Now()).Unix()
	}
	data, err := json.Marshal(r)
	if err == nil {
		err = os.MkdirAll(core.HomeDir(), 0700)
	}
	if err == nil {
		err = core.WriteFileAtomic(reminderFile(), data, 0600)
	}
	if err != nil {
		return errors.New("无法保存提醒设置，请检查目录权限")
	}
	c.mu.Lock()
	delete(u.announced, "available "+r.Version)
	u.hideOffer(r)
	c.mu.Unlock()
	c.publishUpdate()
	return nil
}

func (u *updateStatus) hideOffer(r updateReminder) {
	u.latest, u.notes, u.manifestID = "", "", ""
	u.detail = core.UpdateDetail{}
	u.status = "已跳过 v" + r.Version + "，可随时手动检查"
	if r.Until != 0 {
		u.status = "将于 " + time.Unix(r.Until, 0).Format("01-02 15:04") + " 提醒更新 v" + r.Version
	}
}
