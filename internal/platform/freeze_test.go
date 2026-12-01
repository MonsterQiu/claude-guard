package platform

import (
	"testing"

	"claude-guard-desktop/internal/core"
)

// thawCounter is an Adapter that counts thaws; any other call panics.
type thawCounter struct {
	Adapter
	thaws int
}

func (a *thawCounter) ThawClaudeDesktop() bool {
	a.thaws++
	return true
}

// TestRecoverFreezeLeftByACrash checks what a guard starting after a crash
// does with Claude Desktop frozen by its predecessor: thaw it when protection
// is off, and take the freeze over (no blind thaw) when it is on.
func TestRecoverFreezeLeftByACrash(t *testing.T) {
	t.Setenv("CLAUDE_GUARD_HOME", t.TempDir())

	// No freeze on record: nothing happens.
	a := &thawCounter{}
	c := &Controller{adapter: a}
	c.recoverFreeze(core.Config{Enabled: true})
	if a.thaws != 0 || c.frozen {
		t.Fatalf("without a record, nothing to recover: thaws=%d frozen=%v", a.thaws, c.frozen)
	}

	// Protection on: the new guard owns the freeze, and the watchdog thaws later.
	core.MarkClaudeFrozen("代理断开急停")
	a = &thawCounter{}
	c = &Controller{adapter: a}
	c.recoverFreeze(core.Config{Enabled: true})
	if a.thaws != 0 || !c.frozen || c.freezeReason != "代理断开急停" {
		t.Fatalf("protection on must take the freeze over: thaws=%d frozen=%v reason=%q", a.thaws, c.frozen, c.freezeReason)
	}
	if _, ok := core.ClaudeFrozenMark(); !ok {
		t.Fatal("the record stays until the watchdog thaws Claude")
	}

	// Protection off: thaw at once and clear the record.
	a = &thawCounter{}
	c = &Controller{adapter: a}
	c.recoverFreeze(core.Config{Enabled: false})
	if a.thaws != 1 || c.frozen {
		t.Fatalf("protection off must thaw Claude: thaws=%d frozen=%v", a.thaws, c.frozen)
	}
	if _, ok := core.ClaudeFrozenMark(); ok {
		t.Fatal("thawing must clear the record")
	}
}
