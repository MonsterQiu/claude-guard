package core

import (
	"encoding/json"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func readTrafficFile(t *testing.T) TrafficStats {
	t.Helper()
	data, err := os.ReadFile(TrafficPath())
	if err != nil {
		t.Fatal(err)
	}
	var st TrafficStats
	if err := json.Unmarshal(data, &st); err != nil {
		t.Fatal(err)
	}
	return st
}

// TestTrafficMeterCountsExactlyAndThrottlesWrites checks that concurrent
// counting loses nothing, shows at once in Stats, and writes traffic.json
// once per save interval rather than on every chunk.
func TestTrafficMeterCountsExactlyAndThrottlesWrites(t *testing.T) {
	t.Setenv("CLAUDE_GUARD_HOME", t.TempDir())
	m := NewTrafficMeter()

	m.AddBytes(100) // the first count saves
	if got := readTrafficFile(t).TotalBytes; got != 100 {
		t.Fatalf("first count must reach disk, got %d", got)
	}

	const workers, per = 16, 1000
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range per {
				m.AddBytes(10)
			}
			m.RecordAllowed()
		}()
	}
	wg.Wait()
	m.RecordBlocked()

	want := int64(100 + workers*per*10)
	if st := m.Stats(); st.TotalBytes != want || st.TodayBytes != want || st.AllowedReqs != workers || st.BlockedReqs != 1 {
		t.Fatalf("Stats lost counts: %+v, want %d bytes", st, want)
	}
	if got := readTrafficFile(t).TotalBytes; got != 100 {
		t.Fatalf("counting within the save interval must not rewrite traffic.json, disk has %d", got)
	}
	m.Flush()
	if st := readTrafficFile(t); st.TotalBytes != want || st.BlockedReqs != 1 {
		t.Fatalf("Flush must write every count, disk has %+v", st)
	}
}

// TestRelayLooksForLocalProxyOncePerTTL checks that the relay's connections
// share one look for the local proxy instead of each asking the OS again.
func TestRelayLooksForLocalProxyOncePerTTL(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	proxyPort := ln.Addr().(*net.TCPAddr).Port

	var looks atomic.Int32
	r := NewRelayServer(UpstreamConfig{Host: "gate.isp.example", Port: 10002}, func() int {
		looks.Add(1)
		return proxyPort
	})

	var wg sync.WaitGroup
	for range 20 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if p := r.localChainPort(0); p != proxyPort {
				t.Errorf("local proxy %d, want %d", p, proxyPort)
			}
		}()
	}
	wg.Wait()
	if n := looks.Load(); n != 1 {
		t.Fatalf("20 dials looked for the local proxy %d times, want 1", n)
	}

	r.ForgetLocalProxy()
	r.localChainPort(0)
	if n := looks.Load(); n != 2 {
		t.Fatalf("ForgetLocalProxy must make the next dial look again, looks=%d", n)
	}
}

func BenchmarkTrafficMeterAddBytesParallel(b *testing.B) {
	b.Setenv("CLAUDE_GUARD_HOME", b.TempDir())
	m := NewTrafficMeter()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			m.AddBytes(1500)
		}
	})
	m.Flush()
}

func BenchmarkUnsealUpstreamSecret(b *testing.B) {
	sealed, err := SealUpstreamSecret(UpstreamConfig{Protocol: UpstreamProtoHTTP, Host: "gate.isp.example", Port: 10002, Username: "u", Password: "p"})
	if err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := UnsealUpstreamSecret(sealed); err != nil {
			b.Fatal(err)
		}
	}
}

// TestTrafficMetersInTwoProcessesAddUp checks that two meters saving to one
// traffic.json, as the panel's relay and a terminal claude's own relay do,
// add their counts instead of overwriting each other's.
func TestTrafficMetersInTwoProcessesAddUp(t *testing.T) {
	t.Setenv("CLAUDE_GUARD_HOME", t.TempDir())
	panel, terminal := NewTrafficMeter(), NewTrafficMeter()
	panel.Stats() // both read the empty file before either saves
	terminal.Stats()

	panel.AddBytes(100)
	panel.Flush()
	terminal.AddBytes(5000)
	terminal.RecordBlocked()
	terminal.Flush()

	if st := readTrafficFile(t); st.TotalBytes != 5100 || st.TodayBytes != 5100 || st.BlockedReqs != 1 {
		t.Fatalf("traffic.json lost a process's counts: %+v, want 5100 bytes", st)
	}
	if st := panel.Stats(); st.TotalBytes != 5100 {
		t.Fatalf("the panel must see the terminal's saved counts, got %d", st.TotalBytes)
	}

	panel.AddBytes(7)
	panel.Flush()
	if st := readTrafficFile(t); st.TotalBytes != 5107 {
		t.Fatalf("a later save must build on the other process's, disk has %d", st.TotalBytes)
	}

	// Same byte-length JSON + identical filesystem timestamp (as on coarse-tick Windows NTFS):
	// panel writes 5107, terminal adds 1000 -> 6107 (identical 4-digit length) with pinned mtime.
	fixedTime := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	_ = os.Chtimes(TrafficPath(), fixedTime, fixedTime)
	panel.Stats()
	terminal.AddBytes(1000)
	terminal.Flush()
	_ = os.Chtimes(TrafficPath(), fixedTime, fixedTime)
	if st := panel.Stats(); st.TotalBytes != 6107 {
		t.Fatalf("equal-size write within same mtime tick must still be seen, got %d", st.TotalBytes)
	}
	panel.AddBytes(3)
	panel.Flush()
	if st := readTrafficFile(t); st.TotalBytes != 6110 {
		t.Fatalf("panel Flush after same-tick external write must not overwrite, got %d", st.TotalBytes)
	}
}

func TestTrafficMeterConcurrentFlushAndStatsNeverDoubleCounts(t *testing.T) {
	t.Setenv("CLAUDE_GUARD_HOME", t.TempDir())
	m := NewTrafficMeter()
	const steps = 200
	var done atomic.Bool
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		var last int64
		for !done.Load() {
			got := m.Stats().TotalBytes
			if got < last || got > steps*100 {
				t.Errorf("non-monotonic or double-counted Stats: last=%d got=%d max=%d", last, got, steps*100)
				return
			}
			last = got
		}
	}()
	for range steps {
		m.AddBytes(100)
		m.Flush()
	}
	done.Store(true)
	wg.Wait()
	if got := m.Stats().TotalBytes; got != steps*100 {
		t.Fatalf("final TotalBytes = %d, want %d", got, steps*100)
	}
}

func TestClaudeFrozenMarkRoundTrip(t *testing.T) {
	t.Setenv("CLAUDE_GUARD_HOME", t.TempDir())
	if _, ok := ClaudeFrozenMark(); ok {
		t.Fatal("no freeze is on record at first")
	}
	MarkClaudeFrozen("代理断开急停")
	if reason, ok := ClaudeFrozenMark(); !ok || reason != "代理断开急停" {
		t.Fatalf("freeze not recorded: %q %v", reason, ok)
	}
	ClearClaudeFrozen()
	if _, ok := ClaudeFrozenMark(); ok {
		t.Fatal("thaw must clear the record")
	}
}

func TestClaudeFrozenMarkDoesNotRecreateHome(t *testing.T) {
	home := t.TempDir() + "/gone"
	t.Setenv("CLAUDE_GUARD_HOME", home)
	MarkClaudeFrozen("x")
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Fatal("recording a freeze after uninstall must not recreate ~/.claude-guard")
	}
}

func TestSelfTestHistoryKeepsNewest(t *testing.T) {
	t.Setenv("CLAUDE_GUARD_HOME", t.TempDir())
	for i := range maxSelfTestRecords + 5 {
		AppendSelfTestRecord(SelfTestRecord{Time: "2026-12-01 10:00", Passed: i, Total: 5, Worst: "ok"})
	}
	got := LoadSelfTestRecords()
	if len(got) != maxSelfTestRecords {
		t.Fatalf("history must keep %d records, got %d", maxSelfTestRecords, len(got))
	}
	if got[0].Passed != maxSelfTestRecords+4 || got[len(got)-1].Passed != 5 {
		t.Fatalf("history must list the newest first and drop the oldest: first=%d last=%d", got[0].Passed, got[len(got)-1].Passed)
	}
}

func TestSelfTestHistoryDoesNotRecreateHome(t *testing.T) {
	home := t.TempDir() + "/gone"
	t.Setenv("CLAUDE_GUARD_HOME", home)
	AppendSelfTestRecord(SelfTestRecord{Time: "2026-12-01 10:00"})
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Fatal("recording a self-test after uninstall must not recreate ~/.claude-guard")
	}
}
