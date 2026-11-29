package core

import (
	"encoding/json"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"testing"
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
