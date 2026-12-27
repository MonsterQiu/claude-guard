package core

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

// hangingDial is a direct dial behind a VPN interface that leads nowhere: there is no answer, not even
// a refusal, until the caller gives up.
func hangingDial(ctx context.Context, _ string) (net.Conn, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// restingFixture is a relay that has given the way through the local proxy a rest after its failures.
func restingFixture(t *testing.T, proxyMode string) *routeFixture {
	t.Helper()
	f := newRouteFixture(t, proxyMode, DialAuto)
	f.relay.chainAttemptTimeout = 0 // the real limits
	f.relay.mu.Lock()
	f.relay.chainFailedAt, f.relay.chainFailCount = time.Now(), 3
	f.relay.mu.Unlock()
	if !f.relay.isChainBackedOff(false) {
		t.Fatal("the way through the local proxy does not rest")
	}
	return f
}

// The local proxy works again while its way still rests, and direct dials hang. The checks that end a
// soft stop used up their time on the direct dial, every one of them, so Claude stayed cut off for the
// whole rest, a minute after three failures.
func TestV169_HealthyProxyIsNoticedWhileDirectHangs(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	for name, bypass := range map[string]func(context.Context, string) (net.Conn, error){"": nil, "with a VPN interface": hangingDial} {
		t.Run(name, func(t *testing.T) {
			f := restingFixture(t, "forward")
			f.relay.dialDirectFn, f.relay.dialBypassFn = hangingDial, bypass

			ctx, cancel := context.WithTimeout(t.Context(), 7500*time.Millisecond) // what a check has
			defer cancel()
			start := time.Now()
			conn, err := f.relay.DialUpstream(ctx, "tcp", f.backendAddr)
			if err != nil {
				t.Fatalf("no way to the node after %v: %v", time.Since(start), err)
			}
			_ = conn.Close()
			if took := time.Since(start); took > autoChainStaggerDelay+2*time.Second {
				t.Errorf("it took %v", took)
			}
			if p := f.relay.LastChainPort(); p != f.proxy.port {
				t.Errorf("LastChainPort = %d, want the local proxy %d", p, f.proxy.port)
			}
			if f.relay.isChainBackedOff(false) {
				t.Error("the way through the local proxy still rests")
			}
		})
	}
}

// While the way through the local proxy rests, a direct dial that is merely slow still wins against a
// local proxy that hangs, and one that works at once leaves the local proxy alone.
func TestV169_DirectStillGoesFirstWhileProxyRests(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	for _, delay := range []time.Duration{0, autoChainStaggerDelay + 500*time.Millisecond} {
		f := restingFixture(t, "hang")
		toNode := f.relay.dialDirectFn
		f.relay.dialDirectFn = func(ctx context.Context, addr string) (net.Conn, error) {
			select {
			case <-time.After(delay):
				return toNode(ctx, addr)
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		ctx, cancel := context.WithTimeout(t.Context(), 7500*time.Millisecond)
		conn, err := f.relay.DialUpstream(ctx, "tcp", f.backendAddr)
		cancel()
		if err != nil {
			t.Fatalf("direct after %v: %v", delay, err)
		}
		_ = conn.Close()
		if p := f.relay.LastChainPort(); p != 0 {
			t.Errorf("direct after %v: LastChainPort = %d, want 0", delay, p)
		}
		if n := f.proxy.tunnels.Load(); delay == 0 && n != 0 || delay != 0 && n == 0 {
			t.Errorf("direct after %v: the local proxy was asked %d times", delay, n)
		}
	}
}

// If no way leads to the node, the caller hears so in time, and the local proxy's way goes on resting.
func TestV169_NoWayWhileProxyRests(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	f := restingFixture(t, "drop")
	f.directDown.Store(true)
	ctx, cancel := context.WithTimeout(t.Context(), 7500*time.Millisecond)
	defer cancel()
	if _, err := f.relay.DialUpstream(ctx, "tcp", f.backendAddr); err == nil || ctx.Err() != nil {
		t.Fatalf("got %v, with the caller's time: %v", err, ctx.Err())
	}
	if !f.relay.isChainBackedOff(false) {
		t.Error("a local proxy that drops every tunnel is asked first again")
	}

	f = restingFixture(t, "hang")
	f.relay.dialDirectFn = hangingDial
	ctx, cancel = context.WithTimeout(t.Context(), 2500*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := f.relay.DialUpstream(ctx, "tcp", f.backendAddr); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
	if took := time.Since(start); took > 4*time.Second {
		t.Errorf("the dial returned %v after it began, 2.5 s were asked for", took)
	}
}
