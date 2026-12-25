package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"furci/internal/core"
)

func randTestSecret(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

func TestResolveSigningPrivKey(t *testing.T) {
	dynA := randTestSecret(t, 12)
	dynB := randTestSecret(t, 12)
	dynC := randTestSecret(t, 12)

	t.Setenv(envReleaseSigningPrivKey, "")
	t.Setenv(core.EnvUpdatePrivKey, "")

	// 1. Explicit --privkey-env reads the named environment variable.
	t.Setenv("FURCI_TEST_CUSTOM_KEY", dynA)
	got, err := resolveSigningPrivKey("", "FURCI_TEST_CUSTOM_KEY")
	if err != nil || got != dynA {
		t.Fatalf("resolveSigningPrivKey(--privkey-env) = %q, %v; want %q", got, err, dynA)
	}

	// Missing custom env var returns an explicit error.
	if _, err := resolveSigningPrivKey("", "FURCI_TEST_UNSET_KEY"); err == nil {
		t.Fatal("expected error when --privkey-env points to unset env var")
	}

	// 2. Omitted --privkey or --privkey env reads FURCI_RELEASE_SIGNING_PRIVATE_KEY.
	t.Setenv(envReleaseSigningPrivKey, dynB)
	for _, arg := range []string{"", "env", "ENV"} {
		got, err := resolveSigningPrivKey(arg, "")
		if err != nil || got != dynB {
			t.Fatalf("resolveSigningPrivKey(%q) = %q, %v; want %q", arg, got, err, dynB)
		}
	}

	// 3. Falls back to FURCI_UPDATE_PRIVKEY when FURCI_RELEASE_SIGNING_PRIVATE_KEY is empty.
	t.Setenv(envReleaseSigningPrivKey, "")
	t.Setenv(core.EnvUpdatePrivKey, dynC)
	got, err = resolveSigningPrivKey("", "")
	if err != nil || got != dynC {
		t.Fatalf("resolveSigningPrivKey(fallback) = %q, %v; want %q", got, err, dynC)
	}

	// 4. Backward-compatible explicit --privkey value still works.
	got, err = resolveSigningPrivKey(dynA, "")
	if err != nil || got != dynA {
		t.Fatalf("resolveSigningPrivKey(explicit) = %q, %v; want %q", got, err, dynA)
	}
}

func TestRedactSubscriptionURLInStatusJSON(t *testing.T) {
	user := "u-" + randTestSecret(t, 4)
	pass := "p-" + randTestSecret(t, 6)
	tok := "t-" + randTestSecret(t, 6)
	apiKey := "k-" + randTestSecret(t, 6)
	sec := "s-" + randTestSecret(t, 6)
	pwd := "w-" + randTestSecret(t, 6)
	auth := "a-" + randTestSecret(t, 6)
	sig := "g-" + randTestSecret(t, 6)

	rawURL := "https://" + user + ":" + pass + "@sub.isp.example/v1/feed" +
		"?plan=pro&token=" + tok +
		"&key=" + apiKey +
		"&secret=" + sec +
		"&password=" + pwd +
		"&auth=" + auth +
		"&sig=" + sig +
		"&region=us"

	snap := sanitizeStatusSnapshotForJSON(core.StatusSnapshot{
		Version:         "1.6.6",
		SubscriptionURL: rawURL,
	})
	encoded, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	jsonStr := string(encoded)

	for _, leaked := range []string{user, pass, tok, apiKey, sec, pwd, auth, sig} {
		if strings.Contains(jsonStr, leaked) {
			t.Fatalf("status JSON leaked secret %q in %s", leaked, jsonStr)
		}
	}
	for _, kept := range []string{"sub.isp.example/v1/feed", "plan=pro", "region=us", "token=REDACTED", "key=REDACTED", "secret=REDACTED", "password=REDACTED", "auth=REDACTED", "sig=REDACTED"} {
		if !strings.Contains(snap.SubscriptionURL, kept) {
			t.Fatalf("expected %q in redacted subscriptionUrl, got %q", kept, snap.SubscriptionURL)
		}
	}

	// Semicolon-delimited and percent-encoded sensitive query keys + fragment secrets must also be redacted.
	tricky := "https://sub.isp.example/v1/feed?v=1;%74oken=" + tok + "&api_key=" + apiKey + "#access_token=" + auth
	redactedTricky := redactSubscriptionURL(tricky)
	for _, leaked := range []string{tok, apiKey, auth} {
		if strings.Contains(redactedTricky, leaked) {
			t.Fatalf("redacted tricky URL leaked %q: %q", leaked, redactedTricky)
		}
	}

	// Clean URLs without credentials or sensitive query params stay intact.
	clean := "https://sub.isp.example/v1/token?plan=pro&v=2"
	if got := redactSubscriptionURL(clean); got != clean {
		t.Fatalf("clean subscriptionUrl was modified: got %q, want %q", got, clean)
	}
}
