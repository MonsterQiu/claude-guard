//go:build darwin

package platform

import (
	"os"
	"path/filepath"
	"testing"
)

func TestProxyByPolicy(t *testing.T) {
	was := managedPreferences
	managedPreferences = t.TempDir()
	defer func() { managedPreferences = was }()
	t.Setenv("USER", "someone")
	ofUser := filepath.Join(managedPreferences, "someone")
	if err := os.Mkdir(ofUser, 0o755); err != nil {
		t.Fatal(err)
	}
	k := knownBrowser{bundleID: "com.example.Browser"}
	for _, tt := range []struct {
		dir, key string
		want     bool
	}{{managedPreferences, "HomepageLocation", false}, {managedPreferences, "ProxyMode", true}, {ofUser, "ProxySettings", true}} {
		file := filepath.Join(tt.dir, k.bundleID+".plist")
		if err := os.WriteFile(file, []byte("bplist00\xd1\x01\x02Z"+tt.key+"Vdirect"), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := proxyByPolicy(k); got != tt.want {
			t.Errorf("with %s in %s: %v", tt.key, tt.dir, got)
		}
		_ = os.Remove(file)
	}
	if proxyByPolicy(k) {
		t.Error("a browser without policies has its proxy set by one")
	}
}
