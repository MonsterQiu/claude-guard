//go:build windows

package platform

import (
	"testing"

	"golang.org/x/sys/windows/registry"
)

// usedBefore has something to do on macOS only.
func usedBefore(*testing.T, Browser) {}

func TestProxyByPolicy(t *testing.T) {
	k := knownBrowser{exeKey: `FurciTest\Browser`}
	if proxyByPolicy(k) {
		t.Error("a browser without policies has its proxy set by one")
	}
	const path = `SOFTWARE\Policies\FurciTest`
	key, _, err := registry.CreateKey(registry.CURRENT_USER, path+`\Browser`, registry.SET_VALUE)
	if err != nil {
		skipHere(t, err.Error())
	}
	t.Cleanup(func() {
		_ = key.Close()
		_ = registry.DeleteKey(registry.CURRENT_USER, path+`\Browser`)
		_ = registry.DeleteKey(registry.CURRENT_USER, path)
	})
	for _, tt := range []struct {
		name string
		want bool
	}{{"HomepageLocation", false}, {"ProxyMode", true}} {
		if err := key.SetStringValue(tt.name, "direct"); err != nil {
			t.Fatal(err)
		}
		if got := proxyByPolicy(k); got != tt.want {
			t.Errorf("with the policy %s: %v", tt.name, got)
		}
	}
}
