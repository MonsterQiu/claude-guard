package uiapp

import (
	"testing"

	"furci/internal/core"
)

// Review 14: saving a node in the editor lost its server name and certificate pin, for which the
// editor has no fields.
func TestV153_EditorKeepsSNIAndPin(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	t.Setenv("FURCI_SKIP_RC", "1")
	saved := core.UpstreamConfig{
		Protocol: core.UpstreamProtoHTTPS, Host: "203.0.113.9", Port: 443, Username: "user", Password: "old",
		SNI: "gate.example", SPKIPin: "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", DialMode: core.DialDirect,
	}
	cfg := core.DefaultConfig()
	cfg.ChannelMode, cfg.Upstream = core.ChannelUpstream, saved
	if err := core.SaveConfig(cfg); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		edit func(d *DesktopUI)
		kept bool
	}{
		{"another password", func(d *DesktopUI) { d.upPass = "new" }, true},
		{"the same server pasted", func(d *DesktopUI) { d.upHost, d.upQuickLine = "", "203.0.113.9:443:user:new" }, true},
		{"another server", func(d *DesktopUI) { d.upHost = "203.0.113.10" }, false},
		{"another port", func(d *DesktopUI) { d.upPort = "8443" }, false},
	} {
		d := &DesktopUI{}
		d.loadUpstreamDraft(core.LoadConfig())
		tc.edit(d)
		got, err := d.buildUpstreamFromDraft()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if kept := got.SNI == saved.SNI && got.SPKIPin == saved.SPKIPin; kept != tc.kept || !kept && got.SNI+got.SPKIPin != "" {
			t.Errorf("%s: SNI %q and pin %q, want them kept: %v", tc.name, got.SNI, got.SPKIPin, tc.kept)
		}
	}
}
