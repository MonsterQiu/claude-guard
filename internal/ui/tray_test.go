package uiapp

import (
	"slices"
	"strings"
	"testing"

	"github.com/egoist/mygo"

	"furci/internal/core"
)

// The tray builds its menu anew each time it opens, so it has the profiles there are by then.
func TestTrayMenuListsProfiles(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	d := &DesktopUI{}
	entry := func() *mygo.MenuItem {
		t.Helper()
		var found *mygo.MenuItem
		for _, it := range d.buildTrayMenu().Items() {
			if it.Label == "启动分身" {
				found = it
			}
		}
		if found == nil {
			t.Fatal("no entry to start profiles")
		}
		return found
	}
	names := func() string {
		t.Helper()
		var out []string
		for _, it := range entry().Submenu {
			out = append(out, it.Label)
		}
		return strings.Join(out, "|")
	}
	save := func(p core.AccountProfile) {
		t.Helper()
		list, err := core.UpsertProfile(p)
		if err != nil {
			t.Fatal(err)
		}
		d.profiles = list
	}

	if !entry().Hidden {
		t.Error("the entry shows without any profile")
	}
	save(core.AccountProfile{Name: "主力账号"})
	save(core.AccountProfile{Name: "工作账号"})
	if entry().Hidden || names() != "主力账号|工作账号" {
		t.Errorf("hidden: %v, names %q, want both in the order of the page", entry().Hidden, names())
	}
	renamed := d.profiles[1]
	renamed.Name = "备用账号"
	save(renamed)
	if names() != "主力账号|备用账号" {
		t.Errorf("after a rename the menu has %q", names())
	}
	for i := range 2 {
		list, err := core.DeleteProfile(d.profiles[0].ID)
		if err != nil {
			t.Fatal(err)
		}
		d.profiles = list
		if want := []string{"备用账号", ""}[i]; names() != want || entry().Hidden != (want == "") {
			t.Errorf("after deleting %d the menu has %q, hidden: %v", i+1, names(), entry().Hidden)
		}
	}
}

func TestProfilesMenuStartsTheOneClicked(t *testing.T) {
	profiles := []core.AccountProfile{{ID: "prof-a", Name: "同名"}, {ID: "prof-b", Name: "同名"}, {ID: "prof-c", Name: "另一个"}}
	var started []string
	launch := func(id string) { started = append(started, id) }
	for _, it := range profilesMenu(profiles, false, launch).Submenu {
		if it.Disabled {
			t.Errorf("%q cannot be chosen", it.Label)
		}
		it.Click(it, nil)
	}
	if want := []string{"prof-a", "prof-b", "prof-c"}; !slices.Equal(started, want) {
		t.Errorf("started %q, want %q", started, want)
	}
	for _, it := range profilesMenu(profiles, true, launch).Submenu {
		if !it.Disabled {
			t.Errorf("%q can be chosen while the buttons on the page cannot", it.Label)
		}
	}
}

func TestMenuNames(t *testing.T) {
	for _, tc := range []struct{ name, mac, windows string }{
		{"工作账号", "工作账号", "工作账号"},
		{"R&D && Sales", "R&D && Sales", "R&&D &&&& Sales"},
		{" 第一行\r\n第二行\t尾 ", "第一行 第二行 尾", "第一行 第二行 尾"},
		{"alice.longname@example.example", "alice.longname@example.example", "alice.longname@example.example"}, // 30, the most that shows
		{"0123456789abcdefghijklmnopqrstuvwxyz", "0123456789abcdefghi…qrstuvwxyz", "0123456789abcdefghi…qrstuvwxyz"},
		{strings.Repeat("长", 40) + "&2", strings.Repeat("长", 19) + "…" + strings.Repeat("长", 8) + "&2", strings.Repeat("长", 19) + "…" + strings.Repeat("长", 8) + "&&2"},
	} {
		if got := menuName(tc.name, "darwin"); got != tc.mac {
			t.Errorf("macOS shows %q as %q, want %q", tc.name, got, tc.mac)
		}
		if got := menuName(tc.name, "windows"); got != tc.windows {
			t.Errorf("Windows gets %q for %q, want %q", got, tc.name, tc.windows)
		}
	}
}
