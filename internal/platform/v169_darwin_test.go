//go:build darwin

package platform

import (
	"errors"
	"slices"
	"strings"
	"testing"
)

func TestV169_OpenClaudeDuetApp(t *testing.T) {
	app, args, fail := "/Applications/Claude Duet.app", []string(nil), error(nil)
	d := &darwinAdapter{
		duetAppPathFn: func() string { return app },
		openCmdFn:     func(a []string) ([]byte, error) { args = a; return []byte("no such app\n"), fail },
	}
	if err := d.OpenClaudeDuetApp(); err != nil || !slices.Equal(args, []string{"-a", app}) {
		t.Errorf("opened %q: %v", args, err)
	}
	fail = errors.New("exit status 1")
	if err := d.OpenClaudeDuetApp(); err == nil || !strings.Contains(err.Error(), "no such app") {
		t.Errorf("got %v", err)
	}
	app, args = "", nil
	if err := d.OpenClaudeDuetApp(); err == nil || args != nil {
		t.Errorf("without the app: opened %q, %v", args, err)
	}
}
