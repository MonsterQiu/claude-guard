//go:build darwin

package platform

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"furci/internal/core"
)

// Temporary: which app is in front when the protected browser opens, and when a link goes to it.
func TestTmpFront(t *testing.T) {
	sh := func(cmd string) string {
		out, _ := exec.Command("/bin/zsh", "-c", cmd).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	front := func() string {
		return sh(`lsappinfo info -only pid,name $(lsappinfo front) | tr '\n' ' '`)
	}
	watch := func(what string) {
		for i := range 8 {
			fmt.Printf("  %-28s +%.1fs front: %s\n", what, float64(i)*0.5, front())
			time.Sleep(500 * time.Millisecond)
		}
	}
	shot := func(name string) { sh("screencapture -x " + os.Getenv("OUT") + "/" + name + ".png") }
	fmt.Println(sh("sw_vers; launchctl managername; ls -d /Applications/*Chrome* /Applications/*Edge*"))
	for _, id := range []string{"chrome", "edge"} {
		fmt.Println("== " + id)
		var k knownBrowser
		for _, x := range knownBrowsers {
			if x.id == id {
				k = x
			}
		}
		setupHome(t, true)
		home := filepath.Join(core.HomeDir(), "furci")
		t.Setenv("FURCI_HOME", home)
		port, _ := startRecordingProxy(t)
		cfg := core.DefaultConfig()
		cfg.Enabled, cfg.ChannelMode, cfg.AutoPort, cfg.CustomPort = true, core.ChannelLocal, false, port
		_ = core.SaveConfig(cfg)
		real := newPlatformAdapter().(browserAdapter)
		c := testController()
		b := Browser{ID: k.id, Name: k.name, Path: browserPath(k)}
		c.adapter = &realBrowserAdapter{browserAdapter: real, browser: b}

		usedBefore(t, b)
		sh("open -n -a '" + b.Path + "' --args --user-data-dir=" + t.TempDir() + "/own --no-first-run about:blank") // the user's own
		time.Sleep(4 * time.Second)
		sh("open -a TextEdit")
		time.Sleep(2 * time.Second)
		watch("before")
		_, err := c.OpenBrowser(t.Context(), "https://support.claude.com/")
		pid, _ := real.RunningBrowser(b.dataDir())
		fmt.Println("opened, process", pid, err)
		watch("first start")
		shot(id + "-1")
		sh("open -a TextEdit")
		time.Sleep(1500 * time.Millisecond)
		fmt.Println("TextEdit to the front:", front())
		_, err = c.OpenBrowser(t.Context(), "https://docs.claude.com/")
		fmt.Println("handed over", err)
		watch("link handed over")
		shot(id + "-2")
		sh("open -a TextEdit")
		time.Sleep(1500 * time.Millisecond)
		fmt.Println("TextEdit to the front:", front())
		fmt.Println("jxa:", sh(fmt.Sprintf(`osascript -l JavaScript -e "ObjC.import('AppKit'); \$.NSRunningApplication.runningApplicationWithProcessIdentifier(%d).activateWithOptions(2)"`, pid)))
		watch("after NSRunningApplication")
		fmt.Println("connections:", sh(fmt.Sprintf(`lsof -nP -i -a -p $(pgrep -f 'user-data-dir=%s' | tr '\n' ',' | sed 's/,$//') | awk '{print $1, $8, $9, $10}' | sort | uniq -c`, b.dataDir())))
		c.removeBrowser()
		c.Shutdown()
	}
}
