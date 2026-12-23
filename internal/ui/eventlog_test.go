package uiapp

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/egoist/mygo/ui"

	"furci/internal/core"
)

// The page listed only what the UI had told the user, so that a claude blocked in a terminal, or an
// update installed in the background, was nowhere to be seen. It can show one kind of event alone.
func TestDiagnosticsPageListsAndFiltersEvents(t *testing.T) {
	t.Setenv("FURCI_HOME", t.TempDir())
	core.AppendEvent("info", "已更新至 v1.6.0", "上一版本 v1.5.3")
	core.AppendEvent("warn", "自动更新订阅失败", "timeout")
	core.AppendEvent("block", "拦截 Claude Code 裸连启动", "未检测到运行中的本地代理")
	d := &DesktopUI{page: pageDiag, snap: sampleSnapshot(), hasSnap: true}
	d.logEvent(toneGood, "已开启防直连保护")
	d.logEvent(toneNeutral, "已改为系统时区")
	d.logEvent(toneWarn, "代理通道已断开")
	d.logEvent(toneBad, "检查更新失败")

	const (
		updated, subFailed, blocked  = "已更新至 v1.6.0 · 上一版本 v1.5.3", "自动更新订阅失败 · timeout", "拦截 Claude Code 裸连启动 · 未检测到运行中的本地代理"
		enabled, tz, dropped, failed = "已开启防直连保护", "已改为系统时区", "代理通道已断开", "检查更新失败"
	)
	all := []string{updated, subFailed, blocked, enabled, tz, dropped, failed}
	win := ui.NewTester(d.View, minPanelWidth, 900)
	check := func(state string, want ...string) {
		t.Helper()
		for _, text := range all {
			shown, listed := win.HasText(text), false
			for _, w := range want {
				listed = listed || w == text
			}
			if shown != listed {
				t.Errorf("%s: %q shown: %v, want %v", state, text, shown, listed)
			}
		}
	}
	click := func(label string) {
		t.Helper()
		if err := win.Click(label); err != nil {
			t.Fatal(err)
		}
	}

	check("at first", all...)
	click("拦截")
	check("拦截", blocked) // and not the failed check for updates, which blocked nothing
	click("警告")
	check("警告", subFailed, dropped, failed)
	click("信息")
	check("信息", updated, enabled, tz)
	d.page = pageOverview // whose link to all events shows all, whatever was chosen before
	win.Frame()
	click("全部")
	check("全部, from the overview", all...)
	click("拦截")
	click("全部")
	check("全部", all...)

	core.ClearEvents()
	core.AppendEvent("info", "已更新至 v1.6.0", "上一版本 v1.5.3")
	d.guardReadAt = time.Time{} // a second later
	click("拦截")
	check("拦截, with none left")
	if !win.HasText("没有「拦截」事件") {
		t.Error("the page does not say that nothing matches")
	}

	click("清空")
	if !win.HasText("暂无事件") || win.HasText("导出全部") || win.HasText("全部") {
		t.Errorf("after clearing, the page shows %q", win.Texts())
	}
	if len(core.LoadEvents()) != 0 || len(loadEventLog()) != 0 {
		t.Error("clearing left events on the disk")
	}
}

// Two logs in one list: by time, whatever year the guard's records, which do not name it, are from.
func TestEventsAreSortedByTime(t *testing.T) {
	now := time.Date(2027, 1, 2, 9, 0, 0, 0, time.Local)
	for in, want := range map[string]time.Time{
		"01-02 08:59:58": time.Date(2027, 1, 2, 8, 59, 58, 0, time.Local),
		"01-02 09:20:00": time.Date(2027, 1, 2, 9, 20, 0, 0, time.Local), // the clock was set back
		"12-31 23:59:59": time.Date(2026, 12, 31, 23, 59, 59, 0, time.Local),
	} {
		if got := recordTime(in, now); !got.Equal(want) {
			t.Errorf("recordTime(%q) = %v, want %v", in, got, want)
		}
	}
	if got, want := recordTime("02-29 10:00:00", time.Date(2029, 1, 5, 0, 0, 0, 0, time.Local)), time.Date(2028, 2, 29, 10, 0, 0, 0, time.Local); !got.Equal(want) {
		t.Errorf("a leap day became %v, want %v", got, want)
	}

	d := &DesktopUI{guardReadAt: time.Now().Add(time.Hour)}
	d.events = []logEvent{{at: now.Add(-48 * time.Hour), text: "4"}, {at: now.Add(-time.Hour), text: "1"}}
	d.guardEvents = guardLog([]core.GuardEvent{{Time: "01-02 07:59:59", Title: "2"}, {Time: "12-31 23:00:00", Title: "3"}, {Time: "12-31 08:00:00", Title: "5"}}, now)
	order := ""
	for _, e := range d.allEvents() {
		order += e.text
	}
	if order != "12345" {
		t.Errorf("listed as %s, want 12345", order)
	}
}

func TestExportText(t *testing.T) {
	random := func(prefix string) string {
		var b [6]byte
		_, _ = rand.Read(b[:])
		return prefix + hex.EncodeToString(b[:])
	}
	user, half, rest, link := random("u"), random("p"), random("w"), random("sub")
	pass := half + ":@" + rest
	node := core.UpstreamConfig{Protocol: core.UpstreamProtoSOCKS5, Host: "gate.isp.example", Port: 10002, Username: user, Password: pass}
	byIP := core.UpstreamConfig{Protocol: core.UpstreamProtoHTTP, Host: "203.0.113.9", Port: 8000, Username: user, Password: pass, Label: "备用"}
	line := strings.Join([]string{node.Host, "10002", user, pass}, ":")

	now := time.Date(2026, 12, 22, 17, 30, 0, 0, time.Local)
	events := guardLog([]core.GuardEvent{
		{Time: "12-22 17:29:01", Level: "block", Title: "地域红线拦截 Claude Code", Detail: "中国香港 (198.51.100.24)"},
		{Time: "12-22 17:28:02", Level: "info", Title: "更新专属静态 IP", Detail: node.MaskedSummary()},
		{Time: "12-22 17:27:03", Level: "warn", Title: "主静态 IP 连续异常，已切换备用节点", Detail: byIP.MaskedSummary()},
		{Time: "12-22 17:26:04", Level: "warn", Title: "自动更新订阅失败", Detail: `Get "https://sub.isp.example/v1/` + link + `": dial tcp: lookup sub.isp.example: no such host`},
	}, now)
	events = append(events,
		logEvent{at: now.Add(-24 * time.Hour), tone: toneGood, text: "专属 IP 已就绪：美国 (2001:db8:85a3::8a2e:370:7334)"},
		logEvent{at: now.Add(-25 * time.Hour), tone: toneBad, text: "操作失败：第一行\r\n第二行 " + line},
		logEvent{at: now.Add(-26 * time.Hour), tone: toneBad, text: "操作失败：socks5://" + user + ":" + pass + "@203.0.113.9:8000"},
		logEvent{at: now.Add(-27 * time.Hour), text: "已导入 " + core.ActivationTokenPrefix + link},
	)

	for goos, eol := range map[string]string{"windows": "\r\n", "darwin": "\n"} {
		text, ok := strings.CutPrefix(string(exportText(events, goos, now)), "\ufeff")
		if !ok {
			t.Errorf("%s: no byte order mark, by which Notepad knows UTF-8", goos)
		}
		lines := strings.Split(strings.TrimSuffix(text, eol), eol)
		if strings.ContainsAny(strings.Join(lines, ""), "\r\n") {
			t.Errorf("%s: other line ends than %q in %q", goos, eol, text)
		}
		head, list := lines[:len(lines)-len(events)], lines[len(lines)-len(events):]
		if h := strings.Join(head, "|"); !strings.Contains(h, "v"+core.Version+"|") || !strings.Contains(h, goos+"/") || !strings.Contains(h, "2026-12-22 17:30:00") {
			t.Errorf("%s: version, system or time missing at the top: %q", goos, h)
		}
		for i, want := range []string{
			"2026-12-22 17:29:01  拦截  地域红线拦截 Claude Code · 中国香港 (198.51.*.*)",
			"2026-12-22 17:28:02  信息  更新专属静态 IP · SOCKS5 · [REDACTED]:10002",
			"2026-12-22 17:27:03  警告  主静态 IP 连续异常，已切换备用节点 · 备用 · 203.0.*.*:8000",
			"2026-12-22 17:26:04  警告  自动更新订阅失败 · Get",
			"2026-12-21 17:30:00  信息  专属 IP 已就绪：美国",
			"2026-12-21 16:30:00  警告  操作失败：第一行 第二行 ",
			"2026-12-21 15:30:00  警告  操作失败",
			"2026-12-21 14:30:00  信息  已导入",
		} {
			if !strings.HasPrefix(list[i], want) {
				t.Errorf("%s: event %d is %q, want it to begin with %q", goos, i, list[i], want)
			}
		}
		for _, secret := range []string{"gate", "isp.example", "113.9", "198.51.100", "85a3", "7334", user, half, rest, link} {
			if strings.Contains(text, secret) {
				t.Errorf("%s: the file shows %q:\n%s", goos, secret, text)
			}
		}
		if ip := regexp.MustCompile(`\d+\.\d+\.\d+\.\d+`).FindString(text); ip != "" {
			t.Errorf("%s: the file shows the whole address %s", goos, ip)
		}
	}
}

func TestWriteExport(t *testing.T) {
	dir := t.TempDir()
	taken := filepath.Join(dir, "已有.txt")
	if err := os.WriteFile(taken, []byte("a longer file that was there before"), 0o600); err != nil {
		t.Fatal(err)
	}
	read := func(path string) string {
		data, err := os.ReadFile(path)
		return fmt.Sprint(string(data), err)
	}

	// A name typed without its extension. The dialog asks before replacing a file of that very name only.
	if err := writeExport(filepath.Join(dir, "日志"), []byte("log")); err != nil || read(filepath.Join(dir, "日志.txt")) != "log<nil>" {
		t.Errorf("without an extension: %v, wrote %q", err, read(filepath.Join(dir, "日志.txt")))
	}
	if err := writeExport(filepath.Join(dir, "已有"), []byte("log")); err == nil || !strings.HasPrefix(read(taken), "a longer file") {
		t.Errorf("replaced a file the user was not asked about: %v, %q", err, read(taken))
	}
	if err := writeExport(taken, []byte("log")); err != nil || read(taken) != "log<nil>" {
		t.Errorf("replacing a file: %v, wrote %q", err, read(taken))
	}
}

// Every state of the event log, at the normal size and, dark, at the smallest.
func TestRenderEventLog(t *testing.T) {
	guard := []core.GuardEvent{
		{Time: "12-01 21:40:12", Level: "block", Title: "地域红线拦截 Claude Code", Detail: "中国香港 (203.0.113.88)"},
		{Time: "11-30 08:00:00", Level: "info", Title: "开启防直连保护"},
	}
	for kind := range eventKinds {
		for _, records := range [][]core.GuardEvent{guard, guard[1:], nil} {
			pv := Preview{Snap: sampleSnapshot(), Page: pageDiag, GuardEvents: records, EventKind: kind}
			RenderPreview(pv)
			pv.Dark, pv.Width, pv.Height = true, minPanelWidth, minPanelHeight
			RenderPreview(pv)
		}
	}
}
