package platform

import (
	"os"
	"strings"
	"testing"
)

// The scripts are what the package managers write for a bin that is an .exe.
func TestClaudeBehindWrappers(t *testing.T) {
	const (
		npmCmd = "@ECHO off\r\nGOTO start\r\n:find_dp0\r\nSET dp0=%~dp0\r\nEXIT /b\r\n:start\r\nSETLOCAL\r\nCALL :find_dp0\r\n" +
			`"%dp0%\node_modules\@anthropic-ai\claude-code\bin\claude.exe"   %*` + "\r\n"
		npmNodeCmd = "@ECHO off\r\nGOTO start\r\n:find_dp0\r\nSET dp0=%~dp0\r\nEXIT /b\r\n:start\r\nSETLOCAL\r\nCALL :find_dp0\r\n\r\n" +
			"IF EXIST \"%dp0%\\node.exe\" (\r\n  SET \"_prog=%dp0%\\node.exe\"\r\n) ELSE (\r\n  SET \"_prog=node\"\r\n  SET PATHEXT=%PATHEXT:;.JS;=;%\r\n)\r\n\r\n" +
			`endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & "%_prog%"  "%dp0%\node_modules\@anthropic-ai\claude-code\cli.js" %*` + "\r\n"
		pnpmCmd = "@SETLOCAL\r\n@IF NOT DEFINED NODE_PATH (\r\n  @SET \"NODE_PATH=C:\\Users\\u\\AppData\\Local\\pnpm\\global\\5\\node_modules\"\r\n)\r\n" +
			`@"%~dp0\global\5\.pnpm\@anthropic-ai+claude-code@2.1.355\node_modules\@anthropic-ai\claude-code\bin\claude.exe"   %*` + "\r\n"
		yarnCmd    = `@"%~dp0\..\Data\global\node_modules\.bin\claude.cmd"   %*` + "\r\n"
		yarnBinCmd = `@"%~dp0\..\@anthropic-ai\claude-code\bin\claude.exe"   %*` + "\r\n"
		roaming    = `C:\Users\u\AppData\Roaming\npm\`
		local      = `C:\Users\u\AppData\Local\`
		npmExe     = roaming + `node_modules\@anthropic-ai\claude-code\bin\claude.exe`
	)
	files := map[string]string{
		roaming + `claude.cmd`:                                  npmCmd,
		`D:\old\claude.cmd`:                                     npmNodeCmd,
		`D:\placeholder\claude.cmd`:                             npmCmd,
		local + `pnpm\claude.cmd`:                               pnpmCmd,
		local + `Yarn\bin\claude.cmd`:                           yarnCmd,
		local + `Yarn\Data\global\node_modules\.bin\claude.cmd`: yarnBinCmd,
		`C:\Users\u\scoop\shims\claude.shim`:                    "path = \"C:\\Users\\u\\scoop\\apps\\claude-code\\current\\claude.exe\"\r\n",
		`D:\scoop-args\claude.shim`:                             "path = C:\\Users\\u\\scoop\\apps\\claude-code\\current\\claude.exe\r\nargs = --foo\r\n",
		`C:\Users\u\.bun\bin\claude.bunx`:                       "\x00",
		`D:\loop\claude.cmd`:                                    `@"%~dp0\claude.cmd" %*`,
		`D:\env\claude.cmd`:                                     `@"%LOCALAPPDATA%\claude\claude.exe" %*`,
		`D:\share\claude.cmd`:                                   `@"\\server\share\claude.exe" %*`,
	}
	programs := map[string]bool{
		npmExe: true,
		local + `pnpm\global\5\.pnpm\@anthropic-ai+claude-code@2.1.355\node_modules\@anthropic-ai\claude-code\bin\claude.exe`: true,
		local + `Yarn\Data\global\node_modules\@anthropic-ai\claude-code\bin\claude.exe`:                                      true,
		`C:\Users\u\scoop\apps\claude-code\current\claude.exe`:                                                                true,
		`C:\Users\u\.bun\install\global\node_modules\@anthropic-ai\claude-code\bin\claude.exe`:                                true,
	}
	lower := func(m map[string]string) map[string]string {
		out := make(map[string]string, len(m))
		for k, v := range m {
			out[strings.ToLower(k)] = v
		}
		return out
	}(files)
	read := func(path string) (string, error) {
		if text, ok := lower[strings.ToLower(path)]; ok {
			return text, nil
		}
		return "", os.ErrNotExist
	}
	runs := func(path string) bool { return programs[path] }

	for _, tc := range []struct{ name, command, want string }{
		{"npm", roaming + `claude.cmd`, npmExe},
		{"npm, before it was a program", `D:\old\claude.cmd`, ""},
		{"npm, installed without its install script", `D:\placeholder\claude.cmd`, ""},
		{"pnpm", local + `pnpm\claude.cmd`, local + `pnpm\global\5\.pnpm\@anthropic-ai+claude-code@2.1.355\node_modules\@anthropic-ai\claude-code\bin\claude.exe`},
		{"yarn", local + `Yarn\bin\claude.cmd`, local + `Yarn\Data\global\node_modules\@anthropic-ai\claude-code\bin\claude.exe`},
		{"scoop", `C:\Users\u\scoop\shims\claude.exe`, `C:\Users\u\scoop\apps\claude-code\current\claude.exe`},
		{"scoop, with arguments of its own", `D:\scoop-args\claude.exe`, ""},
		{"bun", `C:\Users\u\.bun\bin\claude.exe`, `C:\Users\u\.bun\install\global\node_modules\@anthropic-ai\claude-code\bin\claude.exe`},
		{"Claude itself", `C:\Users\u\.local\bin\claude.exe`, ""},
		{"a script that starts itself", `D:\loop\claude.cmd`, ""},
		{"an unknown variable", `D:\env\claude.cmd`, ""},
		{"a network share", `D:\share\claude.cmd`, ""},
		{"a script that is gone", `D:\gone\claude.cmd`, ""},
		{"no path", `claude`, ""},
	} {
		if got := claudeBehind(tc.command, read, runs); got != tc.want {
			t.Errorf("%s: claudeBehind(%q) = %q, want %q", tc.name, tc.command, got, tc.want)
		}
	}
}
