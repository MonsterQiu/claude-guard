package platform

import (
	"regexp"
	"strings"
)

// What a PATH search finds as claude on Windows is often not Claude itself but a script or a
// launcher that starts it: npm, pnpm and yarn put a .cmd there, scoop and bun an .exe of their own.
// Only Claude itself goes online, so it is what the kernel filters have to name. Started directly,
// it is also spared a pass of its arguments through cmd.exe, and cmd's "Terminate batch job?".

var (
	cmdTargetRe  = regexp.MustCompile(`(?i)"([^"\r\n]*\\claude\.(?:exe|cmd))"`)
	shimTargetRe = regexp.MustCompile(`(?im)^\s*path\s*=\s*"?([^"\r\n]+?)"?\s*$`)
	shimArgsRe   = regexp.MustCompile(`(?im)^\s*args\s*=\s*\S`)
)

// claudeBehind returns the Claude program that command, a wrapper of one of those package managers,
// starts. It returns "" if command is no such wrapper, or if what it starts is no program: before
// 2.1.113 (April 2026) the npm package was a script for node.exe, which the kernel filters cannot
// name without cutting off every other Node program too. read returns the text of a file, and runs
// reports whether a path is an executable.
func claudeBehind(command string, read func(string) (string, error), runs func(string) bool) string {
	for range 3 { // yarn's .cmd starts another .cmd
		command = wrapperTarget(command, read)
		if command == "" {
			return ""
		}
		if strings.HasSuffix(strings.ToLower(command), ".exe") {
			if runs(command) {
				return command
			}
			return ""
		}
	}
	return ""
}

func wrapperTarget(command string, read func(string) (string, error)) string {
	self, err := cleanWindowsPath(command)
	if err != nil {
		return ""
	}
	dir := self[:strings.LastIndexByte(self, '\\')+1]
	target := func(path string) string {
		clean, err := cleanWindowsPath(path)
		if err != nil || strings.Contains(path, "%") || strings.EqualFold(clean, self) {
			return ""
		}
		return clean
	}

	if isWindowsScript(self) {
		text, err := read(self)
		if err != nil {
			return ""
		}
		for _, m := range cmdTargetRe.FindAllStringSubmatch(text, -1) {
			path := strings.NewReplacer("%~dp0", dir, "%dp0%", dir).Replace(m[1])
			if t := target(path); t != "" {
				return t
			}
		}
		return ""
	}

	base := strings.TrimSuffix(strings.ToLower(self), ".exe")
	if text, err := read(base + ".shim"); err == nil { // scoop
		if m := shimTargetRe.FindStringSubmatch(text); m != nil && !shimArgsRe.MatchString(text) {
			return target(m[1])
		}
		return ""
	}
	if _, err := read(base + ".bunx"); err == nil { // bun
		return target(dir + `..\install\global\node_modules\@anthropic-ai\claude-code\bin\claude.exe`)
	}
	return ""
}

// scriptCLINote says why the kernel filters do not cover a claude that isWindowsScript.
const scriptCLINote = "终端 claude 是旧的 npm 脚本版，由 node.exe 运行，内核拦截管不到它；运行 npm i -g @anthropic-ai/claude-code@latest 更新后即可"

// isWindowsScript reports whether path is a batch file. A claude that is one, and has no program
// behind it that claudeBehind can name, is out of reach of the kernel filters.
func isWindowsScript(path string) bool {
	p := strings.ToLower(strings.TrimSpace(path))
	return strings.HasSuffix(p, ".cmd") || strings.HasSuffix(p, ".bat")
}
