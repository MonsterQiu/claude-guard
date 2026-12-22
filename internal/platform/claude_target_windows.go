package platform

import (
	"io"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/windows"
)

// readWinScript returns the start of a wrapper script, which is all there is to one.
func readWinScript(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 64<<10))
	return string(data), err
}

// isWinProgram reports whether path is an executable, and not the text file npm leaves in its place
// if it may not run the package's install script.
func isWinProgram(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var magic [2]byte
	_, err = io.ReadFull(f, magic[:])
	return err == nil && string(magic[:]) == "MZ"
}

// finalWinPath returns path with links and junctions resolved, as in scoop's apps\claude-code\current
// or pnpm's node_modules. The kernel knows a running program by that path. It returns "" if path
// cannot be opened or is not on a local drive.
func finalWinPath(path string) string {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return ""
	}
	h, err := windows.CreateFile(name, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return ""
	}
	defer windows.CloseHandle(h)
	buf := make([]uint16, windows.MAX_LONG_PATH)
	n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
	if err != nil || n == 0 || int(n) >= len(buf) {
		return ""
	}
	clean, err := cleanWindowsPath(strings.TrimPrefix(windows.UTF16ToString(buf[:n]), `\\?\`))
	if err != nil {
		return ""
	}
	return clean
}

// ideExtensionDirs are where the editors keep their extensions, below the home directory.
var ideExtensionDirs = map[string]string{
	"VS Code":         ".vscode",
	"Code - Insiders": ".vscode-insiders",
	"Cursor":          ".cursor",
	"Windsurf":        ".windsurf",
	"Antigravity":     ".antigravity",
}

// ideClaudePaths finds the Claude programs that come with the extension of the editors Furci
// protects. In any other editor Claude has no proxy to go through, and is left alone.
func ideClaudePaths(wrapperPath string) []string {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	var out []string
	for _, ide := range DetectProtectedIDEs(wrapperPath) {
		if dir := ideExtensionDirs[ide]; dir != "" {
			found, _ := filepath.Glob(filepath.Join(home, dir, "extensions", "anthropic.claude-code-*", "resources", "native-binary", "claude.exe"))
			out = append(out, found...)
		}
	}
	return out
}
