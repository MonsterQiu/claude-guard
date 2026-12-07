package core

import (
	"os"
	"path/filepath"
	"sync"
	"time"
)

var (
	renameHookMu           sync.RWMutex
	renameOSFunc           = os.Rename
	renameTransientCheckFn = isTransientRenameError
	renameBackoffDelays    = []time.Duration{
		25 * time.Millisecond,
		50 * time.Millisecond,
		75 * time.Millisecond,
		100 * time.Millisecond,
		150 * time.Millisecond,
		200 * time.Millisecond,
		250 * time.Millisecond,
		300 * time.Millisecond,
		350 * time.Millisecond,
	}
)

// renameWithRetry renames oldpath to newpath, retrying up to 10 attempts (~1.5s total)
// on Windows transient sharing/access lock errors (e.g. Windows Defender Real-Time Protection).
// On non-Windows platforms, isTransientRenameError always returns false so it runs once immediately.
func renameWithRetry(oldpath, newpath string) error {
	renameHookMu.RLock()
	renameFn := renameOSFunc
	isTransient := renameTransientCheckFn
	delays := renameBackoffDelays
	renameHookMu.RUnlock()

	err := renameFn(oldpath, newpath)
	if err == nil || !isTransient(err) {
		return err
	}
	for _, d := range delays {
		time.Sleep(d)
		err = renameFn(oldpath, newpath)
		if err == nil || !isTransient(err) {
			return err
		}
	}
	return err
}

// WriteFileAtomic writes data to a unique temp file in filepath.Dir(path), applies perm,
// closes it, and renames it into path via renameWithRetry. Concurrent writers never collide
// on a fixed ".tmp" filename, and failed writes always remove their temporary file.
func WriteFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".furci-tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if perm != 0 {
		if err := os.Chmod(tmpPath, perm); err != nil {
			return err
		}
	}
	if err := renameWithRetry(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
