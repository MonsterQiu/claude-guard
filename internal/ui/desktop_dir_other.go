//go:build !windows

package uiapp

import "github.com/egoist/mygo"

// desktopDir is the folder of the files on the user's desktop.
func desktopDir() (string, error) {
	return mygo.App.Path(mygo.PathDesktop)
}
