package uiapp

import "golang.org/x/sys/windows"

// desktopDir is the folder of the files on the user's desktop. It is not always in their home:
// OneDrive moves it.
func desktopDir() (string, error) {
	return windows.KnownFolderPath(windows.FOLDERID_Desktop, 0)
}
