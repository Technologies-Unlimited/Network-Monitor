//go:build !windows

package models

import "os"

// createPrivateFile creates a file that only this user can read.
func createPrivateFile(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
}
