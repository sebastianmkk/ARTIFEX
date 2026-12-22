package server

import (
	"os"

	"github.com/sebastian93921/artifex/locale"
)

var removeTaskArchiveFile = func(f *taskArchiveFS, path string) error {
	return f.Remove(path)
}

func removeTaskArchivePackageConfirmed(f *taskArchiveFS, path string) error {
	if err := removeTaskArchiveFile(f, path); err != nil && !os.IsNotExist(err) {
		return err
	}
	if _, err := f.Lstat(path); err == nil {
		return locale.NewError("archive package is still present after removal")
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}
