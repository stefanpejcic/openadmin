// Package safefile writes settings files so that a full disk doesn't leave them empty or cut off
package safefile

import (
	"io"
	"os"
)

type file interface {
	io.Reader
	io.WriterAt
	Truncate(size int64) error
}

// Write is os.WriteFile that puts the old content back when the new one doesn't fit. The file stays the same inode, some are mounted into containers
func Write(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, perm)
	if err != nil {
		return err
	}
	err = overwrite(f, data)
	if e := f.Close(); err == nil {
		err = e
	}
	return err
}

// overwrite goes over the old bytes and cuts the rest off after, their blocks stay taken so the old content always fits back
func overwrite(f file, data []byte) error {
	old, err := io.ReadAll(f)
	if err != nil {
		return err
	}
	if _, err = f.WriteAt(data, 0); err == nil {
		err = f.Truncate(int64(len(data)))
	}
	if err != nil {
		f.WriteAt(old, 0)
		f.Truncate(int64(len(old)))
	}
	return err
}
