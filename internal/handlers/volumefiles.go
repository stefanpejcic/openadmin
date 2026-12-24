package handlers

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
)

// containers write to these volumes, so a symlink there must not lead root outside of them
var errNotRegularFile = errors.New("not a regular file")

// readVolumeFile is os.ReadFile that stays inside the file's own folder
func readVolumeFile(path string) ([]byte, error) {
	root, err := os.OpenRoot(filepath.Dir(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	return readRootFile(root, filepath.Base(path))
}

func readRootFile(root *os.Root, name string) ([]byte, error) {
	f, _, err := openRootFile(root, name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(f)
}

// openRootFile checks the type first, opening a fifo would hang the request
func openRootFile(root *os.Root, name string) (*os.File, fs.FileInfo, error) {
	info, err := root.Stat(name)
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, nil, errNotRegularFile
	}
	f, err := root.Open(name)
	if err != nil {
		return nil, nil, err
	}
	return f, info, nil
}

func writeRootFile(root *os.Root, name string, data []byte) error {
	if info, err := root.Stat(name); err == nil && !info.Mode().IsRegular() {
		return errNotRegularFile
	}
	return root.WriteFile(name, data, 0o644)
}
