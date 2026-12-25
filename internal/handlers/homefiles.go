package handlers

import (
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// The account owns its home and can swap any file or folder in it for a link, so root opens them only through the home.

// openHome returns a handle on the home a path is in and the path relative to it, base is where the homes are
func openHome(path string) (*os.Root, string, error) {
	path = filepath.Clean(path)
	home, rel := filepath.Dir(path), filepath.Base(path)
	for _, base := range []string{"/home", containerHomeBase, VHostHomeDir, UserHomeDir, userExportHomeRoot, sslCustomDataHomeRoot, backupHomeDir, WebsitesGitHome, UserHomeBase} {
		if rest, ok := strings.CutPrefix(path, strings.TrimSuffix(base, "/")+"/"); ok && base != "" {
			if name, in, ok := strings.Cut(rest, "/"); ok {
				home, rel = filepath.Join(base, name), in
				break
			}
		}
	}
	root, err := os.OpenRoot(home)
	if err != nil {
		return nil, "", err
	}
	dir := filepath.Dir(rel)
	if dir == "." {
		return root, rel, nil
	}
	defer func() { _ = root.Close() }()
	sub, err := root.OpenRoot(dir)
	if err == nil {
		return sub, filepath.Base(rel), nil
	}
	// the administrator may keep docker-data on another disk, only a link root made may lead out of the home
	p := home
	for _, part := range strings.Split(dir, "/") {
		p = filepath.Join(p, part)
		st, lerr := os.Lstat(p)
		if lerr != nil {
			return nil, "", lerr
		}
		if sys, ok := st.Sys().(*syscall.Stat_t); st.Mode()&fs.ModeSymlink != 0 && (!ok || sys.Uid != 0) {
			return nil, "", err
		}
	}
	sub, err = os.OpenRoot(p)
	return sub, filepath.Base(rel), err
}

// readUnder reads a regular file without leaving dir
func readUnder(dir, rel string) ([]byte, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	f, err := openHomeFile(root, rel, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(f)
}

// openHomeDir is openHome for a folder
func openHomeDir(dir string) (*os.Root, error) {
	root, _, err := openHome(filepath.Join(dir, "x"))
	return root, err
}

func readHomeFile(path string) ([]byte, error) {
	root, name, err := openHome(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	f, err := openHomeFile(root, name, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(f)
}

// openHomeFile refuses links and doesn't wait on a fifo
func openHomeFile(root *os.Root, name string, flag int) (*os.File, error) {
	f, err := root.OpenFile(name, flag|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0o644)
	if err != nil {
		return nil, err
	}
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		return nil, errNotRegularFile
	}
	return f, nil
}

// writeHomeFile overwrites in place, single files are mounted in containers. A new one gets the owner of its folder.
func writeHomeFile(path string, data []byte) error { return writeHome(path, data, true) }

// writeAdminFile is for a file in the home the account shouldn't edit, it stays root's
func writeAdminFile(path string, data []byte) error { return writeHome(path, data, false) }

func writeHome(path string, data []byte, give bool) error {
	root, name, err := openHome(path)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	_, statErr := root.Lstat(name)
	f, err := openHomeFile(root, name, os.O_WRONLY|os.O_CREATE)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if !give {
		_ = f.Chown(0, 0)
	} else if os.IsNotExist(statErr) {
		if st, err := root.Stat("."); err == nil {
			if sys, ok := st.Sys().(*syscall.Stat_t); ok {
				_ = f.Chown(int(sys.Uid), int(sys.Gid))
			}
		}
	}
	if err := f.Truncate(0); err != nil {
		return err
	}
	_, err = f.Write(data)
	return err
}
