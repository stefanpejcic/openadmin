package cluster

// Update downloads from the master: opencli update on a slave asks the master for the opencli and
// OpenAdmin releases, the configuration archive and the version scripts before going to GitHub.
// The master downloads each file once and keeps it for a few minutes, only the URLs below are allowed.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// FileCacheDir holds the files the master downloaded for its slaves
var FileCacheDir = "/var/cache/openadmin/files"

// a "latest" link, the configuration archive and the update scripts change any time, the master keeps them
// only for a minute so slaves updating together share one download; a versioned release never changes
var (
	fileCacheTTL          = time.Minute
	versionedFileCacheTTL = time.Hour
	versionedFileRe       = regexp.MustCompile(`/releases/download/\d+\.\d+\.\d+/`)
)

var allowedFilePrefixes = []string{
	"https://github.com/stefanpejcic/opencli/releases/",
	"https://github.com/stefanpejcic/openadmin/releases/",
	"https://github.com/stefanpejcic/openpanel-configuration/archive/",
	"https://raw.githubusercontent.com/stefanpejcic/OpenPanel/refs/heads/main/UPDATES/",
}

// ErrFileNotFound: the file doesn't exist upstream, like the update script of a version that has none
var ErrFileNotFound = errors.New("not found")

func allowedFileURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.RawQuery != "" || u.Fragment != "" || strings.Contains(u.Path, "..") || len(raw) > 512 {
		return false
	}
	for _, p := range allowedFilePrefixes {
		if strings.HasPrefix(raw, p) {
			return true
		}
	}
	return false
}

// fileDownload fetches url into dest, swapped in tests
var fileDownload = func(raw, dest string) error {
	c := &http.Client{Timeout: 30 * time.Minute}
	resp, err := c.Get(raw)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return ErrFileNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %s", raw, resp.Status)
	}
	f, err := os.Create(dest)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, resp.Body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// cachedFile is the master's copy of url, downloaded when it has none from the last few minutes
func cachedFile(raw string) (string, error) {
	sum := sha256.Sum256([]byte(raw))
	key := "f" + hex.EncodeToString(sum[:16])
	path := filepath.Join(FileCacheDir, key)
	l := imageLock(key)
	l.Lock()
	defer l.Unlock()
	ttl := fileCacheTTL
	if versionedFileRe.MatchString(raw) {
		ttl = versionedFileCacheTTL
	}
	if st, err := os.Stat(path); err == nil && time.Since(st.ModTime()) < ttl {
		return path, nil
	}
	if err := os.MkdirAll(FileCacheDir, 0o700); err != nil {
		return "", err
	}
	tmp := path + ".part"
	if err := fileDownload(raw, tmp); err != nil {
		os.Remove(tmp)
		return "", err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return "", err
	}
	go pruneFileCache()
	return path, nil
}

func pruneFileCache() {
	entries, _ := os.ReadDir(FileCacheDir)
	for _, e := range entries {
		if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > time.Hour {
			os.Remove(filepath.Join(FileCacheDir, e.Name()))
		}
	}
}

// handleFile: GET /_cluster/file?url=<one of the allowed downloads>
func (m *Manager) handleFile(w http.ResponseWriter, r *http.Request) {
	if _, ok := m.slaveFromRequest(w, r); !ok {
		return
	}
	raw := r.URL.Query().Get("url")
	if !allowedFileURL(raw) {
		http.Error(w, "this file can't be fetched through the master", http.StatusBadRequest)
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(time.Hour))
	path, err := cachedFile(raw)
	if errors.Is(err, ErrFileNotFound) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	http.ServeFile(w, r, path)
}

// FileFromMaster downloads url through the master into dest, run on a slave; with dest "" it only checks the file exists
func FileFromMaster(raw, dest string) error {
	if !allowedFileURL(raw) {
		return errors.New("this file can't be fetched through the master")
	}
	resp, err := cliManager().slaveGet("/_cluster/file?url="+url.QueryEscape(raw), time.Hour)
	if err != nil {
		if strings.HasSuffix(err.Error(), "master answered: not found") {
			return ErrFileNotFound
		}
		return err
	}
	defer resp.Body.Close()
	if dest == "" {
		return nil
	}
	tmp := dest + ".part"
	f, err := os.Create(tmp)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, resp.Body)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && resp.ContentLength >= 0 {
		if st, serr := os.Stat(tmp); serr != nil || st.Size() != resp.ContentLength {
			err = errors.New("download from the master was cut off")
		}
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, dest)
}
