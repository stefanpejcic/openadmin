package handlers

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// DiskFoldersPath keeps the last measured sizes, so opening the page doesn't scan the disk
var DiskFoldersPath = "/var/lib/openpanel/disk_folders.json"

const diskFoldersMaxAge = 24 * time.Hour

// diskFolderList are the folders worth measuring on a server, the biggest ones are shown
var diskFolderList = []string{"/home", "/root", "/usr", "/opt", "/srv", "/backup", "/backups", "/var/lib", "/var/log", "/var/cache"}

type diskFolder struct {
	Path  string `json:"path"`
	Bytes int64  `json:"bytes"`
}

type diskFolders struct {
	MeasuredAt time.Time    `json:"measured_at"`
	Folders    []diskFolder `json:"folders"`
}

var diskFoldersRunning atomic.Bool

// swapped in tests
var diskFolderSizeRun = func(ctx context.Context, path string) (int64, error) {
	name, args := lowPrio(true, "du", "-sx", "-B1", path)
	out, err := exec.CommandContext(ctx, name, args...).Output()
	// du also fails when a file disappears while it counts, the total is still good
	fields := strings.Fields(string(out))
	if len(fields) == 0 {
		return 0, err
	}
	return strconv.ParseInt(fields[0], 10, 64)
}

func readDiskFolders() diskFolders {
	var d diskFolders
	raw, err := os.ReadFile(DiskFoldersPath)
	if err != nil {
		return d
	}
	if err := json.Unmarshal(raw, &d); err != nil {
		log.Printf("disk folders: %v", err)
	}
	return d
}

// onRootDisk is false for a folder that is a link, missing or on another disk, those don't take space on /
func onRootDisk(path string) bool {
	var root, st syscall.Stat_t
	if syscall.Lstat("/", &root) != nil || syscall.Lstat(path, &st) != nil {
		return false
	}
	return st.Mode&syscall.S_IFMT == syscall.S_IFDIR && st.Dev == root.Dev
}

func measureDiskFolders() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	d := diskFolders{Folders: []diskFolder{}}
	for _, path := range diskFolderList {
		if !onRootDisk(path) {
			continue
		}
		n, err := diskFolderSizeRun(ctx, path)
		if err != nil {
			log.Printf("disk folders: %s: %v", path, err)
			if ctx.Err() != nil {
				return
			}
			continue
		}
		d.Folders = append(d.Folders, diskFolder{path, n})
	}
	sort.SliceStable(d.Folders, func(i, j int) bool { return d.Folders[i].Bytes > d.Folders[j].Bytes })
	d.MeasuredAt = time.Now()
	raw, err := json.Marshal(d)
	if err == nil {
		err = os.MkdirAll(filepath.Dir(DiskFoldersPath), 0o755)
	}
	if err == nil {
		err = os.WriteFile(DiskFoldersPath, raw, 0o600)
	}
	if err != nil {
		log.Printf("disk folders: %v", err)
	}
}

// ServeDiskFolders handles GET /server/resource-usage/folders, sizes older than a day are measured again in the background
func (d *Dashboard) ServeDiskFolders(w http.ResponseWriter, r *http.Request) {
	last := readDiskFolders()
	if time.Since(last.MeasuredAt) > diskFoldersMaxAge && diskFoldersRunning.CompareAndSwap(false, true) {
		go func() {
			defer diskFoldersRunning.Store(false)
			measureDiskFolders()
		}()
	}
	measured := ""
	if !last.MeasuredAt.IsZero() {
		measured = last.MeasuredAt.Format("2006-01-02 15:04")
	}
	if last.Folders == nil {
		last.Folders = []diskFolder{}
	}
	writeJSON(w, map[string]any{"folders": last.Folders, "measured_at": measured, "measuring": diskFoldersRunning.Load()})
}
