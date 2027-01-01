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

// diskFolderList are the folders worth measuring on a server, the biggest ones are shown
var diskFolderList = []string{"/home", "/root", "/usr", "/opt", "/srv", "/backup", "/backups", "/var/lib", "/var/log", "/var/cache"}

type diskFolder struct {
	Path  string `json:"path"`
	Bytes int64  `json:"bytes"`
}

type diskFolders struct {
	MeasuredAt time.Time    `json:"measured_at"`
	Folders    []diskFolder `json:"folders"`
	// Images is nil when podman didn't answer
	Images *unusedImages `json:"images,omitempty"`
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

func (d *Dashboard) measureDiskFolders() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Hour)
	defer cancel()
	m := diskFolders{Folders: []diskFolder{}}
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
		m.Folders = append(m.Folders, diskFolder{path, n})
	}
	sort.SliceStable(m.Folders, func(i, j int) bool { return m.Folders[i].Bytes > m.Folders[j].Bytes })
	m.Images = d.measureUnusedImages(ctx)
	m.MeasuredAt = time.Now()
	raw, err := json.Marshal(m)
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

// startDiskMeasure measures in the background, false when it's already running
func (d *Dashboard) startDiskMeasure() bool {
	if !diskFoldersRunning.CompareAndSwap(false, true) {
		return false
	}
	go func() {
		defer diskFoldersRunning.Store(false)
		d.measureDiskFolders()
	}()
	return true
}

// HandleDiskMeasure handles POST /server/resource-usage/folders, the only way to start a measurement since it reads the whole disk
func (d *Dashboard) HandleDiskMeasure(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{"started": d.startDiskMeasure(), "measuring": true})
}

// ServeDiskFolders handles GET /server/resource-usage/folders, the sizes of the last measurement
func (d *Dashboard) ServeDiskFolders(w http.ResponseWriter, r *http.Request) {
	last := readDiskFolders()
	if last.Folders == nil {
		last.Folders = []diskFolder{}
	}
	writeJSON(w, map[string]any{"folders": last.Folders, "measured_at": last.when(), "measuring": diskFoldersRunning.Load()})
}

func (m diskFolders) when() string {
	if m.MeasuredAt.IsZero() {
		return ""
	}
	return m.MeasuredAt.Local().Format("2006-01-02 15:04")
}
