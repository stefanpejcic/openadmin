package handlers

import (
	"encoding/json"
	"log"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// DiskHealthPath is written by opencli sentinel, once an hour and only on dedicated servers
var DiskHealthPath = "/var/lib/openpanel/disk_health.json"

// swapped in tests
var (
	lsblkRun = func() ([]byte, error) {
		return exec.Command("lsblk", "-J", "-b", "-o", "NAME,TYPE,SIZE,ROTA,MOUNTPOINT").Output()
	}
	mountUsage = func(path string) (used, total int64) {
		var st syscall.Statfs_t
		if syscall.Statfs(path, &st) != nil {
			return 0, 0
		}
		return int64(st.Blocks-st.Bfree) * int64(st.Bsize), int64(st.Blocks) * int64(st.Bsize)
	}
)

// serverDisk is one physical disk, Used and Total are of the filesystems on it
type serverDisk struct {
	Name  string `json:"name"`
	Type  string `json:"type"` // SSD, HDD or NVMe, empty for a virtual one
	Size  int64  `json:"size"`
	Raid  string `json:"raid"`
	Root  bool   `json:"root"`
	Used  int64  `json:"used"`
	Total int64  `json:"total"`
}

type blockDevice struct {
	Name       string        `json:"name"`
	Type       string        `json:"type"`
	Size       json.Number   `json:"size"`
	Rota       any           `json:"rota"` // bool, or "1" before util-linux 2.33
	Mountpoint string        `json:"mountpoint"`
	Children   []blockDevice `json:"children"`
}

func (b blockDevice) walk(fn func(blockDevice)) {
	fn(b)
	for _, c := range b.Children {
		c.walk(fn)
	}
}

func parseServerDisks(raw []byte) ([]serverDisk, error) {
	var tree struct {
		Devices []blockDevice `json:"blockdevices"`
	}
	if err := json.Unmarshal(raw, &tree); err != nil {
		return nil, err
	}
	disks := []serverDisk{}
	for _, b := range tree.Devices {
		size, _ := b.Size.Int64()
		// a USB card reader without a card is a disk of 0 bytes
		if b.Type != "disk" || size == 0 || strings.HasPrefix(b.Name, "zram") || strings.HasPrefix(b.Name, "nbd") {
			continue
		}
		d := serverDisk{Name: b.Name, Size: size, Type: "SSD"}
		if b.Rota == true || b.Rota == "1" {
			d.Type = "HDD"
		}
		if strings.HasPrefix(b.Name, "nvme") {
			d.Type = "NVMe"
		}
		if strings.HasPrefix(b.Name, "vd") || strings.HasPrefix(b.Name, "xvd") {
			d.Type = ""
		}
		seen := map[string]bool{}
		b.walk(func(c blockDevice) {
			if strings.HasPrefix(c.Type, "raid") {
				d.Raid = c.Type
			}
			if !strings.HasPrefix(c.Mountpoint, "/") || seen[c.Mountpoint] {
				return
			}
			seen[c.Mountpoint] = true
			d.Root = d.Root || c.Mountpoint == "/"
			used, total := mountUsage(c.Mountpoint)
			d.Used, d.Total = d.Used+used, d.Total+total
		})
		disks = append(disks, d)
	}
	return disks, nil
}

// ServeDisks handles GET /server/resource-usage/disks, the disks of the server and what they say about their health
func (d *Dashboard) ServeDisks(w http.ResponseWriter, r *http.Request) {
	disks := []serverDisk{}
	raw, err := lsblkRun()
	if err == nil {
		disks, err = parseServerDisks(raw)
	}
	if err != nil {
		log.Printf("server disks: %v", err)
		disks = []serverDisk{}
	}
	writeJSON(w, map[string]any{"disks": disks, "health": readDiskHealth()})
}

// readDiskHealth is empty on a virtual server and when sentinel stopped checking
func readDiskHealth() map[string]any {
	var h struct {
		CheckedAt int64            `json:"checked_at"`
		Disks     []map[string]any `json:"disks"`
	}
	raw, err := os.ReadFile(DiskHealthPath)
	if err != nil || json.Unmarshal(raw, &h) != nil || time.Since(time.Unix(h.CheckedAt, 0)) > 24*time.Hour {
		return map[string]any{}
	}
	return map[string]any{"checked_at": time.Unix(h.CheckedAt, 0).Format("2006-01-02 15:04"), "disks": h.Disks}
}
