package handlers

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"openadmin/internal/paneldb"
	"openadmin/internal/podman"
)

// APISystem holds the /api/docker/info, /api/ips, /api/system and /api/usage handlers
type APISystem struct {
	MySQL *sql.DB
}

// runs podman info --format json, swapped in tests
var apiDockerInfoRun = func() ([]byte, error) {
	cmd, err := podman.Command("default", "info", "--format", "json")
	if err != nil {
		return nil, err
	}
	return cmd.Output()
}

// ServeDockerInfo handles GET /api/docker/info.
func (s *APISystem) ServeDockerInfo(w http.ResponseWriter, r *http.Request) {
	out, err := apiDockerInfoRun()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	var data interface{}
	if err := json.Unmarshal(out, &data); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, data)
}

// where each user's ip.json lives, separate from AutologinTokenBaseDir since they can be configured apart
var apiIPFileBaseDir = "/etc/openpanel/openpanel/core/users"

// every user's dedicated IP from their ip.json, missing or broken files are skipped
func (s *APISystem) ServeIPs(w http.ResponseWriter, r *http.Request) {
	users, err := paneldb.GetAllUsers(s.MySQL, "")
	if err != nil {
		// a broken user table should crash here, not come back as an empty list
		panic(err)
	}

	usersIPs := map[string]interface{}{}
	for _, u := range users {
		username, _ := u["username"].(string)
		if username == "" {
			continue
		}
		raw, err := os.ReadFile(apiIPFileBaseDir + "/" + username + "/ip.json")
		if err != nil {
			continue
		}
		var data map[string]interface{}
		if json.Unmarshal(raw, &data) != nil {
			continue
		}
		usersIPs[username] = data["ip"]
	}

	writeJSON(w, usersIPs)
}

// same fields as Dashboard.ServeSystemInfo built by hand here, both use osPrettyName, cpuModelName and packageUpdatesCount
func (s *APISystem) ServeSystemInfo(w http.ResponseWriter, r *http.Request) {
	info := systemInfo{
		CPU: "Unavailable", Uptime: "Unavailable", RunningProcesses: "Unavailable",
		OS: osPrettyName(), Time: time.Now().Format("2006-01-02 15:04:05"),
		OpenpanelVersion: chromeSite.PanelVersion, PackageUpdates: packageUpdatesCache.get(packageUpdatesCount),
	}

	if hostname, err := os.Hostname(); err == nil {
		info.Hostname = hostname
	}
	if release, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		info.Kernel = strings.TrimSpace(string(release))
	}
	info.CPU = cpuModelCache.get(cpuModelName)
	if uptime, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(uptime))
		if len(fields) > 0 {
			if secs, err := strconv.ParseFloat(fields[0], 64); err == nil {
				info.Uptime = strconv.Itoa(int(secs))
			}
		}
	}
	info.RunningProcesses = processCount()

	if isResellerToken(r) {
		writeJSON(w, info.forReseller())
		return
	}
	writeJSON(w, info)
}

// 1 second per-core sample, same as the dashboard's /json/cpu
func (s *APISystem) ServeCPUUsage(w http.ResponseWriter, r *http.Request) {
	if isResellerToken(r) {
		writeJSON(w, resellerCPU(cpuUsageSnapshot()))
		return
	}
	writeJSON(w, cpuUsageSnapshot())
}

// same numbers as the dashboard's /json/memory but only total and used keys, no swap
func (s *APISystem) ServeMemoryUsage(w http.ResponseWriter, r *http.Request) {
	mem := readMemInfo()
	total := mem["MemTotal"]
	available := mem["MemAvailable"]
	used := uint64(0)
	if total > available {
		used = total - available
	}
	percent := 0.0
	if total > 0 {
		percent = math.Round(float64(used)/float64(total)*1000) / 10
	}

	usage := map[string]interface{}{
		"ram_info": map[string]interface{}{
			"total": total, "available": available, "used": used, "percent": percent,
		},
		"human_readable_info": map[string]interface{}{
			"total":     humanReadableGB(total),
			"available": humanReadableGB(available),
			"used":      humanReadableGB(used),
			"percent":   fmt.Sprintf("%v%%", percent),
		},
	}
	if isResellerToken(r) {
		usage = resellerMemory(usage)
	}
	writeJSON(w, usage)
}

// every mounted filesystem minus pseudo fs and /snap, same math as /json/disk but without its /boot and /etc/bind skips
func (s *APISystem) ServeDiskUsage(w http.ResponseWriter, r *http.Request) {
	if isResellerToken(r) {
		writeJSON(w, resellerDisk(apiDiskPartitionsUsage()))
		return
	}
	writeJSON(w, apiDiskPartitionsUsage())
}

func apiDiskPartitionsUsage() []map[string]interface{} {
	raw, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return []map[string]interface{}{}
	}

	type mount struct{ device, mountpoint, fstype string }
	var mounts []mount
	seen := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		device, mountpoint, fstype := fields[0], fields[1], fields[2]
		if seen[mountpoint] || strings.HasPrefix(mountpoint, "/snap") || strings.HasPrefix(mountpoint, "/var/lib/containers/storage") {
			continue
		}
		if diskUsagePseudoFstypes[fstype] {
			continue
		}
		seen[mountpoint] = true
		mounts = append(mounts, mount{device, mountpoint, fstype})
	}

	out := make([]map[string]interface{}, 0, len(mounts))
	for _, m := range mounts {
		var st syscall.Statfs_t
		if err := syscall.Statfs(m.mountpoint, &st); err != nil {
			continue
		}
		bsize := uint64(st.Bsize)
		total := st.Blocks * bsize
		bavail := st.Bavail * bsize
		bfree := st.Bfree * bsize
		used := uint64(0)
		if total > bfree {
			used = total - bfree
		}
		percent := 0.0
		if used+bavail > 0 {
			percent = math.Round(float64(used)/float64(used+bavail)*1000) / 10
		}
		out = append(out, map[string]interface{}{
			"device": m.device, "mountpoint": m.mountpoint, "fstype": m.fstype,
			"total": total, "used": used, "free": bavail, "percent": percent,
		})
	}
	return out
}
