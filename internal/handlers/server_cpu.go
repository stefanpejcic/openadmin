package handlers

import (
	"math"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
)

// swapped in tests
var cpuMaxFreqPath = "/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq"

type cpuThread struct {
	Socket int `json:"socket"`
	Core   int `json:"core"`
}

type cpuDetails struct {
	Model   string      `json:"model"`
	MHz     int         `json:"mhz"`
	Threads []cpuThread `json:"threads"` // in the order of core_N from /json/cpu
}

var cpuModelNoise = regexp.MustCompile(`\((?:R|TM|r|tm)\)|\s+@.*$|\b(?:CPU|Processor|\d+-Core)\b`)

// parseCPUInfo reads /proc/cpuinfo, sockets and cores are numbered from 0 in the order they show up
func parseCPUInfo(raw string) cpuDetails {
	out := cpuDetails{Threads: []cpuThread{}}
	virtual := strings.Contains(raw, " hypervisor")
	sockets, cores := map[string]int{}, map[string]int{}
	number := func(seen map[string]int, key string) int {
		if _, ok := seen[key]; !ok {
			seen[key] = len(seen)
		}
		return seen[key]
	}
	for _, block := range strings.Split(raw, "\n\n") {
		f := map[string]string{}
		for _, line := range strings.Split(block, "\n") {
			if k, v, ok := strings.Cut(line, ":"); ok {
				f[strings.TrimSpace(k)] = strings.TrimSpace(v)
			}
		}
		id, ok := f["processor"]
		if !ok {
			continue
		}
		if out.Model == "" {
			out.Model = strings.Join(strings.Fields(cpuModelNoise.ReplaceAllString(f["model name"], " ")), " ")
		}
		if mhz, err := strconv.ParseFloat(f["cpu MHz"], 64); err == nil && out.MHz == 0 {
			out.MHz = int(math.Round(mhz))
		}
		core := f["physical id"] + ":" + f["core id"]
		if f["core id"] == "" {
			core = "thread " + id
		}
		t := cpuThread{Core: number(cores, core)}
		// the sockets of a virtual server are made up
		if !virtual {
			t.Socket = number(sockets, f["physical id"])
		}
		out.Threads = append(out.Threads, t)
	}
	return out
}

// ServeCPUDetails handles GET /server/resource-usage/cpu
func (d *Dashboard) ServeCPUDetails(w http.ResponseWriter, r *http.Request) {
	raw, _ := os.ReadFile(cpuInfoPath)
	out := parseCPUInfo(string(raw))
	// what it can reach, the one in cpuinfo changes all the time on a dedicated server
	if b, err := os.ReadFile(cpuMaxFreqPath); err == nil {
		if khz, err := strconv.Atoi(strings.TrimSpace(string(b))); err == nil && khz > 0 {
			out.MHz = khz / 1000
		}
	}
	writeJSON(w, out)
}
