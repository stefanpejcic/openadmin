package handlers

import (
	"encoding/json"
	"math"
	"net/http"

	"openadmin/internal/auth"
)

// resellers see how busy the server is but not what's in it, no hardware, sizes, devices or versions

func isResellerSession(r *http.Request) bool {
	u := auth.CurrentUser(r)
	return u != nil && u.Role == "reseller"
}

// a token whose user was deleted counts as a reseller's
func isResellerToken(r *http.Request) bool {
	u := APIUserFromContext(r)
	return u == nil || u.Role == "reseller"
}

// one total, the cores would tell how many there are
func resellerCPU(cores map[string]float64) map[string]float64 {
	sum := 0.0
	for _, v := range cores {
		sum += v
	}
	return map[string]float64{"total": math.Round(sum/float64(max(len(cores), 1))*10) / 10}
}

func resellerMemory(mem map[string]interface{}) map[string]interface{} {
	ram, _ := mem["ram_info"].(map[string]interface{})
	out := map[string]interface{}{"ram_info": map[string]interface{}{"percent": ram["percent"]}}
	for _, key := range []string{"human_readable", "human_readable_info"} {
		text, ok := mem[key].(map[string]interface{})
		if !ok {
			continue
		}
		if inner, ok := text["ram"].(map[string]interface{}); ok {
			out[key] = map[string]interface{}{"ram": map[string]interface{}{"percent": inner["percent"]}}
		} else {
			out[key] = map[string]interface{}{"percent": text["percent"]}
		}
	}
	return out
}

func resellerDisk(disks []map[string]interface{}) []map[string]interface{} {
	for _, d := range disks {
		if d["mountpoint"] == "/" {
			return []map[string]interface{}{{"mountpoint": "/", "percent": d["percent"]}}
		}
	}
	return []map[string]interface{}{}
}

func resellerLoad(load map[string]float64) map[string]float64 {
	return map[string]float64{"load1min": load["load1min"], "load5min": load["load5min"], "load15min": load["load15min"]}
}

type resellerSystemInfo struct {
	Hostname string `json:"hostname"`
	Time     string `json:"time"`
	Uptime   string `json:"uptime"`
}

func (s systemInfo) forReseller() resellerSystemInfo {
	return resellerSystemInfo{Hostname: s.Hostname, Time: s.Time, Uptime: s.Uptime}
}

type resellerSnapshot struct {
	TS     string            `json:"ts"`
	Load   map[string]string `json:"load"`
	CPUPct float64           `json:"cpu_pct"`
	Mem    struct {
		Pct float64 `json:"pct"`
	} `json:"mem"`
	DiskPct float64 `json:"disk_pct"`
}

// usageSnapshotsFor is loadResourceUsageSnapshots with only the percents for a reseller
func usageSnapshotsFor(r *http.Request, minutes int) []json.RawMessage {
	rows := loadResourceUsageSnapshots(minutes)
	if !isResellerSession(r) {
		return rows
	}
	out := make([]json.RawMessage, 0, len(rows))
	for _, row := range rows {
		var s resellerSnapshot
		if json.Unmarshal(row, &s) != nil {
			continue
		}
		if raw, err := json.Marshal(s); err == nil {
			out = append(out, raw)
		}
	}
	return out
}
