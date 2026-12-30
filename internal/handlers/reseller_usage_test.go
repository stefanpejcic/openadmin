package handlers

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"openadmin/internal/admindb"
)

func TestResellersSeeNoHardwareOrVersions(t *testing.T) {
	withScratchResourceUsageSnapshotFile(t, `{"ts":"2026-01-01 10:00:00","load":{"1m":"1.76","5m":"1.26","15m":"1.61"},"cpu_pct":14,"io_pct":4,"mem":{"total_mb":5931,"used_mb":3573,"pct":60},"swap":{"total_mb":1023,"used_mb":807,"pct":78},"disk_pct":88,"web_conn":1,"fail":0}`+"\n")
	origVersion := chromeSite.PanelVersion
	chromeSite.PanelVersion = "9.8.7"
	t.Cleanup(func() { chromeSite.PanelVersion = origVersion })

	get := func(srv *httptest.Server, client *http.Client, path string) (int, string) {
		resp, err := client.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	srv, client := dashboardTestServer(t, &Dashboard{}, "reseller")

	hidden := []string{"9.8.7", "total_mb", "used_mb", "web_conn", `"kernel"`, `"os"`, "package_updates", "running_processes", `"device"`, `"fstype"`, "core_0", `"used"`, `"free"`, `"available"`, "io_wait",
		"disk_device", "cpu_model", "ram_modules", "io-table-body", "network-table-body", "chart-conn", `id="view-grid"`}
	for path, want := range map[string]string{
		"/json/system":           `"uptime"`,
		"/json/cpu":              `"total"`,
		"/json/memory":           `"percent"`,
		"/json/load":             `"load5min"`,
		"/json/disk":             `"percent"`,
		"/server/resource-usage": `id="chart-cpu"`,
		"/server/resource-usage/history?view=grid":      `id="chart-disk"`,
		"/server/resource-usage/history?output=json":    `"disk_pct":88`,
		"/server/resource-usage/history/data?minutes=5": `"cpu_pct":14`,
	} {
		code, body := get(srv, client, path)
		if code != http.StatusOK || !strings.Contains(body, want) {
			t.Errorf("%s: got %d without %s: %s", path, code, want, truncate(body))
		}
		for _, h := range hidden {
			if strings.Contains(body, h) {
				t.Errorf("%s shows %s to a reseller", path, h)
			}
		}
	}
	for _, path := range []string{"/json/io", "/json/network", "/json/os-eol"} {
		if code, _ := get(srv, client, path); code != http.StatusForbidden {
			t.Errorf("%s: expected 403 for a reseller, got %d", path, code)
		}
	}

	srv, client = dashboardTestServer(t, &Dashboard{}, "admin")
	for path, want := range map[string]string{"/json/system": `"kernel"`, "/json/memory": `"available"`, "/server/resource-usage": "disk_device", "/server/resource-usage/history?view=grid": `id="view-grid"`} {
		if _, body := get(srv, client, path); !strings.Contains(body, want) {
			t.Errorf("%s: an administrator should still get %s", path, want)
		}
	}
}

func TestResellerTokensGetNoHardwareOrVersions(t *testing.T) {
	s := &APISystem{}
	for name, u := range map[string]*admindb.User{"reseller": {Username: "res1", Role: "reseller"}, "deleted user": nil} {
		for path, h := range map[string]http.HandlerFunc{"/api/system": s.ServeSystemInfo, "/api/usage/cpu": s.ServeCPUUsage, "/api/usage/memory": s.ServeMemoryUsage, "/api/usage/server": s.ServeDiskUsage} {
			w := httptest.NewRecorder()
			h(w, withAPIUser(httptest.NewRequest(http.MethodGet, path, nil), u))
			for _, hidden := range []string{"kernel", "openpanel_version", `"cpu"`, "core_", `"used"`, "device", "fstype", "package_updates"} {
				if w.Code != http.StatusOK || strings.Contains(w.Body.String(), hidden) {
					t.Errorf("%s as %s: %d %s", path, name, w.Code, truncate(w.Body.String()))
				}
			}
		}
	}
}
