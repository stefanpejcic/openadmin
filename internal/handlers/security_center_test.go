package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openadmin/internal/admindb"
	"openadmin/internal/auth"
)

const securityCenterTestJSON = `{"checked_at":"2026-12-04T12:00:00Z","took_ms":19000,"layers":[
{"id":"firewall","state":"on","facts":{"deny_count":200,"running":true}},
{"id":"brute_force","state":"on","memory_mb":6,"facts":{"blocks_24h":37,"blocks_total":348,"ssh_tries":5,"ftp_tries":10,"mail_tries":5}},
{"id":"crowdsec","state":"on","memory_mb":38,"facts":{"agent":true,"bouncer":true,"community_ips":15231,"alerts_24h":22,"top_ip":"203.0.113.5","top_ip_alerts":5}},
{"id":"blocklists","state":"off","facts":{"enabled":[]}},
{"id":"waf","state":"partial","memory_mb":110,"facts":{"domains":36,"domains_on":33,"domains_off":["a.example.com","b.example.com","c.example.com"],"blocked_24h":51,"module":true,"image":true}},
{"id":"realtime_scan","state":"off","facts":{"scanner":"imunify"}},
{"id":"clamav","state":"on","memory_mb":3,"facts":{"container":"running"}},
{"id":"os_updates","state":"warn","facts":{"security_updates":212,"reboot_needed":false}},
{"id":"ssh","state":"warn","facts":{"port":22,"root_login":"yes","password_login":true}},
{"id":"kernel_patch","state":"missing","facts":{}},
{"id":"something_new","state":"on","facts":{}}]}`

func testSecReport(t *testing.T) *secReport {
	t.Helper()
	var rep secReport
	if err := json.Unmarshal([]byte(securityCenterTestJSON), &rep); err != nil {
		t.Fatal(err)
	}
	return &rep
}

func findRow(rows []SecRow, id string) *SecRow {
	for i := range rows {
		if rows[i].ID == id {
			return &rows[i]
		}
	}
	return nil
}

func TestSecurityRowsTextFromFacts(t *testing.T) {
	rows := securityRows(testSecReport(t), 0, 7)
	checks := map[string]string{
		"firewall":    "200 IPs are on the deny list",
		"waf":         "3 of 36 domains are not protected.",
		"ssh":         "Root can log in with a password. Port 22.",
		"os_updates":  "212 security updates are waiting.",
		"admin_2fa":   "None of the 7 admins has it set up.",
		"blocklists":  "No list is turned on.",
		"brute_force": "Blocks after 5 failed SSH logins",
	}
	for id, want := range checks {
		r := findRow(rows, id)
		if r == nil || !strings.Contains(r.Now, want) {
			t.Errorf("%s: want %q in Now, got %+v", id, want, r)
		}
	}
	if r := findRow(rows, "brute_force"); r == nil || !strings.HasPrefix(r.Act, "37 IPs blocked in the last 24 hours") {
		t.Errorf("brute_force activity: %+v", r)
	}
	if r := findRow(rows, "waf"); r == nil || !r.Primary || r.Link != "/security/waf/domains" || r.Act != "Not protected: a.example.com, b.example.com, c.example.com. 51 requests blocked in the last 24 hours." {
		t.Errorf("waf row: %+v", r)
	}
	// memory measured on the server fills the cost when the row has no fixed text
	if r := findRow(rows, "brute_force"); r == nil || r.CostShort != "6 MB memory" {
		t.Errorf("brute_force cost: %+v", r)
	}
	// a low-cost row moves up when the server measures a lot of memory for it
	rep := testSecReport(t)
	for i := range rep.Layers {
		if rep.Layers[i].ID == "brute_force" {
			rep.Layers[i].MemoryMB = 475
		}
	}
	if r := findRow(securityRows(rep, 0, 7), "brute_force"); r == nil || r.Impact != "medium" || r.CostShort != "475 MB memory" {
		t.Errorf("brute_force with 475 MB: %+v", r)
	}
	// layers the page doesn't know yet are left out instead of showing a blank row
	for _, id := range []string{"something_new", "crowdsec", "kernel_patch"} {
		if findRow(rows, id) != nil {
			t.Errorf("%s has no row on the page, it should be left out", id)
		}
	}
}

func TestMalwareScannerIsOneRow(t *testing.T) {
	layers := func(imu, clam, repair string) *secReport {
		return &secReport{Layers: []secLayer{
			{ID: "imunify_scan", State: imu, MemoryMB: 40, Facts: map[string]any{"interval": "month", "last_scan": "2026-12-01", "last_scan_files": 2394.0, "last_scan_malicious": 0.0}},
			{ID: "clamav", State: clam, MemoryMB: 900, Facts: map[string]any{"container": "exited"}},
			{ID: "auto_repair", State: repair, Facts: map[string]any{"license": "imunifyAVPlus"}},
		}}
	}
	// one working scanner is enough, a missing ClamAV is not a problem
	rows := securityRows(layers("on", "missing", "off"), 0, 0)
	r := findRow(rows, "malware_scan")
	if r == nil || r.State != "on" || r.Tool != "ImunifyAV" || r.Primary || r.MemoryMB != 40 ||
		r.Act != "Last scan 2026-12-01: 2,394 files checked, 0 infected files found. Infected files are only reported. Repairing them needs a paid ImunifyAV+ license." {
		t.Fatalf("imunify only: %+v", r)
	}
	for _, id := range []string{"imunify_scan", "clamav", "auto_repair"} {
		if findRow(rows, id) != nil {
			t.Errorf("%s should be part of the Malware scanner row", id)
		}
	}
	if r := findRow(securityRows(layers("on", "on", "on"), 0, 0), "malware_scan"); r == nil || r.State != "on" || r.Tool != "ImunifyAV + ClamAV" || r.MemoryMB != 940 || r.Impact != "high" || !strings.Contains(r.Act, "repaired in place (imunifyAVPlus license)") {
		t.Fatalf("both: %+v", r)
	}
	if r := findRow(securityRows(layers("missing", "on", "missing"), 0, 0), "malware_scan"); r == nil || r.State != "on" || r.Tool != "ClamAV" || r.Link != "/settings/modules" || r.Act != "" {
		t.Fatalf("clamav only: %+v", r)
	}
	if r := findRow(securityRows(layers("off", "off", "off"), 0, 0), "malware_scan"); r == nil || r.State != "off" || !r.Primary || !strings.Contains(r.Now, "no scan schedule") || !strings.Contains(r.Now, "container is exited") {
		t.Fatalf("both off: %+v", r)
	}
	if r := findRow(securityRows(layers("missing", "missing", "missing"), 0, 0), "malware_scan"); r == nil || r.State != "missing" || r.Now != "No malware scanner is installed." || r.Action != "Install" {
		t.Fatalf("none: %+v", r)
	}
	if r := findRow(securityRows(layers("unknown", "missing", "unknown"), 0, 0), "malware_scan"); r == nil || r.State != "unknown" {
		t.Fatalf("no answer: %+v", r)
	}
}

func TestSecurityRowsAdmin2FAStates(t *testing.T) {
	rep := &secReport{}
	if r := findRow(securityRows(rep, 2, 3), "admin_2fa"); r == nil || r.State != "partial" || r.Now != "2 of 3 admins use it." {
		t.Fatalf("partial: %+v", r)
	}
	if r := findRow(securityRows(rep, 3, 3), "admin_2fa"); r == nil || r.State != "on" || r.Primary {
		t.Fatalf("all on: %+v", r)
	}
	if findRow(securityRows(rep, 0, 0), "admin_2fa") != nil {
		t.Fatal("no admins, no row")
	}
}

func TestSecurityStagesKeepPageOrder(t *testing.T) {
	st := securityStages(securityRows(testSecReport(t), 0, 1))
	var keys []string
	for _, s := range st {
		keys = append(keys, s.Key)
	}
	// no mail layers in the report, so that stage is skipped
	if strings.Join(keys, ",") != "net,web,inside,server" {
		t.Fatalf("stages %v", keys)
	}
}

func TestThousands(t *testing.T) {
	for n, want := range map[int]string{0: "0", 999: "999", 1000: "1,000", 15231: "15,231", 1234567: "1,234,567"} {
		if got := thousands(n); got != want {
			t.Errorf("%d: got %s", n, got)
		}
	}
}

func resetSecCache(t *testing.T) {
	t.Helper()
	secCache.Lock()
	secCache.report, secCache.running, secCache.err, secCache.at = nil, false, "", time.Time{}
	secCache.Unlock()
	t.Cleanup(func() {
		secCache.Lock()
		secCache.report, secCache.running, secCache.err = nil, false, ""
		secCache.Unlock()
	})
}

func waitSecIdle(t *testing.T) {
	t.Helper()
	for i := 0; i < 200; i++ {
		secCache.Lock()
		done := !secCache.running
		secCache.Unlock()
		if done {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("refresh never finished")
}

func TestSecurityCenterRendersAfterRefresh(t *testing.T) {
	resetSecCache(t)
	orig := securityStatusRun
	calls := 0
	securityStatusRun = func(ctx context.Context) (string, error) {
		calls++
		return securityCenterTestJSON, nil
	}
	t.Cleanup(func() { securityStatusRun = orig })

	s := &SecurityCenter{Sessions: auth.NewManager("test-secret", false)}
	// first visit has nothing cached, so it starts a check and shows the checking note
	w := httptest.NewRecorder()
	s.ServeSecurityCenter(w, httptest.NewRequest(http.MethodGet, "/security/center", nil))
	if !strings.Contains(w.Body.String(), "Checking every layer") {
		t.Fatalf("first load should say it is checking:\n%s", w.Body.String())
	}
	waitSecIdle(t)

	w = httptest.NewRecorder()
	s.ServeSecurityCenter(w, httptest.NewRequest(http.MethodGet, "/security/center", nil))
	body := w.Body.String()
	for _, want := range []string{"Security center", "Web application firewall", "200 IPs are on the deny list", "Review domains", "Before traffic reaches the server", "~119 MB", "Malware scanner"} {
		if !strings.Contains(body, want) {
			t.Errorf("page is missing %q", want)
		}
	}
	if strings.Contains(body, "Checking every layer") {
		t.Error("checking note should be gone once the result is in")
	}
	if calls != 1 {
		t.Errorf("a fresh result should be reused, ran %d times", calls)
	}
}

func TestSecurityCenterShowsCommandError(t *testing.T) {
	resetSecCache(t)
	orig := securityStatusRun
	securityStatusRun = func(ctx context.Context) (string, error) { return "Usage: opencli ...", nil }
	t.Cleanup(func() { securityStatusRun = orig })

	refreshSecurityStatus()
	waitSecIdle(t)
	w := httptest.NewRecorder()
	(&SecurityCenter{Sessions: auth.NewManager("test-secret", false)}).ServeSecurityCenter(w, httptest.NewRequest(http.MethodGet, "/security/center", nil))
	if !strings.Contains(w.Body.String(), "opencli security status failed: Usage: opencli ... (the answer is not JSON)") {
		t.Fatalf("an old opencli without the command should show what it printed, got:\n%s", w.Body.String())
	}
}

func TestSecFailureKeepsCommandOutput(t *testing.T) {
	err := errors.New("exit status 1")
	if got := secFailure("Error: csf.conf\n  is missing\n", err); got != "opencli security status failed: Error: csf.conf is missing (exit status 1)" {
		t.Errorf("got %q", got)
	}
	if got := secFailure("", err); got != "opencli security status failed: exit status 1" {
		t.Errorf("no output: got %q", got)
	}
	if got := secFailure(strings.Repeat("x", 900), err); len(got) > 480 {
		t.Errorf("long output should be cut, got %d bytes", len(got))
	}
}

func TestAdmin2FASkipsResellers(t *testing.T) {
	origPath := admindb.Path
	admindb.Path = filepath.Join(t.TempDir(), "users.db")
	t.Cleanup(func() { admindb.Path = origPath })
	db, err := admindb.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for name, role := range map[string]string{"root": "admin", "second": "admin", "shop": "reseller", "shop2": "reseller"} {
		if err := db.CreateUser(name, "hash", role); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"root", "shop"} {
		if err := db.SetTOTP(name, "secret", true); err != nil {
			t.Fatal(err)
		}
	}
	with, total := (&SecurityCenter{DB: db}).admin2FA()
	if with != 1 || total != 2 {
		t.Fatalf("want 1 of 2 admins, got %d of %d", with, total)
	}
}

func secReportOf(layers ...secLayer) *secReport { return &secReport{Layers: layers} }

func TestSecurityOSRow(t *testing.T) {
	ok := secLayer{ID: "os", State: "on", Facts: map[string]any{"name": "Ubuntu 26.04.1 LTS", "eol": "2031-05-29", "eol_days": float64(1633), "kernel_running": "7.0.0-44-generic", "kernel_pending": false}}
	r := findRow(securityRows(secReportOf(ok), 0, 0), "os")
	if r == nil || r.Now != "Supported until 2031-05-29." || r.Tool != "Ubuntu 26.04.1 LTS" || r.Primary || r.Act != "Running kernel 7.0.0-44-generic." {
		t.Fatalf("supported os: %+v", r)
	}
	pending := secLayer{ID: "os", State: "warn", Facts: map[string]any{"eol": "2031-05-29", "eol_days": float64(1633), "kernel_running": "7.0.0-43-generic", "kernel_newest": "7.0.0-44-generic", "kernel_pending": true}}
	r = findRow(securityRows(secReportOf(pending), 0, 0), "os")
	if r == nil || !strings.Contains(r.Now, "Kernel 7.0.0-44-generic is installed, but 7.0.0-43-generic is still running.") || !r.Primary || r.Link != "/server/reboot" {
		t.Fatalf("pending kernel: %+v", r)
	}
	old := secLayer{ID: "os", State: "warn", Facts: map[string]any{"eol": "2025-05-31", "eol_days": float64(-555), "extended_support": "2030-05-31"}}
	r = findRow(securityRows(secReportOf(old), 0, 0), "os")
	if r == nil || r.Now != "Security support ended on 2025-05-31." || r.Link != "/server/migrate" || !strings.Contains(r.Act, "2030-05-31") {
		t.Fatalf("ended support: %+v", r)
	}
}

func TestSecurityWafMonitorText(t *testing.T) {
	l := secLayer{ID: "waf", State: "partial", Facts: map[string]any{"domains": float64(10), "domains_on": float64(8), "domains_off": []any{}, "domains_monitor": []any{"a.com", "b.com"}, "module": true, "image": true}}
	r := findRow(securityRows(secReportOf(l), 0, 0), "waf")
	if r == nil || r.Now != "2 domains only log attacks and let them through." || !strings.HasPrefix(r.Act, "Monitor only: a.com, b.com.") {
		t.Fatalf("monitor: %+v", r)
	}
}

func TestSecurityAccessRows(t *testing.T) {
	open := secLayer{ID: "admin_access", State: "partial", Facts: map[string]any{"port": float64(2087), "port_open": true, "hostname": "server.example.com", "basic_auth": false, "disabled": false, "allow_rules": float64(0)}}
	api := secLayer{ID: "api_access", State: "warn", Facts: map[string]any{"port": float64(2087), "port_open": true, "enabled": true, "disabled": false}}
	rows := securityRows(secReportOf(open, api), 0, 0)
	if r := findRow(rows, "admin_access"); r == nil || r.Now != "Anyone can reach the login page on port 2087 and server.example.com." || !r.Primary {
		t.Fatalf("admin open: %+v", r)
	}
	if r := findRow(rows, "api_access"); r == nil || r.Now != "The API is on and port 2087 is open to everyone." || r.Link != "/settings/api" {
		t.Fatalf("api open: %+v", r)
	}
	closed := secLayer{ID: "admin_access", State: "on", Facts: map[string]any{"port": float64(2087), "port_open": false, "allow_rules": float64(2)}}
	if r := findRow(securityRows(secReportOf(closed), 0, 0), "admin_access"); r == nil || r.Now != "Port 2087 is closed in the firewall. 2 allow rules open it for some IPs." {
		t.Fatalf("admin closed: %+v", r)
	}
}

func TestSecuritySSLRow(t *testing.T) {
	l := secLayer{ID: "ssl", State: "warn", Facts: map[string]any{"domains": float64(5), "valid": float64(2), "custom": float64(1),
		"no_cert": []any{"new.com"}, "self_signed": []any{"self.com"}, "expiring": []any{"soon.com"}, "expired": []any{"own.com"},
		"acme_failed_24h": []any{"new.com"}, "rate_limited": true}}
	r := findRow(securityRows(secReportOf(l), 0, 0), "ssl")
	want := "2 of 5 domains have a valid certificate. 1 certificate has expired. 1 certificate runs out within 14 days and didn't renew. 2 domains still have a self-signed or no certificate, usually because they don't point to this server. Let's Encrypt is rate limiting new certificates."
	if r == nil || r.Now != want || !r.Primary || r.Stage != "web" {
		t.Fatalf("ssl row: %+v", r)
	}
	if !strings.Contains(r.Act, "Expired: own.com.") || !strings.Contains(r.Act, "Failed to get a certificate in the last 24 hours: new.com.") || !strings.Contains(r.Act, "1 domain uses a custom certificate") {
		t.Fatalf("ssl act: %q", r.Act)
	}
	ok := secLayer{ID: "ssl", State: "on", Facts: map[string]any{"domains": float64(3), "valid": float64(3)}}
	if r := findRow(securityRows(secReportOf(ok), 0, 0), "ssl"); r == nil || r.Now != "All 3 domains have a valid certificate." {
		t.Fatalf("ssl ok: %+v", r)
	}
}

func TestSecuritySSHSessionsRow(t *testing.T) {
	l := secLayer{ID: "ssh_sessions", State: "warn", Facts: map[string]any{
		"active":                  []any{map[string]any{"user": "root", "ip": "203.0.113.5", "count": float64(2)}},
		"logins_7d":               float64(12),
		"ips_7d":                  float64(3),
		"password_logins_7d":      float64(2),
		"root_password_logins_7d": float64(1),
		"failed_24h":              float64(1500),
		"recent":                  []any{map[string]any{"time": "2026-12-07T11:11:45+00:00", "user": "root", "ip": "198.51.100.7", "method": "password"}},
	}}
	r := findRow(securityRows(secReportOf(l), 0, 0), "ssh_sessions")
	if r == nil || r.Now != "Logged in now: root from 203.0.113.5 (2 sessions). Root logged in with a password 1 time this week." || !r.Primary {
		t.Fatalf("ssh sessions now: %+v", r)
	}
	if !strings.HasPrefix(r.Act, "12 logins from 3 IPs in the last 7 days, 2 with a password. Recent: root from 198.51.100.7 with password at ") || !strings.HasSuffix(r.Act, "1,500 failed attempts in the last 24 hours.") {
		t.Fatalf("ssh sessions act: %q", r.Act)
	}
	none := secLayer{ID: "ssh_sessions", State: "on", Facts: map[string]any{"active": []any{}}}
	if r := findRow(securityRows(secReportOf(none), 0, 0), "ssh_sessions"); r == nil || r.Now != "Nobody is logged in over SSH." || r.Act != "" {
		t.Fatalf("nobody: %+v", r)
	}
}
