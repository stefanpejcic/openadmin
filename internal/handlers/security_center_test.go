package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"openadmin/internal/admindb"
	"openadmin/internal/auth"
	"openadmin/internal/cluster"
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
	rows := securityRows(testSecReport(t), 0, 7, -1)
	checks := map[string]string{
		"firewall":    "200 IP addresses on the deny list",
		"waf":         "Disabled on 3 of 36 domains.",
		"ssh":         "Root login with a password is allowed. Port 22.",
		"os_updates":  "212 packages have a security update pending.",
		"admin_2fa":   "None of the 7 administrators has two-factor authentication or a passkey.",
		"blocklists":  "No blocklists are enabled.",
		"brute_force": "Blocks after 5 failed SSH",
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
	if r := findRow(rows, "waf"); r == nil || r.Act != "Disabled on: a.example.com, b.example.com, c.example.com. 51 requests blocked in the last 24 hours." {
		t.Errorf("waf row: %+v", r)
	}
	// measured memory fills the cost when the row has no fixed text, small figures aren't mentioned
	if r := findRow(rows, "brute_force"); r == nil || strings.Contains(r.Rec, "memory on this server") {
		t.Errorf("brute_force cost: %+v", r)
	}
	// a low-cost row moves up when the server measures a lot of memory for it
	rep := testSecReport(t)
	for i := range rep.Layers {
		if rep.Layers[i].ID == "brute_force" {
			rep.Layers[i].MemoryMB = 475
		}
	}
	if r := findRow(securityRows(rep, 0, 7, -1), "brute_force"); r == nil || !strings.HasSuffix(r.Rec, "It currently uses about 475 MB of memory on this server.") {
		t.Errorf("brute_force with 475 MB: %+v", r)
	}
	// layers the page doesn't know yet are left out instead of showing a blank row
	for _, id := range []string{"something_new", "kernel_patch"} {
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
	rows := securityRows(layers("on", "missing", "off"), 0, 0, -1)
	r := findRow(rows, "malware_scan")
	if r == nil || r.State != "on" || r.Tool != "ImunifyAV" || r.MemoryMB != 40 ||
		r.Act != "Last scan 2026-12-01: 2,394 files checked, 0 infected files found. Infected files are reported only. Automatic cleanup requires an ImunifyAV+ license." {
		t.Fatalf("imunify only: %+v", r)
	}
	for _, id := range []string{"imunify_scan", "clamav", "auto_repair"} {
		if findRow(rows, id) != nil {
			t.Errorf("%s should be part of the Malware scanner row", id)
		}
	}
	if r := findRow(securityRows(layers("on", "on", "on"), 0, 0, -1), "malware_scan"); r == nil || r.State != "on" || r.Tool != "ImunifyAV + ClamAV" || r.MemoryMB != 940 || !strings.Contains(r.Act, "cleaned automatically (imunifyAVPlus license)") {
		t.Fatalf("both: %+v", r)
	}
	if r := findRow(securityRows(layers("missing", "on", "missing"), 0, 0, -1), "malware_scan"); r == nil || r.State != "on" || r.Tool != "ClamAV" || r.Act != "" {
		t.Fatalf("clamav only: %+v", r)
	}
	if r := findRow(securityRows(layers("off", "off", "off"), 0, 0, -1), "malware_scan"); r == nil || r.State != "off" || !strings.Contains(r.Now, "no scan schedule") || !strings.Contains(r.Now, "container is exited") {
		t.Fatalf("both off: %+v", r)
	}
	if r := findRow(securityRows(layers("missing", "missing", "missing"), 0, 0, -1), "malware_scan"); r == nil || r.State != "missing" || r.Now != "No malware scanner is installed." {
		t.Fatalf("none: %+v", r)
	}
	if r := findRow(securityRows(layers("unknown", "missing", "unknown"), 0, 0, -1), "malware_scan"); r == nil || r.State != "unknown" {
		t.Fatalf("no answer: %+v", r)
	}
}

func TestSecurityRowsAdmin2FAStates(t *testing.T) {
	rep := &secReport{}
	if r := findRow(securityRows(rep, 2, 3, -1), "admin_2fa"); r == nil || r.State != "partial" || r.Now != "Enabled for 2 of 3 administrators." {
		t.Fatalf("partial: %+v", r)
	}
	if r := findRow(securityRows(rep, 3, 3, -1), "admin_2fa"); r == nil || r.State != "on" {
		t.Fatalf("all on: %+v", r)
	}
	if findRow(securityRows(rep, 0, 0, -1), "admin_2fa") != nil {
		t.Fatal("no admins, no row")
	}
}

func TestSecurityStagesKeepPageOrder(t *testing.T) {
	st := securityStages(securityRows(testSecReport(t), 0, 1, -1))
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
	secCache.report, secCache.running, secCache.manual, secCache.err, secCache.at = nil, false, false, "", time.Time{}
	secCache.Unlock()
	origExtra := secExtraLayers
	secExtraLayers = func(context.Context) []secLayer { return nil }
	t.Cleanup(func() { secExtraLayers = origExtra })
	// no network, podman or extension builds from tests
	origFeed, origVers, origSP, origPatched := secVulnFeedRun, secVulnVersionsRun, secSnuffleupagusInstalled, secVulnPatchedRun
	secVulnFeedRun = func(context.Context) ([]secVulnFinding, error) { return nil, context.Canceled }
	secVulnVersionsRun = func(context.Context) map[string]string { return nil }
	secSnuffleupagusInstalled = func() bool { return false }
	secVulnPatchedRun = func(context.Context) map[string][]string { return nil }
	t.Cleanup(func() {
		secVulnFeedRun, secVulnVersionsRun, secSnuffleupagusInstalled, secVulnPatchedRun = origFeed, origVers, origSP, origPatched
	})
	secPHPCache.Lock()
	secPHPCache.snuffle, secPHPCache.inis = nil, nil
	secPHPCache.Unlock()
	secVulnCache.Lock()
	secVulnCache.findings, secVulnCache.versions, secVulnCache.patched, secVulnCache.at, secVulnCache.next, secVulnCache.fetching, secVulnCache.loaded = nil, nil, nil, time.Time{}, time.Time{}, false, false
	origVulnPath := SecVulnCachePath
	SecVulnCachePath = filepath.Join(t.TempDir(), "vulnfeed.json")
	t.Cleanup(func() { SecVulnCachePath = origVulnPath })
	secVulnCache.Unlock()
	origPath := SecurityCenterCachePath
	SecurityCenterCachePath = filepath.Join(t.TempDir(), "security-center.json")
	t.Cleanup(func() { SecurityCenterCachePath = origPath })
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
	securityStatusRun = func(ctx context.Context, idle bool) (string, error) {
		calls++
		return securityCenterTestJSON, nil
	}
	t.Cleanup(func() { securityStatusRun = orig })

	s := &SecurityCenter{Sessions: auth.NewManager("test-secret", false)}
	// first visit has nothing cached, so it starts a check and shows the checking note
	w := httptest.NewRecorder()
	s.ServeSecurityCenter(w, httptest.NewRequest(http.MethodGet, "/security/center", nil))
	if !strings.Contains(w.Body.String(), "The first check can take") {
		t.Fatalf("first load should say it is checking:\n%s", w.Body.String())
	}
	waitSecIdle(t)

	w = httptest.NewRecorder()
	s.ServeSecurityCenter(w, httptest.NewRequest(http.MethodGet, "/security/center", nil))
	body := w.Body.String()
	for _, want := range []string{"Security center", "Web application firewall", "200 IP addresses on the deny list", `href="/security/waf/domains"`, "Needs attention", "Malware scanner", " ago"} {
		if !strings.Contains(body, want) {
			t.Errorf("page is missing %q", want)
		}
	}
	if strings.Contains(body, "Checking all security features") {
		t.Error("checking note should be gone once the result is in")
	}
	if calls != 1 {
		t.Errorf("a fresh result should be reused, ran %d times", calls)
	}
}

func TestSecurityCenterShowsCommandError(t *testing.T) {
	resetSecCache(t)
	orig := securityStatusRun
	securityStatusRun = func(ctx context.Context, idle bool) (string, error) { return "Usage: opencli ...", nil }
	t.Cleanup(func() { securityStatusRun = orig })

	refreshSecurityStatus(true)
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
	rows := securityRows(secReportOf(ok), 0, 0, -1)
	if r := findRow(rows, "os"); r == nil || r.Now != "Supported until 2031-05-29." || r.Tool != "Ubuntu 26.04.1 LTS" || r.Status != "ok" {
		t.Fatalf("supported os: %+v", r)
	}
	if r := findRow(rows, "kernel"); r == nil || r.Status != "ok" || r.Now != "Up to date, kernel 7.0.0-44-generic is running." {
		t.Fatalf("kernel ok: %+v", r)
	}
	// opencli warns on the os layer for a pending kernel, here that belongs to the kernel row only
	pending := secLayer{ID: "os", State: "warn", Facts: map[string]any{"eol": "2031-05-29", "eol_days": float64(1633), "kernel_running": "7.0.0-43-generic", "kernel_newest": "7.0.0-44-generic", "kernel_pending": true}}
	rows = securityRows(secReportOf(pending), 0, 0, -1)
	if r := findRow(rows, "os"); r == nil || r.Status != "ok" || strings.Contains(r.Now, "Kernel") {
		t.Fatalf("os with pending kernel: %+v", r)
	}
	if r := findRow(rows, "kernel"); r == nil || r.Label != "Review" || r.Now != "Kernel 7.0.0-44-generic is installed, but 7.0.0-43-generic is still running. Reboot the server to use it." {
		t.Fatalf("pending kernel: %+v", r)
	}
	// with a livepatch the waiting reboot isn't a risk any more
	lp := secLayer{ID: "os", State: "on", Facts: map[string]any{"eol": "2031-05-29", "eol_days": float64(1633), "kernel_running": "7.0.0-43-generic", "kernel_newest": "7.0.0-44-generic", "kernel_pending": true, "livepatch": "Canonical Livepatch"}}
	rows = securityRows(secReportOf(lp), 0, 0, -1)
	if r := findRow(rows, "kernel"); r == nil || r.Status != "ok" || r.Tool != "7.0.0-43-generic, Canonical Livepatch" || r.Now != "Kernel 7.0.0-44-generic is installed and 7.0.0-43-generic is still running, Canonical Livepatch keeps it patched. Reboot at a quiet time." {
		t.Fatalf("livepatched pending kernel: %+v", r)
	}
	upd := secLayer{ID: "os_updates", State: "warn", Facts: map[string]any{"security_updates": float64(7), "packages": []any{"openssl", "curl"}, "kernel_updates": float64(1), "kernel_packages": []any{"linux-modules-7.0.0-45-generic", "linux-image-7.0.0-45-generic", "linux-generic", "linux-image-generic"}, "reboot_needed": false}}
	rows = securityRows(secReportOf(ok, upd), 0, 0, -1)
	if r := findRow(rows, "kernel"); r == nil || r.Label != "At risk" || r.Act != "Not installed: linux-image-7.0.0-45-generic." {
		t.Fatalf("kernel update: %+v", r)
	}
	if r := findRow(rows, "os_updates"); r == nil || r.Now != "7 packages have a security update pending." || r.Act != "Pending: openssl, curl and 5 more." {
		t.Fatalf("packages: %+v", r)
	}
	regular := secLayer{ID: "os_updates", State: "on", Facts: map[string]any{"security_updates": float64(0), "kernel_updates": float64(0), "kernel_available": "7.0.0-45-generic"}}
	rows = securityRows(secReportOf(ok, regular), 0, 0, -1)
	if r := findRow(rows, "kernel"); r == nil || r.Status != "ok" || r.Now != "No kernel security update pending, kernel 7.0.0-44-generic is running. Kernel 7.0.0-45-generic is available as a regular update." {
		t.Fatalf("regular kernel update: %+v", r)
	}
	failed := secLayer{ID: "os_updates", State: "unknown", Facts: map[string]any{"reboot_needed": false}}
	rows = securityRows(secReportOf(ok, failed), 0, 0, -1)
	if r := findRow(rows, "kernel"); r == nil || r.State != "unknown" || r.Now != "Kernel 7.0.0-44-generic is running. Unable to check for updates." {
		t.Fatalf("failed update check: %+v", r)
	}
	old := secLayer{ID: "os", State: "warn", Facts: map[string]any{"eol": "2025-05-31", "eol_days": float64(-555), "extended_support": "2030-05-31"}}
	r := findRow(securityRows(secReportOf(old), 0, 0, -1), "os")
	if r == nil || r.Now != "Security support ended on 2025-05-31." || !strings.Contains(r.Act, "2030-05-31") || r.Label != "At risk" {
		t.Fatalf("ended support: %+v", r)
	}
}

func TestSecurityWafMonitorText(t *testing.T) {
	l := secLayer{ID: "waf", State: "partial", Facts: map[string]any{"domains": float64(10), "domains_on": float64(8), "domains_off": []any{}, "domains_monitor": []any{"a.com", "b.com"}, "module": true, "image": true}}
	r := findRow(securityRows(secReportOf(l), 0, 0, -1), "waf")
	if r == nil || r.Now != "Detection only on 2 domains, attacks are logged but not blocked." || !strings.HasPrefix(r.Act, "Detection only: a.com, b.com.") {
		t.Fatalf("monitor: %+v", r)
	}
}

func TestSecurityAccessRows(t *testing.T) {
	open := secLayer{ID: "admin_access", State: "partial", Facts: map[string]any{"port": float64(2087), "port_open": true, "hostname": "server.example.com", "basic_auth": false, "disabled": false, "allow_rules": float64(0)}}
	api := secLayer{ID: "api_access", State: "warn", Facts: map[string]any{"port": float64(2087), "port_open": true, "enabled": true, "disabled": false}}
	rows := securityRows(secReportOf(open, api), 0, 0, -1)
	if r := findRow(rows, "admin_access"); r == nil || r.Now != "The login page is publicly reachable on port 2087 and server.example.com." {
		t.Fatalf("admin open: %+v", r)
	}
	if r := findRow(rows, "api_access"); r == nil || r.Now != "The API is enabled and port 2087 is publicly reachable." {
		t.Fatalf("api open: %+v", r)
	}
	closed := secLayer{ID: "admin_access", State: "on", Facts: map[string]any{"port": float64(2087), "port_open": false, "allow_rules": float64(2)}}
	if r := findRow(securityRows(secReportOf(closed), 0, 0, -1), "admin_access"); r == nil || r.Now != "Port 2087 is closed in the firewall. 2 rules allow specific IP addresses." {
		t.Fatalf("admin closed: %+v", r)
	}
}

func TestSecuritySSLRow(t *testing.T) {
	l := secLayer{ID: "ssl", State: "warn", Facts: map[string]any{"domains": float64(5), "valid": float64(2), "custom": float64(1),
		"no_cert": []any{"new.com"}, "self_signed": []any{"self.com"}, "expiring": []any{"soon.com"}, "expired": []any{"own.com"},
		"acme_failed_24h": []any{"new.com"}, "rate_limited": true}}
	r := findRow(securityRows(secReportOf(l), 0, 0, -1), "ssl")
	want := "2 of 5 domains have a valid certificate. 1 certificate has expired. 1 certificate expires within 14 days and could not be renewed. 2 domains have a self-signed certificate or none, usually because DNS does not point to this server. Let's Encrypt rate limit reached, new certificates are delayed."
	if r == nil || r.Now != want || r.Stage != "web" {
		t.Fatalf("ssl row: %+v", r)
	}
	if !strings.Contains(r.Act, "Expired: own.com.") || !strings.Contains(r.Act, "Certificate requests failed in the last 24 hours: new.com.") || !strings.Contains(r.Act, "1 domain uses a custom certificate") {
		t.Fatalf("ssl act: %q", r.Act)
	}
	ok := secLayer{ID: "ssl", State: "on", Facts: map[string]any{"domains": float64(3), "valid": float64(3)}}
	if r := findRow(securityRows(secReportOf(ok), 0, 0, -1), "ssl"); r == nil || r.Now != "All 3 domains have a valid certificate." {
		t.Fatalf("ssl ok: %+v", r)
	}
}

func TestSecurityRowsNoWebsitesMakesSiteProtectionsOptional(t *testing.T) {
	rep := &secReport{Layers: []secLayer{
		{ID: "imunify_scan", State: "missing"},
		{ID: "clamav", State: "missing"},
		{ID: "realtime_scan", State: "off", Facts: map[string]any{}},
		{ID: "waf", State: "partial", Facts: map[string]any{"module": true, "image": true, "domains": 3.0, "domains_on": 2.0, "domains_off": []any{"a.example.com"}}},
		{ID: "waf_rules", State: "warn", Facts: map[string]any{"version": "4.1", "age_days": 200.0}},
		{ID: "ssh", State: "warn", Facts: map[string]any{"root_login": "yes"}},
	}}
	// a mail-only server has no use for the website protections
	for _, id := range []string{"malware_scan", "realtime_scan", "waf", "waf_rules"} {
		r := findRow(securityRows(rep, 0, 0, 0), id)
		if r == nil || r.Status != "optional" || r.Label != "Optional" {
			t.Errorf("%s without websites: %+v", id, r)
		}
	}
	if r := findRow(securityRows(rep, 0, 0, 0), "ssh"); r == nil || r.Status != "todo" || r.Label != "At risk" {
		t.Errorf("ssh is a risk on any server: %+v", r)
	}
	// with websites, or when the count is unknown, the scanners are something to fix
	for _, sites := range []int{3, -1} {
		if r := findRow(securityRows(rep, 0, 0, sites), "malware_scan"); r == nil || r.Status != "todo" || r.Label != "Not installed" {
			t.Errorf("malware scanner with %d sites: %+v", sites, r)
		}
		if r := findRow(securityRows(rep, 0, 0, sites), "waf"); r == nil || r.Status != "todo" {
			t.Errorf("partly on WAF with %d sites: %+v", sites, r)
		}
	}
}

func TestSecurityBlocklistsAndBotControlAreOptional(t *testing.T) {
	rep := &secReport{Layers: []secLayer{
		{ID: "blocklists", State: "off", Facts: map[string]any{}},
		{ID: "bot_control", State: "off", Facts: map[string]any{}},
		{ID: "firewall", State: "off", Facts: map[string]any{}},
	}}
	rows := securityRows(rep, 0, 0, 5)
	for _, id := range []string{"blocklists", "bot_control"} {
		if r := findRow(rows, id); r == nil || r.Status != "optional" {
			t.Errorf("%s off should be optional: %+v", id, r)
		}
	}
	if r := findRow(rows, "firewall"); r == nil || r.Status != "todo" || r.Label != "Disabled" {
		t.Errorf("firewall off is something to fix: %+v", r)
	}
	if r := findRow(rows, "blocklists"); r == nil || !strings.Contains(r.Why, "Spamhaus DROP lists hijacked IP ranges") {
		t.Errorf("blocklists should say which lists it means: %+v", r)
	}
}

func TestSecMemoryAndAgo(t *testing.T) {
	if got := secMemory(1025); got != "about 1.0 GB" {
		t.Errorf("1025 MB: %s", got)
	}
	if got := secMemory(320); got != "about 320 MB" {
		t.Errorf("320 MB: %s", got)
	}
	for d, want := range map[time.Duration]string{10 * time.Second: "just now", 5 * time.Minute: "5 minutes ago", time.Hour: "1 hour ago", 72 * time.Hour: "3 days ago"} {
		if got := secAgo(d); got != want {
			t.Errorf("%v: got %q", d, got)
		}
	}
}

func TestSecurityCenterUsesSavedResultAfterRestart(t *testing.T) {
	resetSecCache(t)
	orig := securityStatusRun
	calls := 0
	securityStatusRun = func(ctx context.Context, idle bool) (string, error) {
		calls++
		return securityCenterTestJSON, nil
	}
	t.Cleanup(func() { securityStatusRun = orig })

	// a run saves its result, a restart reads it back without running again
	refreshSecurityStatus(true)
	waitSecIdle(t)
	secCache.Lock()
	secCache.report, secCache.at = nil, time.Time{}
	secCache.Unlock()
	loadSecurityCache()
	secCache.Lock()
	rep := secCache.report
	secCache.Unlock()
	if rep == nil || len(rep.Layers) != 11 || calls != 1 {
		t.Fatalf("saved result not loaded: %+v, %d runs", rep, calls)
	}
}

func TestSecurityCenterOldResultRefreshesQuietly(t *testing.T) {
	resetSecCache(t)
	orig := securityStatusRun
	block := make(chan struct{})
	var idleRun bool
	securityStatusRun = func(ctx context.Context, idle bool) (string, error) {
		idleRun = idle
		<-block
		return securityCenterTestJSON, nil
	}
	t.Cleanup(func() { securityStatusRun = orig })

	secCache.Lock()
	secCache.report, secCache.at = testSecReport(t), time.Now().Add(-time.Hour)
	secCache.Unlock()
	w := httptest.NewRecorder()
	(&SecurityCenter{Sessions: auth.NewManager("test-secret", false)}).ServeSecurityCenter(w, httptest.NewRequest(http.MethodGet, "/security/center", nil))
	body := w.Body.String()
	close(block)
	waitSecIdle(t)
	// the old rows stay up, no reload loop and no checking banner
	if strings.Contains(body, "http-equiv=\"refresh\"") || strings.Contains(body, "Checking all security features") || !strings.Contains(body, "refreshing…") || !strings.Contains(body, "Web application firewall") {
		t.Fatalf("old result should refresh in the background:\n%s", body)
	}
	if !idleRun {
		t.Error("a background refresh should run at idle priority")
	}
}

func TestSecurityWafRulesOptionalWhileWafOff(t *testing.T) {
	rep := &secReport{Layers: []secLayer{
		{ID: "waf", State: "off", Facts: map[string]any{"module": true, "image": true}},
		{ID: "waf_rules", State: "warn", Facts: map[string]any{"version": "4.1", "age_days": 200.0}},
	}}
	// old rules nobody uses aren't a risk
	if r := findRow(securityRows(rep, 0, 0, 4), "waf_rules"); r == nil || r.Status != "optional" || !strings.Contains(r.Now, "Not in use while the WAF is disabled") {
		t.Errorf("rules for an off WAF: %+v", r)
	}
}

func TestSecurityExtraRows(t *testing.T) {
	rep := &secReport{Layers: []secLayer{
		{ID: "crowdsec", State: "on", Facts: map[string]any{"blocked_local": 3.0, "blocked_community": 22903.0, "sharing": true}},
		{ID: "smtp_block", State: "off", Facts: map[string]any{"allowed": 0.0}},
		{ID: "user_agents", State: "off", Facts: map[string]any{"agents": 203.0}},
	}}
	rows := securityRows(rep, 0, 0, 4)
	if r := findRow(rows, "crowdsec"); r == nil || r.Stage != "net" || r.Now != "Active. 3 IP addresses blocked locally, 22,903 from the community blocklist." {
		t.Errorf("crowdsec: %+v", r)
	}
	if r := findRow(rows, "smtp_block"); r == nil || r.Stage != "mail" || r.Status != "todo" || !strings.Contains(string(r.RecHTML), `<a href="/security/smtp-restrictions"`) {
		t.Errorf("smtp: %+v", r)
	}
	if r := findRow(rows, "user_agents"); r == nil || r.Status != "optional" {
		t.Errorf("user agents: %+v", r)
	}
	// without websites there's nothing to send spam from
	if r := findRow(securityRows(rep, 0, 0, 0), "smtp_block"); r == nil || r.Status != "optional" {
		t.Errorf("smtp without sites: %+v", r)
	}
}

func TestSecLinkifyEscapes(t *testing.T) {
	got := string(secLinkify(`Use <b>this</b> in [AI & Bot Control](/security/bot-control), not [that](https://evil.example).`))
	want := `Use &lt;b&gt;this&lt;/b&gt; in <a href="/security/bot-control" class="text-blue-600 hover:underline dark:text-blue-400">AI &amp; Bot Control</a>, not [that](https://evil.example).`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestSecSMTPBlockLog(t *testing.T) {
	p := filepath.Join(t.TempDir(), "smtp_block.log")
	now := time.Now()
	old := now.Add(-10 * 24 * time.Hour).Format("2006-01-02 15:04:05")
	recent := now.Add(-time.Hour).Format("2006-01-02 15:04:05")
	data := old + " carol: at least 50 attempts to 9 mail servers\n" +
		recent + " bob: at least 12 attempts to 3 mail servers, 10:00 to 10:05\n" +
		recent + " alice: at least 1 attempt to 1 mail server, at 10:01\n" +
		recent + " bob: at least 3 attempts to 1 mail server\n"
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	n, who := secSMTPBlockLog(p, now.Add(-7*24*time.Hour))
	if n != 16 || strings.Join(who, ",") != "bob,alice" {
		t.Fatalf("got %d from %v", n, who)
	}
	if n, who := secSMTPBlockLog(filepath.Join(t.TempDir(), "missing"), now); n != 0 || who != nil {
		t.Fatalf("missing log: %d %v", n, who)
	}
}

func TestSecuritySentinelRows(t *testing.T) {
	rep := &secReport{Layers: []secLayer{
		{ID: "smtp_block", State: "on", Facts: map[string]any{"allowed": 1.0, "alerts": false, "blocked_7d": 16.0, "accounts_7d": []any{"bob", "alice"}}},
		{ID: "flood", State: "on", Facts: map[string]any{"max_conn_per_ip": "200"}},
		{ID: "login_alerts", State: "partial", Facts: map[string]any{"login": true, "ssh": false, "email": false, "webhook": false}},
	}}
	rows := securityRows(rep, 0, 0, 3)
	if r := findRow(rows, "smtp_block"); r == nil || r.Now != "Enabled, 1 account is allowed to use port 25." ||
		!strings.HasPrefix(r.Act, "At least 16 connections blocked in the last 7 days, from bob, alice.") || !strings.Contains(r.Act, "Notifications for blocked connections are disabled") {
		t.Errorf("smtp: %+v", r)
	}
	if r := findRow(rows, "flood"); r == nil || r.Stage != "net" || r.Now != "Enabled, IP addresses with more than 200 connections are blocked for 60 minutes." {
		t.Errorf("flood: %+v", r)
	}
	if r := findRow(rows, "login_alerts"); r == nil || r.Status != "todo" || r.Now != "Enabled for OpenAdmin logins. Shown only in OpenAdmin, no email address or webhook is set." {
		t.Errorf("logins: %+v", r)
	}
}

func TestSecWebsiteVulnRow(t *testing.T) {
	dir := t.TempDir()
	orig := WebsitesVulnerabilityDir
	WebsitesVulnerabilityDir = dir
	t.Cleanup(func() { WebsitesVulnerabilityDir = orig })
	vuln := `{"timestamp":"2026-12-14 10:00","plugin_foo":{"data":{"name":"Foo","vulnerability":[{"name":"Foo XSS","operator":{"max_version":"1.2","max_operator":"lt"},"source":[]},{"name":"Foo CSRF","operator":{"max_version":"1.2","max_operator":"lt"},"source":[]}]}}}`
	os.WriteFile(filepath.Join(dir, "bad.example.json"), []byte(vuln), 0o644)
	os.WriteFile(filepath.Join(dir, "clean.example.json"), []byte(`{"timestamp":"2026-12-14 10:00"}`), 0o644)

	if _, ok := secWebsiteVulnRow(nil); ok {
		t.Fatal("no WordPress sites, no row")
	}
	r, _ := secWebsiteVulnRow([]string{"bad.example", "clean.example", "new.example"})
	if r.State != "warn" || r.Status != "todo" || r.Now != "2 known vulnerabilities found on 1 site." || r.Act != "Affected: bad.example (2). Not scanned: new.example." {
		t.Errorf("vulnerable: %+v", r)
	}
	if r, _ := secWebsiteVulnRow([]string{"clean.example", "new.example"}); r.State != "partial" || r.Now != "No known vulnerabilities on 1 scanned site, 1 not scanned yet." {
		t.Errorf("partly scanned: %+v", r)
	}
	if r, _ := secWebsiteVulnRow([]string{"clean.example"}); r.State != "on" || r.Now != "No known vulnerabilities on 1 WordPress site." {
		t.Errorf("clean: %+v", r)
	}
	if r, _ := secWebsiteVulnRow([]string{"new.example"}); r.State != "off" || r.Status != "todo" {
		t.Errorf("never scanned: %+v", r)
	}
}

func TestSecEmailRateLimitRow(t *testing.T) {
	if _, ok := secEmailRateLimitRow(nil, nil); ok {
		t.Fatal("no email accounts, no row")
	}
	accounts := []emailQuota{{Email: "a@one.com"}, {Email: "b@one.com"}, {Email: "c@Two.com"}, {Email: "d@three.com"}}
	rules := []postfwdRule{{Domain: "one.com", Limit: 100}}
	r, _ := secEmailRateLimitRow(accounts, rules)
	if r.State != "partial" || r.Status != "todo" || r.Now != "2 of 3 domains with email accounts have no sending limit." || r.Act != "No limit: three.com, two.com." ||
		!strings.Contains(string(r.RecHTML), `<a href="/emails/domain-limits"`) {
		t.Errorf("partial: %+v", r)
	}
	if r, _ := secEmailRateLimitRow(accounts, nil); r.State != "off" || r.Label != "Disabled" {
		t.Errorf("none: %+v", r)
	}
	rules = append(rules, postfwdRule{Domain: "two.com"}, postfwdRule{Domain: "three.com"})
	if r, _ := secEmailRateLimitRow(accounts, rules); r.State != "on" || r.Now != "All 3 domains with email accounts have a sending limit." {
		t.Errorf("all: %+v", r)
	}
}

func TestSecSentences(t *testing.T) {
	got := secSentences("Disabled on: a.com. 51 requests blocked in the last 24 hours. Version 4.31.0 from 10.0.0.1. Done")
	want := []string{"Disabled on: a.com.", "51 requests blocked in the last 24 hours.", "Version 4.31.0 from 10.0.0.1.", "Done"}
	if strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("got %q", got)
	}
	if secSentences("") != nil {
		t.Error("empty text, no lines")
	}
}

func TestSecurityMailQueueRow(t *testing.T) {
	row := func(state string, facts map[string]any) *SecRow {
		return findRow(securityRows(&secReport{Layers: []secLayer{{ID: "mail_queue", State: state, Facts: facts}}}, 0, 0, 3), "mail_queue")
	}
	if r := row("on", map[string]any{"limit": "500", "hold": true}); r == nil || r.Status != "ok" || r.Now != "Enabled, alerts above 500 queued emails and holds spam automatically." ||
		!strings.Contains(r.Rec, "(/settings/notifications#mail-queue)") || !strings.HasPrefix(string(r.RecHTML), "No action needed.") {
		t.Errorf("on: %+v", r)
	}
	if r := row("partial", map[string]any{"limit": "200", "hold": false}); r == nil || r.Status != "todo" || !strings.Contains(r.Now, "not put on hold") {
		t.Errorf("no hold: %+v", r)
	}
	if r := row("off", map[string]any{"limit": "0"}); r == nil || r.Label != "Disabled" {
		t.Errorf("off: %+v", r)
	}
	// held mail waits for the admin
	if r := row("on", map[string]any{"limit": "500", "hold": true, "held_sender": "bob@example.com"}); r == nil || r.Label != "At risk" || r.Now != "Mail from bob@example.com is on hold and waiting for review." {
		t.Errorf("held: %+v", r)
	}
}

func TestSecLastUpdateFailed(t *testing.T) {
	dir := t.TempDir() + "/"
	write := func(name, body string, age time.Duration) updateLogEntry {
		os.WriteFile(dir+name, []byte(body), 0o600)
		return updateLogEntry{File: name, LogDir: dir, Timestamp: time.Now().Add(-age).Unix()}
	}
	ok := write("2.0.29.log", "---- Update completed successfully! ----\n", 2*time.Hour)
	bad := write("2.0.30.log", "Update failed!\n", time.Hour)
	cut := write("2.0.31.log", "---- Pulling image ----\n", time.Minute)
	side := write("2.0.31-php.log", "error everywhere\n", 0)
	if f, failed := secLastUpdateFailed([]updateLogEntry{side, ok}); failed || f != "2.0.29.log" {
		t.Errorf("success: %s %v", f, failed)
	}
	if f, failed := secLastUpdateFailed([]updateLogEntry{side, bad, ok}); !failed || f != "2.0.30.log" {
		t.Errorf("failed: %s %v", f, failed)
	}
	// a log that stops before the success line didn't finish
	if _, failed := secLastUpdateFailed([]updateLogEntry{cut, ok}); !failed {
		t.Error("unfinished update should count as failed")
	}
	if _, failed := secLastUpdateFailed(nil); failed {
		t.Error("no logs, nothing failed")
	}
}

func TestSecurityPanelUpdatesRow(t *testing.T) {
	row := func(state string, facts map[string]any) *SecRow {
		return findRow(securityRows(&secReport{Layers: []secLayer{{ID: "panel_updates", State: state, Facts: facts}}}, 0, 0, 3), "panel_updates")
	}
	if r := row("on", map[string]any{"installed": "2.0.34", "latest": "2.0.34", "autopatch": true, "autoupdate": false}); r == nil || r.Status != "ok" ||
		r.Now != "Up to date, version 2.0.34." || r.Act != "Automatic major updates are disabled (optional)." {
		t.Errorf("up to date: %+v", r)
	}
	if r := row("partial", map[string]any{"installed": "2.0.33", "latest": "2.0.34", "autopatch": false, "autoupdate": false}); r == nil || r.Status != "todo" ||
		r.Now != "Version 2.0.33 is installed, 2.0.34 is available." || !strings.HasPrefix(r.Act, "Automatic minor updates are disabled (recommended).") {
		t.Errorf("behind: %+v", r)
	}
	if r := row("warn", map[string]any{"installed": "2.0.34", "latest": "2.0.34", "autopatch": true, "autoupdate": true, "failed_log": "2.0.34.log"}); r == nil || r.Label != "At risk" ||
		!strings.HasPrefix(r.Now, "The last update did not complete successfully.") || r.Act != "See the update log 2.0.34.log in Updates." {
		t.Errorf("failed: %+v", r)
	}
}

func TestSecurityUserPasswordsRow(t *testing.T) {
	row := func(state string, facts map[string]any) *SecRow {
		return findRow(securityRows(&secReport{Layers: []secLayer{{ID: "user_passwords", State: state, Facts: facts}}}, 0, 0, 3), "user_passwords")
	}
	if r := row("on", map[string]any{"strength": 60.0, "password_breach_check": true, "twofa": false}); r == nil || r.Status != "ok" ||
		r.Now != "Minimum password strength is 60. Passwords are checked against Have I Been Pwned." || !strings.Contains(string(r.RecHTML), `href="/settings/open-panel#passwords"`) {
		t.Errorf("good: %+v", r)
	}
	if r := row("partial", map[string]any{"strength": 30.0, "password_breach_check": true}); r == nil || r.Status != "todo" || !strings.HasPrefix(r.Now, "Minimum password strength is 30, below the recommended 50.") {
		t.Errorf("weak: %+v", r)
	}
	if r := row("warn", map[string]any{"strength": 10.0, "password_breach_check": false}); r == nil || r.Label != "At risk" || !strings.Contains(r.Now, "not checked against Have I Been Pwned") {
		t.Errorf("both: %+v", r)
	}
}

func TestSecurityDefaultPHPRow(t *testing.T) {
	row := func(state string, facts map[string]any, sites int) *SecRow {
		return findRow(securityRows(&secReport{Layers: []secLayer{{ID: "default_php", State: state, Facts: facts}}}, 0, 0, sites), "default_php")
	}
	if r := row("on", map[string]any{"current": "8.5", "latest": "8.5"}, 3); r == nil || r.Status != "ok" || r.Now != "PHP 8.5 is the default, the latest version." {
		t.Errorf("latest: %+v", r)
	}
	if r := row("partial", map[string]any{"current": "8.3", "latest": "8.5"}, 3); r == nil || r.Status != "todo" || r.Now != "PHP 8.3 is the default, the latest version is 8.5." ||
		!strings.Contains(string(r.RecHTML), `href="/settings/defaults#default-php"`) {
		t.Errorf("older: %+v", r)
	}
	if r := row("on", map[string]any{"current": "8.5", "latest": "8.6", "available": false}, 3); r == nil || r.Status != "ok" || r.Now != "PHP 8.5 is the default. The latest version, 8.6, is not available on this server yet." {
		t.Errorf("latest not installed: %+v", r)
	}
	if r := row("warn", map[string]any{"current": "7.4", "latest": "8.5", "eol": true}, 3); r == nil || r.Label != "At risk" || !strings.Contains(r.Now, "end of life") {
		t.Errorf("eol: %+v", r)
	}
	if r := row("partial", map[string]any{"current": "8.3", "latest": "8.5"}, 0); r == nil || r.Status != "optional" {
		t.Errorf("no sites: %+v", r)
	}
}

func TestSecResellerAccess(t *testing.T) {
	rows := func() []SecRow {
		return securityRows(&secReport{Layers: []secLayer{{ID: "admin_access", State: "warn", Facts: map[string]any{"port": 2087.0, "port_open": true}}}}, 1, 1, 3)
	}
	r := rows()
	secResellerAccess(r, 0)
	if a := findRow(r, "admin_access"); a == nil || a.Status != "todo" || a.Optional {
		t.Errorf("no resellers stays recommended: %+v", a)
	}
	r = rows()
	secResellerAccess(r, 2)
	if a := findRow(r, "admin_access"); a == nil || a.Status != "optional" || !strings.HasPrefix(a.Rec, "Optional on this server because 2 resellers use OpenAdmin") ||
		!strings.Contains(string(a.RecHTML), `href="/security/basic_auth"`) || a.Act != "Basic Auth is disabled." {
		t.Errorf("resellers: %+v", a)
	}
}

func TestSecPTRLayer(t *testing.T) {
	orig := secLookupPTR
	t.Cleanup(func() { secLookupPTR = orig })
	ptr := map[string][]string{"203.0.113.1": {"mail.example.com."}, "203.0.113.2": {"vps-2.provider.net."}}
	secLookupPTR = func(_ context.Context, ip string) ([]string, bool, error) {
		if ip == "203.0.113.9" {
			return nil, false, errors.New("timeout")
		}
		n := ptr[ip]
		return n, n == nil, nil
	}
	ctx := context.Background()
	row := func(l secLayer) *SecRow {
		b, _ := json.Marshal(l)
		var back secLayer
		json.Unmarshal(b, &back)
		return findRow(securityRows(&secReport{Layers: []secLayer{back}}, 0, 0, 3), "ptr")
	}
	if r := row(secPTRLayer(ctx, []string{"203.0.113.1", "2001:db8::1"}, "MAIL.example.com")); r == nil || r.Status != "ok" || r.Now != "The server IP points to MAIL.example.com." {
		t.Errorf("match: %+v", r)
	}
	if r := row(secPTRLayer(ctx, []string{"203.0.113.2"}, "mail.example.com")); r == nil || r.Label != "Review" ||
		r.Now != "203.0.113.2 points to vps-2.provider.net, not mail.example.com." || r.Act != "Expected PTR record: mail.example.com." ||
		!strings.Contains(r.Rec, "set the PTR record of 203.0.113.2 to mail.example.com.") {
		t.Errorf("wrong: %+v", r)
	}
	if r := row(secPTRLayer(ctx, []string{"203.0.113.3"}, "mail.example.com")); r == nil || r.Label != "At risk" || r.Now != "No PTR record for 203.0.113.3." ||
		!strings.Contains(string(r.RecHTML), `href="/settings/general"`) || !strings.Contains(r.Rec, "PTR record of 203.0.113.3 to mail.example.com.") {
		t.Errorf("missing: %+v", r)
	}
	if r := row(secPTRLayer(ctx, []string{"203.0.113.1"}, "")); r == nil || r.Status != "todo" || !strings.Contains(r.Now, "no hostname") {
		t.Errorf("no hostname: %+v", r)
	}
	if l := secPTRLayer(ctx, []string{"203.0.113.9"}, "mail.example.com"); l.State != "unknown" {
		t.Errorf("dns error: %+v", l)
	}
	if l := secPTRLayer(ctx, nil, "mail.example.com"); l.State != "unknown" {
		t.Errorf("no ip: %+v", l)
	}
}

func TestSecClusterLayer(t *testing.T) {
	row := func(l secLayer, ok bool) *SecRow {
		if !ok {
			return nil
		}
		b, _ := json.Marshal(l)
		var back secLayer
		json.Unmarshal(b, &back)
		return findRow(securityRows(&secReport{Layers: []secLayer{back}}, 0, 0, 3), "cluster")
	}
	noPreview := func([]string) ([]cluster.Change, error) { return nil, nil }
	if _, ok := secClusterLayer(cluster.State{}, nil, noPreview); ok {
		t.Error("standalone server has no cluster row")
	}
	healthy := func() []cluster.NodeHealth {
		return []cluster.NodeHealth{{Name: "master", Online: true, Master: true}, {Name: "node2", Online: true}}
	}
	if r := row(secClusterLayer(cluster.State{Role: cluster.RoleMaster}, healthy, noPreview)); r == nil || r.Status != "ok" || r.Now != "The server is online with no problems." {
		t.Errorf("master ok: %+v", r)
	}
	down := func() []cluster.NodeHealth {
		return []cluster.NodeHealth{{Name: "master", Online: true, Master: true}, {Name: "node2", Online: false}, {Name: "node3", Online: true, DiskPct: 95}}
	}
	if r := row(secClusterLayer(cluster.State{Role: cluster.RoleMaster}, down, noPreview)); r == nil || r.Label != "At risk" || r.Now != "2 servers need attention." ||
		len(r.ActLines) != 2 || r.ActLines[0] != "node2: offline." {
		t.Errorf("master down: %+v", r)
	}
	slave := cluster.State{Role: cluster.RoleSlave, MasterName: "main", Mode: cluster.ModeFollow, LastSyncAt: time.Date(2026, 12, 14, 9, 30, 0, 0, time.Local), LastSyncMsg: "3 changes applied"}
	if r := row(secClusterLayer(slave, nil, noPreview)); r == nil || r.Status != "ok" || r.Now != "Follows the master and is up to date." ||
		r.ActLines[0] != "Last sync on 14 Dec 09:30: 3 changes applied" {
		t.Errorf("slave ok: %+v", r)
	}
	pending := func([]string) ([]cluster.Change, error) {
		return []cluster.Change{{Key: "a"}, {Key: "b", Pinned: true}}, nil
	}
	if r := row(secClusterLayer(slave, nil, pending)); r == nil || r.Status != "todo" || r.Now != "Follows the master, but 1 change is not applied yet." {
		t.Errorf("slave pending: %+v", r)
	}
	manual := slave
	manual.Mode = cluster.ModeManual
	if r := row(secClusterLayer(manual, nil, pending)); r == nil || r.Label != "Review" || !strings.HasPrefix(r.Now, "Manual mode") || !strings.Contains(string(r.RecHTML), `href="/server/cluster"`) {
		t.Errorf("slave manual: %+v", r)
	}
	broken := func([]string) ([]cluster.Change, error) { return nil, errors.New("connection refused") }
	if r := row(secClusterLayer(slave, nil, broken)); r == nil || r.Label != "At risk" || r.Now != "The master server main could not be reached." {
		t.Errorf("slave unreachable: %+v", r)
	}
}

func TestSecEOLPHPRow(t *testing.T) {
	status := map[string]phpVersionStatus{"7.4": {IsEOLVersion: true}, "8.0": {IsEOLVersion: true}, "8.4": {}}
	if _, ok := secEOLPHPRow(nil, status, nil); ok {
		t.Error("no domains, no row")
	}
	if r, _ := secEOLPHPRow(map[string]int{"8.4": 5}, status, nil); r.Status != "ok" || r.Now != "No domain uses an end-of-life PHP version." {
		t.Errorf("none: %+v", r)
	}
	counts := map[string]int{"8.4": 5, "8.0": 1, "7.4": 2}
	if r, _ := secEOLPHPRow(counts, status, map[string]int{"8.0": 1, "7.4": 2}); r.Now != "3 domains use an end-of-life PHP version. OpenPanel still adds security fixes to the image." {
		t.Errorf("all patched: %+v", r)
	}
	if r, _ := secEOLPHPRow(counts, status, map[string]int{"7.4": 1}); !strings.Contains(r.Now, "2 domains get no security fixes") ||
		strings.Join(r.ActLines, "|") != "PHP 7.4: 2 domains, 1 with security fixes by OpenPanel|PHP 8.0: 1 domain" {
		t.Errorf("some patched: %+v", r)
	}
	r, _ := secEOLPHPRow(counts, status, nil)
	if r.Status != "optional" || r.Now != "3 domains use an end-of-life PHP version." ||
		strings.Join(r.ActLines, "|") != "PHP 7.4: 2 domains|PHP 8.0: 1 domain" || !strings.Contains(string(r.RecHTML), `href="/domains"`) {
		t.Errorf("eol: %+v", r)
	}
}

func TestSecRateLimitRow(t *testing.T) {
	row := func(l secLayer, sites int) *SecRow {
		b, _ := json.Marshal(l)
		var back secLayer
		json.Unmarshal(b, &back)
		return findRow(securityRows(&secReport{Layers: []secLayer{back}}, 0, 0, sites), "web_ratelimit")
	}
	st := rateLimitStatus{Default: rateLimitDefault{PerIP: 300, PerSite: 6000}, Domains: []rateLimitRow{{Domain: "a.com", Mode: "default"}, {Domain: "b.com", Mode: "custom"}}}
	if r := row(secRateLimitLayer(st, true), 3); r == nil || r.Status != "ok" ||
		r.Now != "Enabled for all domains, by default 300 requests per minute per IP address and 6,000 per domain." || r.Act != "" ||
		!strings.Contains(string(r.RecHTML), `href="/domains/ratelimit"`) {
		t.Errorf("all on: %+v", r)
	}
	st.Domains[1].Mode = "off"
	if r := row(secRateLimitLayer(st, false), 3); r == nil || r.Label != "Review" || r.Now != "Turned off for 1 of 2 domains." ||
		r.Act != "Off: b.com. Notifications about blocked visitors are disabled." {
		t.Errorf("some off: %+v", r)
	}
	st.Domains[0].Mode = "off"
	if r := row(secRateLimitLayer(st, true), 3); r == nil || r.Label != "Disabled" {
		t.Errorf("all off: %+v", r)
	}
	if r := row(secRateLimitLayer(st, true), 0); r == nil || r.Status != "optional" {
		t.Errorf("no sites: %+v", r)
	}
}

func TestSecCloudflareLayer(t *testing.T) {
	orig := secLookupIP
	t.Cleanup(func() { secLookupIP = orig })
	dns := map[string][]string{
		"proxied.com": {"104.16.1.1", "2606:4700::1"}, "open.com": {"172.67.1.1"},
		"grey.com": {"203.0.113.5"}, "broken.com": {"203.0.113.5"},
	}
	secLookupIP = func(_ context.Context, h string) ([]string, error) {
		if ips, ok := dns[h]; ok {
			return ips, nil
		}
		return nil, errors.New("no such host")
	}
	ctx := context.Background()
	row := func(l secLayer) *SecRow {
		b, _ := json.Marshal(l)
		var back secLayer
		json.Unmarshal(b, &back)
		return findRow(securityRows(&secReport{Layers: []secLayer{back}}, 0, 0, 3), "cloudflare")
	}
	if _, ok := secCloudflareLayer(ctx, map[string]bool{"grey.com": false, "gone.com": false}); ok {
		t.Error("no Cloudflare in use, no row")
	}
	l, _ := secCloudflareLayer(ctx, map[string]bool{"proxied.com": true, "grey.com": false})
	if r := row(l); r == nil || r.Status != "ok" || r.Now != "The domain proxied through Cloudflare accepts requests only from Cloudflare." {
		t.Errorf("ok: %+v", r)
	}
	l, _ = secCloudflareLayer(ctx, map[string]bool{"proxied.com": true, "open.com": false})
	if r := row(l); r == nil || r.Label != "Review" || r.Act != "Without Cloudflare-only: open.com." {
		t.Errorf("open: %+v", r)
	}
	l, _ = secCloudflareLayer(ctx, map[string]bool{"broken.com": true, "open.com": false})
	if r := row(l); r == nil || r.Label != "At risk" || !strings.HasPrefix(r.Now, "1 domain has Cloudflare-only access enabled but is not proxied") ||
		r.Act != "Not proxied: broken.com. Without Cloudflare-only: open.com." {
		t.Errorf("broken: %+v", r)
	}
}

func TestSecHiddenFiles(t *testing.T) {
	rule := "    # block hidden files and folders except .well-known (.git, .env, .htpasswd, .user.ini...)\n    location ~ /\\.(?!well-known/) {\n        deny all;\n    }\n"
	nginx := "server {\n    listen 80;\n" + rule + "}\n\nserver {\n    listen 443 ssl;\n" + rule + "}\n"
	apache := "<VirtualHost *:80>\n    <LocationMatch \"/\\.(?!well-known/)\">\n        Require all denied\n    </LocationMatch>\n</VirtualHost>\n" +
		"<VirtualHost *:443>\n    <LocationMatch \"/\\.(?!well-known/)\">\n        Require all denied\n    </LocationMatch>\n</VirtualHost>\n"
	if b, m := secHiddenFilesMissing("nginx", nginx); b != 2 || m != 0 {
		t.Errorf("nginx: %d blocks %d missing", b, m)
	}
	if b, m := secHiddenFilesMissing("apache", apache); b != 2 || m != 0 {
		t.Errorf("apache: %d blocks %d missing", b, m)
	}
	// the https block lost its rule
	half := strings.Replace(nginx, "listen 443 ssl;\n"+rule, "listen 443 ssl;\n", 1)
	if _, m := secHiddenFilesMissing("nginx", half); m != 1 {
		t.Errorf("half: %d missing", m)
	}
	row := func(files map[string]string) *SecRow {
		b, _ := json.Marshal(secHiddenFilesLayer(files))
		var back secLayer
		json.Unmarshal(b, &back)
		return findRow(securityRows(&secReport{Layers: []secLayer{back}}, 0, 0, 3), "hidden_files")
	}
	if r := row(map[string]string{"docker_nginx_domain": nginx, "docker_openresty_domain": nginx, "docker_apache_domain": apache}); r == nil || r.Status != "ok" ||
		!strings.Contains(string(r.RecHTML), `href="/domains/vhost-templates"`) {
		t.Errorf("all good: %+v", r)
	}
	if r := row(map[string]string{"docker_nginx_domain": half, "docker_openresty_domain": nginx, "docker_apache_domain": apache}); r == nil || r.Label != "At risk" ||
		r.Now != "The Nginx template does not block hidden files in every server block, so new domains will expose them." {
		t.Errorf("nginx missing: %+v", r)
	}
	if r := row(map[string]string{"docker_nginx_domain": "server {\n}\n", "docker_apache_domain": "<VirtualHost *:80>\n</VirtualHost>\n"}); r == nil || r.Label != "Disabled" ||
		!strings.Contains(r.Now, "Apache and Nginx templates do not") {
		t.Errorf("none: %+v", r)
	}
}

func TestSecMailServices(t *testing.T) {
	rows := func(env map[string]string) []SecRow {
		b, _ := json.Marshal(secMailServiceLayers(env))
		var back []secLayer
		json.Unmarshal(b, &back)
		return securityRows(&secReport{Layers: back}, 0, 0, 3)
	}
	all := rows(map[string]string{"ENABLE_RSPAMD": "1", "ENABLE_CLAMAV": "1", "ENABLE_FAIL2BAN": "1", "ENABLE_OPENDKIM": "1", "ENABLE_OPENDMARC": "1"})
	for _, id := range []string{"mail_filter", "mail_fail2ban", "mail_auth"} {
		if r := findRow(all, id); r == nil || r.Status != "ok" {
			t.Errorf("%s all on: %+v", id, r)
		}
	}
	if r := findRow(all, "mail_filter"); r.Now != "Spam filtering with Rspamd, virus scanning with ClamAV." {
		t.Errorf("filter: %q", r.Now)
	}
	// amavis alone filters nothing
	none := rows(map[string]string{"ENABLE_AMAVIS": "1", "ENABLE_OPENDKIM": "1"})
	if r := findRow(none, "mail_filter"); r.Label != "Disabled" || !strings.Contains(string(r.RecHTML), `href="/emails/settings"`) {
		t.Errorf("filter off: %+v", r)
	}
	if r := findRow(none, "mail_fail2ban"); r.Label != "Disabled" {
		t.Errorf("fail2ban off: %+v", r)
	}
	if r := findRow(none, "mail_auth"); r.Label != "Review" || r.Now != "Outgoing email is signed with DKIM, but DMARC is not checked on incoming email." {
		t.Errorf("no dmarc: %+v", r)
	}
	sa := rows(map[string]string{"ENABLE_AMAVIS": "1", "ENABLE_SPAMASSASSIN": "1"})
	if r := findRow(sa, "mail_filter"); r.Status != "ok" || r.Act != "Virus scanning with ClamAV is disabled (optional)." {
		t.Errorf("spamassassin: %+v", r)
	}
	r, _ := secEmailRateLimitRow([]emailQuota{{Email: "a@x.com"}}, []postfwdRule{{Domain: "x.com"}})
	secPostfwdOff(&r)
	if r.Label != "At risk" || !strings.HasPrefix(r.Now, "Postfwd is disabled") {
		t.Errorf("postfwd off: %+v", r)
	}
}

// layers built in openadmin carry Go ints and string slices until they go through the cache file
func TestSecFactsGoTypes(t *testing.T) {
	f := secFacts{"n": 3, "l": []string{"a", "b"}, "f": 2.0, "a": []any{"x"}}
	if f.num("n") != 3 || f.num("f") != 2 || strings.Join(f.list("l"), ",") != "a,b" || strings.Join(f.list("a"), ",") != "x" {
		t.Errorf("facts: %d %d %v %v", f.num("n"), f.num("f"), f.list("l"), f.list("a"))
	}
	st := rateLimitStatus{Domains: []rateLimitRow{{Domain: "a.com", Mode: "off"}, {Domain: "b.com", Mode: "default"}}}
	if r := findRow(securityRows(&secReport{Layers: []secLayer{secRateLimitLayer(st, true)}}, 0, 0, 3), "web_ratelimit"); r == nil || r.Now != "Turned off for 1 of 2 domains." {
		t.Errorf("unmarshalled layer: %+v", r)
	}
}

func TestSecUserLimitsRow(t *testing.T) {
	for v, want := range map[string]bool{"0": true, "0g": true, "0 GB": true, "": true, "2g": false, "5 GB": false, "100": false, "0.5": false} {
		if secUnlimited(v) != want {
			t.Errorf("secUnlimited(%q) = %v", v, !want)
		}
	}
	limited := secPlanUsage{Name: "Standard", CPU: "2", RAM: "2g", Disk: "5 GB", Inodes: "1000000", PortMbs: "100", Users: 3}
	if _, ok := secUserLimitsRow(nil); ok {
		t.Error("no users, no row")
	}
	if r, _ := secUserLimitsRow([]secPlanUsage{limited}); r.Status != "ok" {
		t.Errorf("limited: %+v", r)
	}
	big := secPlanUsage{Name: "Unlimited", CPU: "0", RAM: "0g", Disk: "50 GB", Inodes: "0", PortMbs: "0", Users: 2}
	r, _ := secUserLimitsRow([]secPlanUsage{limited, big})
	if r.Label != "Review" || r.Now != "2 users of 5 can use all of some server resources." ||
		strings.Join(r.ActLines, "|") != "Unlimited (2 users): unlimited CPU, memory, inodes, port speed." || !strings.Contains(string(r.RecHTML), `href="/plans"`) {
		t.Errorf("unlimited: %+v", r)
	}
	// one account alone on the server may use it all
	big.Users = 1
	if r, _ := secUserLimitsRow([]secPlanUsage{big}); r.Status != "optional" || r.Now != "The only user on this server has unlimited resources." {
		t.Errorf("single user: %+v", r)
	}
}

func TestSecSortRows(t *testing.T) {
	rows := []SecRow{{ID: "user_agents"}, {ID: "custom"}, {ID: "panel_updates"}, {ID: "os_updates"}, {ID: "os"}, {ID: "firewall"}}
	secSortRows(rows)
	var ids []string
	for _, r := range rows {
		ids = append(ids, r.ID)
	}
	if got := strings.Join(ids, ","); got != "firewall,os,os_updates,panel_updates,user_agents,custom" {
		t.Errorf("order: %s", got)
	}
}

func TestSecNotificationsPaused(t *testing.T) {
	rows := []SecRow{{ID: "login_alerts", State: "on"}, {ID: "smtp_block", State: "on"}, {ID: "firewall", State: "on"}}
	for i := range rows {
		secStatus(&rows[i])
	}
	until := time.Date(2026, 12, 14, 18, 0, 0, 0, time.Local)
	secNotificationsPaused(rows, until)
	if r := rows[0]; r.Label != "Review" || r.ActLines[0] != "Notifications are paused until 14 Dec 18:00." {
		t.Errorf("login alerts: %+v", r)
	}
	// smtp restrictions still block, only the alert is silent
	if r := rows[1]; r.Status != "ok" || r.ActLines[0] != "Notifications are paused until 14 Dec 18:00." {
		t.Errorf("smtp: %+v", r)
	}
	if r := rows[2]; len(r.ActLines) != 0 {
		t.Errorf("firewall untouched: %+v", r)
	}
}

func TestSecServiceImageLayers(t *testing.T) {
	origRun, origCheck := podmanRunRunStdout, podmanCheckImageUpdateRun
	t.Cleanup(func() { podmanRunRunStdout, podmanCheckImageUpdateRun = origRun, origCheck })
	podmanRunRunStdout = func(args ...string) (string, error) {
		switch args[len(args)-1] {
		case "openadmin_mailserver":
			return "true|ghcr.io/docker-mailserver/docker-mailserver:latest\n", nil
		case "phpmyadmin":
			return "true|docker.io/library/phpmyadmin:5.2.3\n", nil
		}
		return "false|docker.io/roundcube/roundcubemail:latest\n", nil
	}
	podmanCheckImageUpdateRun = func(ref string) (bool, error) { return strings.Contains(ref, "mailserver"), nil }
	layers := secServiceImageLayers()
	if len(layers) != 2 {
		t.Fatalf("stopped roundcube has no row: %+v", layers)
	}
	b, _ := json.Marshal(layers)
	var back []secLayer
	json.Unmarshal(b, &back)
	rows := securityRows(&secReport{Layers: back}, 0, 0, 3)
	if r := findRow(rows, "image_mailserver"); r == nil || r.Label != "Review" || r.Now != "A newer image is available." ||
		!strings.Contains(r.Rec, "opencli docker-update ghcr.io/docker-mailserver/docker-mailserver:latest. It downloads the new image and recreates") ||
		!strings.Contains(r.Rec, "restart Mail server in [Services](/services)") {
		t.Errorf("mailserver: %+v", r)
	}
	if r := findRow(rows, "image_phpmyadmin"); r == nil || r.Status != "ok" || r.Now != "Up to date for tag 5.2.3. Newer versions use a different tag." {
		t.Errorf("phpmyadmin: %+v", r)
	}
}

func TestSecFTPLayer(t *testing.T) {
	row := func(conf string) *SecRow {
		return findRow(securityRows(&secReport{Layers: []secLayer{secFTPLayer(conf)}}, 0, 0, 3), "ftp")
	}
	if r := row("anonymous_enable=NO\nchroot_local_user=YES\n"); r == nil || r.Status != "ok" || r.Act != "TLS is not enabled, so FTP passwords are sent unencrypted." {
		t.Errorf("safe: %+v", r)
	}
	// commented out means vsftpd's default, which allows anonymous logins
	if r := row("#anonymous_enable=NO\nchroot_local_user=YES\nssl_enable=YES\n"); r == nil || r.Label != "At risk" || r.Now != "Anonymous logins are allowed." || r.Act != "" {
		t.Errorf("anonymous: %+v", r)
	}
	if r := row("anonymous_enable=NO\nchroot_local_user=YES\nchroot_local_user=NO\n"); r == nil || r.Label != "At risk" || !strings.Contains(r.Now, "home directory") ||
		!strings.Contains(string(r.RecHTML), `href="/services/ftp/settings"`) {
		t.Errorf("no chroot: %+v", r)
	}
}

func TestSecWithoutMail(t *testing.T) {
	rows := secWithoutMail([]SecRow{{ID: "mail_filter", Stage: "mail"}, {ID: "smtp_block", Stage: "mail"}, {ID: "rbl_server", Stage: "mail"}, {ID: "os", Stage: "server"}})
	var ids []string
	for _, r := range rows {
		ids = append(ids, r.ID)
	}
	if got := strings.Join(ids, ","); got != "smtp_block,os" {
		t.Errorf("rows: %s", got)
	}
}

func TestSecSudo(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(dir+"/sudoers.d", 0o755)
	os.WriteFile(dir+"/sudoers", []byte("Defaults env_reset\nroot\tALL=(ALL:ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n@includedir "+dir+"/sudoers.d\n"), 0o600)
	os.WriteFile(dir+"/sudoers.d/deploy", []byte("deploy ALL=(ALL) NOPASSWD: ALL\n"), 0o600)
	os.WriteFile(dir+"/sudoers.d/README", []byte("bob ALL=(ALL) ALL\n"), 0o600)
	os.WriteFile(dir+"/group", []byte("sudo:x:27:admin,bob\nwheel:x:10:\n"), 0o644)
	entries := secSudoers(dir+"/sudoers", dir+"/group")
	if len(entries) != 3 {
		t.Fatalf("entries: %+v", entries)
	}
	if r, _ := secSudoRow(entries, map[string]bool{"bob": true}); r.Label != "At risk" || r.Now != "1 OpenPanel user has sudo access: bob (group sudo)." {
		t.Errorf("panel user: %+v", r)
	}
	if r, _ := secSudoRow(entries, nil); r.Label != "Review" || r.Now != "1 account can use sudo without a password: deploy." ||
		r.ActLines[0] != "Sudo with a password: admin (group sudo), bob (group sudo)." {
		t.Errorf("nopasswd: %+v", r)
	}
	if r, _ := secSudoRow(nil, nil); r.Status != "ok" || r.Now != "Only root has sudo access." {
		t.Errorf("root only: %+v", r)
	}
}

func TestSecPanelLoginsRow(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(dir+"/home/bob/.ssh", 0o700)
	os.WriteFile(dir+"/home/bob/.ssh/authorized_keys", []byte("ssh-ed25519 AAAA bob\n"), 0o600)
	os.WriteFile(dir+"/passwd", []byte("alice:x:1001:1001::"+dir+"/home/alice:/bin/sh\nbob:x:1002:1002::"+dir+"/home/bob:/bin/sh\ncarol:x:1003:1003::"+dir+"/home/carol:/bin/sh\n"), 0o644)
	os.WriteFile(dir+"/shadow", []byte("alice:!:20000::::::\nbob:*:20000::::::\ncarol:$6$abc$def:20000::::::\n"), 0o600)
	users := map[string]bool{"alice": true, "bob": true, "carol": true}
	r, ok := secPanelLoginsRow(users, dir+"/shadow", dir+"/passwd")
	if !ok || r.Label != "At risk" || r.Now != "1 OpenPanel user has a password for the server: carol. 1 OpenPanel user has an SSH key for the server: bob." {
		t.Errorf("logins: %+v", r)
	}
	if r, _ := secPanelLoginsRow(map[string]bool{"alice": true}, dir+"/shadow", dir+"/passwd"); r.Status != "ok" {
		t.Errorf("locked: %+v", r)
	}
	if _, ok := secPanelLoginsRow(nil, dir+"/shadow", dir+"/passwd"); ok {
		t.Error("no users, no row")
	}
}

func TestSecStatusOKAdvice(t *testing.T) {
	r := SecRow{ID: "sudo", State: "on", Rec: "Remove sudo access for OpenPanel users."}
	secStatus(&r)
	if string(r.RecHTML) != "No action needed." {
		t.Errorf("ok row still tells what to fix: %q", r.RecHTML)
	}
	r = SecRow{ID: "sudo", State: "warn", Rec: "Remove sudo access for OpenPanel users."}
	secStatus(&r)
	if string(r.RecHTML) != "Remove sudo access for OpenPanel users." {
		t.Errorf("at risk keeps the advice: %q", r.RecHTML)
	}
	r = SecRow{ID: "not_listed", State: "on"}
	secStatus(&r)
	if string(r.RecHTML) != "No action needed." {
		t.Errorf("fallback: %q", r.RecHTML)
	}
}

func TestSecDocsKeysAreRows(t *testing.T) {
	src, err := os.ReadFile("security_center.go")
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?:add\(|ID: )"([a-z0-9_]+)"`).FindAllStringSubmatch(string(src), -1) {
		ids[m[1]] = true
	}
	for id, p := range secDocs {
		if !ids[id] {
			t.Errorf("secDocs has %q, no row has that ID", id)
		}
		if !strings.HasPrefix(p, "/docs/") || !strings.HasSuffix(p, "/") {
			t.Errorf("%s: %q isn't a docs path", id, p)
		}
	}
	r := SecRow{ID: "ptr", State: "off"}
	secStatus(&r)
	if r.Docs != "https://openpanel.com/docs/articles/email/reverse-dns-ptr-record/" {
		t.Errorf("ptr docs: %q", r.Docs)
	}
}

func TestCheckAgainNoteWhileASettingIsChecked(t *testing.T) {
	resetSecCache(t)
	origWait := secRecheckWait
	secRecheckWait = time.Millisecond
	done := make(chan struct{})
	secRecheck.Lock()
	secRecheck.done = done
	secRecheck.Unlock()
	t.Cleanup(func() {
		secRecheckWait = origWait
		secRecheck.Lock()
		secRecheck.done = nil
		secRecheck.Unlock()
		close(done)
	})
	for _, full := range []bool{false, true} {
		secCache.Lock()
		secCache.report, secCache.at = &secReport{Layers: []secLayer{{ID: "waf", State: "on"}}}, time.Now()
		secCache.running, secCache.manual = full, full
		secCache.Unlock()
		w := httptest.NewRecorder()
		(&SecurityCenter{Sessions: auth.NewManager("test-secret", false)}).ServeSecurityCenter(w, httptest.NewRequest(http.MethodGet, "/security/center", nil))
		if got := strings.Contains(w.Body.String(), "Checking all security features."); got != full {
			t.Errorf("full check %v: all features note shown %v", full, got)
		}
	}
	secCache.Lock()
	secCache.running, secCache.manual = false, false
	secCache.Unlock()
}
