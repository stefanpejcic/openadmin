package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"openadmin/internal/auth"
)

func TestSecSnuffleupagusModes(t *testing.T) {
	compose := `services:
  php-fpm-8.3:
    image: openpanel/php-fpm:8.3
    volumes:
      - ./sites:/var/www
      - /etc/openpanel/php/snuffleupagus/enforce.ini:/usr/local/etc/php/conf.d/zz-snuffleupagus.ini:ro
  php-fpm-8.2:
    volumes:
      - /etc/openpanel/php/snuffleupagus/simulation.ini:/usr/local/etc/php/conf.d/zz-snuffleupagus.ini:ro
  php-fpm-7.4:
    image: openpanel/php-fpm:7.4
  mysql:
    volumes:
      - /etc/openpanel/php/snuffleupagus/enforce.ini:/usr/local/etc/php/conf.d/zz-snuffleupagus.ini:ro
`
	got := secSnuffleupagusModes(compose)
	want := map[string]string{"8.3": "block", "8.2": "log", "7.4": "off"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for v, m := range want {
		if got[v] != m {
			t.Errorf("PHP %s: got %q, want %q", v, got[v], m)
		}
	}
}

func TestSecSnuffleupagusRow(t *testing.T) {
	if _, ok := secSnuffleupagusRow(true, nil, ""); ok {
		t.Error("no row when the panel db can't be read")
	}
	r, _ := secSnuffleupagusRow(false, map[string]map[string]string{}, "")
	if r.Status != "optional" || !strings.Contains(r.Now, "opencli update --force") {
		t.Errorf("not installed: %+v", r)
	}
	accounts := map[string]map[string]string{
		"anna": {"8.3": "block", "8.2": "off"},
		"ben":  {"8.3": "log"},
		"cara": {"8.3": "off"},
	}
	r, _ = secSnuffleupagusRow(true, accounts, "# mine\nsp.disable_function.function(\"mail\").drop();\n")
	if r.Status != "ok" || r.Now != "Blocks for 1 account, off for 1 account, log only for 1 account." {
		t.Errorf("mixed: %q %q", r.Status, r.Now)
	}
	if strings.Join(r.ActLines, "|") != "Block: anna|Log only: ben|Server rules of your own: 1 rule.|Users see the calls it caught on their PHP page." {
		t.Errorf("activity: %q", r.ActLines)
	}
	r, _ = secSnuffleupagusRow(true, map[string]map[string]string{"ben": {"8.3": "log"}}, "")
	if r.State != "partial" || r.Status != "optional" {
		t.Errorf("log only should be partial and optional: %+v", r)
	}
	r, _ = secSnuffleupagusRow(true, map[string]map[string]string{"cara": {"8.3": "off"}}, "")
	if r.Now != "Off for every account." {
		t.Errorf("off: %q", r.Now)
	}
}

func TestSecVulnAffects(t *testing.T) {
	for _, c := range []struct {
		detail, version string
		affected, known bool
		fixed           string
	}{
		{"vulnerable >= v4.4.0, fixed in v5.8.8; vulnerable >= v4.4.0, fixed in v6.1.3", "5.4.0", true, true, "5.8.8"},
		{"vulnerable >= v4.4.0, fixed in v5.8.8; vulnerable >= v4.4.0, fixed in v6.1.3", "5.8.8", false, true, ""},
		{"vulnerable >= v4.4.0, fixed in v5.8.8; vulnerable >= v4.4.0, fixed in v6.1.3", "6.0.1", true, true, "6.1.3"},
		{"vulnerable >= 5.7.0, fixed in v5.8.6; vulnerable None, fixed in v6.0.0", "5.4.0", false, true, ""},
		{"vulnerable >= 5.7.0, fixed in v5.8.6; vulnerable None, fixed in v6.0.0", "5.8.0", true, true, "5.8.6"},
		{"vulnerable >= v4.4.0, fixed in v5.8.8", "6.2.0", false, true, ""},
		{"vulnerable >= 1.22, < 1.31, fixed in 1.31", "1.21", false, true, ""},
		{"vulnerable >= 1.22, < 1.31, fixed in 1.31", "1.24", true, true, "1.31"},
		{"vulnerable v1.16.0 to v1.17.0, fixed in v1.17.1", "1.17.0", true, true, "1.17.1"},
		{"vulnerable <=1.29.1, fixed in ?", "1.29.1", true, true, ""},
		{"vulnerable >= 1.1.0-rc.1, < 1.3.7, fixed in 1.3.7; vulnerable >= 1.4.0-rc.1, < 1.4.4, fixed in 1.4.4", "1.4.4", false, true, ""},
		{"version not pinned, check", "5.4.0", false, false, ""},
	} {
		a, k, f := secVulnAffects(c.detail, c.version)
		if a != c.affected || k != c.known || f != c.fixed {
			t.Errorf("%q on %s: got %v %v %q, want %v %v %q", c.detail, c.version, a, k, f, c.affected, c.known, c.fixed)
		}
	}
}

func TestSecVulnRow(t *testing.T) {
	if r := secVulnRow(nil, nil, nil); r.Status != "unknown" {
		t.Errorf("no feed should be unknown: %+v", r)
	}
	findings := []secVulnFinding{
		{ID: "CVE-1", Component: "Podman", Severity: "CRITICAL", Status: "open", Detail: "vulnerable >= v4.4.0, fixed in v5.8.8"},
		{ID: "CVE-2", Component: "crun", Severity: "MEDIUM", Status: "open", Detail: "vulnerable < 1.31, fixed in 1.31"},
		{ID: "CVE-3", Component: "Podman", Severity: "HIGH", Status: "open", Detail: "version not pinned, check"},
		{ID: "CVE-4", Component: "Podman", Severity: "HIGH", Status: "fixed", Detail: "vulnerable >= v4.4.0, fixed in v5.8.8"},
		{ID: "CVE-5", Component: "Docker Engine", Severity: "HIGH", Status: "open", Detail: "vulnerable < 29.10.1, fixed in 29.10.1"},
	}
	r := secVulnRow(findings, map[string]string{"Podman": "5.4.0", "crun": "1.24"}, nil)
	if r.Label != "At risk" || r.Now != "2 known issues affect the container runtime on this server." {
		t.Errorf("affected: %q %q", r.Label, r.Now)
	}
	if strings.Join(r.ActLines, "|") != "Podman 5.4.0: CVE-1 (critical), fixed in 5.8.8.|crun 1.24: CVE-2 (medium), fixed in 1.31.|1 more advisory has no version range yet, see openpanel.com." {
		t.Errorf("activity: %q", r.ActLines)
	}
	r = secVulnRow(findings, map[string]string{"Podman": "5.8.8", "crun": "1.31"}, nil)
	if r.Status != "ok" || r.Now != "No known critical, high or medium issue affects Podman 5.8.8, crun 1.31." {
		t.Errorf("patched: %q %q", r.Status, r.Now)
	}
	// triaged as not_affected: named, but no warning
	findings[0].Status, findings[1].Status = "not_affected", "not_affected"
	r = secVulnRow(findings, map[string]string{"Podman": "4.9.3", "crun": "1.14.1"}, map[string][]string{"crun": {"CVE-2"}})
	if r.Status != "ok" || r.Now != "No known critical, high or medium issue in Podman 4.9.3, crun 1.14.1 puts accounts or the server at risk." {
		t.Errorf("not affected: %q %q", r.Status, r.Now)
	}
	if !strings.HasPrefix(r.ActLines[0], "1 advisory matches the installed versions") || !strings.Contains(r.ActLines[0], ": CVE-1. ") {
		t.Errorf("not affected activity: %q", r.ActLines)
	}
	findings[1].Status = "open"
	if r = secVulnRow(findings, map[string]string{"Podman": "4.9.3", "crun": "1.14.1"}, nil); r.Status == "ok" || !strings.HasPrefix(r.ActLines[0], "crun 1.14.1: CVE-2") {
		t.Errorf("an open one still counts: %q %q", r.Status, r.ActLines)
	}
}

func TestSecurityCenterAreas(t *testing.T) {
	resetSecCache(t)
	orig := securityStatusRun
	securityStatusRun = func(ctx context.Context, idle bool) (string, error) { return securityCenterTestJSON, nil }
	t.Cleanup(func() { securityStatusRun = orig })
	refreshSecurityStatus(true)
	waitSecIdle(t)

	s := &SecurityCenter{Sessions: auth.NewManager("test-secret", false)}
	w := httptest.NewRecorder()
	s.ServeSecurityCenter(w, httptest.NewRequest(http.MethodGet, "/security/center", nil))
	body := w.Body.String()
	for _, want := range []string{`role="listbox"`, `data-g="firewall"`, `id="sc-p-firewall"`, `id="sc-c-firewall"`, `href="/security/firewall"`, "Why it matters", "What we recommend", `id="sc-c-known_vulns"`, "Waiting for the vulnerability feed", "<svg"} {
		if !strings.Contains(body, want) {
			t.Errorf("page is missing %q", want)
		}
	}
	// every area is on the page at once, the list only scrolls to them
	if strings.Contains(body, `x-show="sel===`) {
		t.Error("areas are still shown one at a time")
	}
	if strings.Contains(body, "sc-more") || strings.Contains(body, `data-id="firewall"`) {
		t.Error("the old one-row-per-check list is still there")
	}
}

func TestSecGroups(t *testing.T) {
	row := func(id, status, label string) SecRow {
		return SecRow{ID: id, Name: id, Now: id + " now", Status: status, Label: label}
	}
	rows := []SecRow{
		row("firewall", "ok", "OK"), row("flood", "ok", "OK"), row("blocklists", "optional", "Optional"),
		row("ssh", "todo", "At risk"), row("ftp", "ok", "OK"), row("sudo", "todo", "Review"),
		row("crowdsec", "unknown", "Unknown"),
		row("something_new", "todo", "Disabled"),
	}
	secs := secGroups(rows)
	got := map[string]SecGroup{}
	n := 0
	for _, s := range secs {
		for _, g := range s.Groups {
			got[g.ID] = g
			n += len(g.Rows)
		}
	}
	if n != len(rows) {
		t.Fatalf("%d of %d rows made it onto the page", n, len(rows))
	}
	if len(secs) != 2 || secs[0].Title != "Security tools" || secs[1].Title != "Hardening" {
		t.Errorf("sections: %+v", secs)
	}
	if _, ok := got["php"]; ok {
		t.Error("an area with no rows should be left out")
	}
	fw := got["firewall"]
	if fw.Label != "OK" || fw.Sub != "2 OK, 1 optional." || fw.Count != "2 OK · 1 optional" || fw.Open != "" {
		t.Errorf("firewall: %q %q %q open %q", fw.Label, fw.Sub, fw.Count, fw.Open)
	}
	lg := got["logins"]
	if lg.Label != "At risk" || lg.Rows[0].ID != "ssh" || lg.Rows[1].ID != "sudo" || lg.Open != "ssh" || lg.Sub != "ssh and sudo need attention." {
		t.Errorf("logins should lead with its problems: %q %q open %q, %v", lg.Label, lg.Sub, lg.Open, lg.Rows)
	}
	if lg.Rows[0].StatusIcon == "" || lg.Rows[0].Tone != "risk" || lg.Rows[1].Tone != "todo" {
		t.Errorf("check tones: %q %q", lg.Rows[0].Tone, lg.Rows[1].Tone)
	}
	if cs := got["crowdsec"]; cs.Label != "Unknown" || cs.Sub != "crowdsec now" {
		t.Errorf("crowdsec: %q %q", cs.Label, cs.Sub)
	}
	if o := got["other"]; len(o.Rows) != 1 || o.Rows[0].ID != "something_new" || o.Label != "Review" {
		t.Errorf("a row no area lists should land in Other: %+v", o)
	}
	for _, d := range secGroupDefs {
		if secIcons[d.icon] == "" {
			t.Errorf("area %s has no icon %q", d.id, d.icon)
		}
	}
}

func TestSnuffleupagusAccountsReadsHomes(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mock.ExpectQuery("SELECT username, server FROM users").WillReturnRows(sqlmock.NewRows([]string{"username", "server"}).
		AddRow("anna", "anna").AddRow("ben", "default").AddRow("evil", "../etc").AddRow("nohome", "nohome"))
	root := t.TempDir()
	orig := SecHomeRoot
	SecHomeRoot = root
	t.Cleanup(func() { SecHomeRoot = orig })
	write := func(ctx, body string) {
		if err := os.MkdirAll(filepath.Join(root, ctx), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, ctx, "docker-compose.yml"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("anna", "services:\n  php-fpm-8.3:\n    volumes:\n      - /etc/openpanel/php/snuffleupagus/enforce.ini:/usr/local/etc/php/conf.d/zz-snuffleupagus.ini:ro\n")
	write("ben", "services:\n  php-fpm-8.2:\n    image: x\n")
	got := (&SecurityCenter{MySQL: db}).snuffleupagusAccounts()
	if len(got) != 2 || got["anna"]["8.3"] != "block" || got["ben"]["8.2"] != "off" {
		t.Errorf("got %v", got)
	}
}

func TestSecVulnFeedSurvivesRestart(t *testing.T) {
	resetSecCache(t)
	secVulnFeedRun = func(context.Context) ([]secVulnFinding, error) {
		return []secVulnFinding{{ID: "CVE-1", Component: "Podman", Severity: "HIGH", Status: "open", Detail: "vulnerable < 5.8.8, fixed in 5.8.8"}}, nil
	}
	secVulnVersionsRun = func(context.Context) map[string]string { return map[string]string{"Podman": "5.8.2"} }
	secVulnData()
	for i := 0; i < 200; i++ {
		if _, err := os.Stat(SecVulnCachePath); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	// a restart empties memory and the network is gone
	secVulnCache.Lock()
	secVulnCache.findings, secVulnCache.versions, secVulnCache.at, secVulnCache.next, secVulnCache.loaded = nil, nil, time.Time{}, time.Time{}, false
	secVulnCache.Unlock()
	secVulnFeedRun = func(context.Context) ([]secVulnFinding, error) { return nil, context.Canceled }
	f, v, p := secVulnData()
	if r := secVulnRow(f, v, p); r.Label != "At risk" {
		t.Errorf("saved feed not used after restart: %q %q", r.Label, r.Now)
	}
}

func TestSecParsePHPIni(t *testing.T) {
	ini := `[PHP]
; display_errors = On
display_errors = Off
allow_url_include = "On" ; someone turned it on
disable_functions = passthru, System
display_errors = 1
`
	p := secParsePHPIni("anna", "8.3", ini)
	if !p.DisplayErrors || !p.URLInclude || strings.Join(p.Disabled, ",") != "passthru,system" {
		t.Errorf("got %+v", p)
	}
	for v, on := range map[string]bool{"Off": false, "0": false, "stderr": false, "": false, "On": true, "stdout": true, "TRUE": true} {
		if secIniOn(v) != on {
			t.Errorf("secIniOn(%q) = %v", v, !on)
		}
	}
	if p := secParsePHPIni("ben", "8.2", "disable_functions =\n"); p.Disabled != nil {
		t.Errorf("empty list should be empty: %v", p.Disabled)
	}
}

func TestSecPHPIniRows(t *testing.T) {
	inis := []secPHPIni{
		{User: "anna", Version: "8.3", DisplayErrors: true, Disabled: []string{"system"}},
		{User: "anna", Version: "8.4", DisplayErrors: true, Disabled: []string{"passthru"}},
		{User: "ben", Version: "8.2", URLInclude: true},
		{User: "carol", Version: "8.3"},
	}
	snuffle := map[string]map[string]string{"ben": {"8.2": "block"}}

	r, ok := secDisplayErrorsRow(inis)
	if !ok || r.Label != "Review" || r.Now != "Errors are shown to visitors for 1 account." || r.ActLines[0] != "On for: anna (8.3, 8.4)." {
		t.Errorf("display errors: %q %q %v", r.Label, r.Now, r.ActLines)
	}
	r, _ = secURLIncludeRow(inis)
	if r.Label != "At risk" || r.ActLines[0] != "On for: ben (8.2)." {
		t.Errorf("url include: %q %v", r.Label, r.ActLines)
	}
	r, _ = secDisabledFunctionsRow(inis, snuffle)
	if r.Label != "Optional" || r.Now != "2 accounts block shell functions, 1 account doesn't." {
		t.Errorf("disabled functions: %q %q", r.Label, r.Now)
	}

	clean := []secPHPIni{{User: "anna", Version: "8.3", Disabled: []string{"system"}}}
	if r, _ := secDisplayErrorsRow(clean); r.Label != "OK" {
		t.Errorf("all off should be OK, got %q", r.Label)
	}
	if r, _ := secDisabledFunctionsRow(clean, nil); r.Label != "OK" || r.Now != "Every account blocks shell functions." {
		t.Errorf("all guarded: %q %q", r.Label, r.Now)
	}
	// one loose version is enough to leave the account open
	loose := []secPHPIni{{User: "anna", Version: "8.3", Disabled: []string{"system"}}, {User: "anna", Version: "8.4"}}
	if r, _ := secDisabledFunctionsRow(loose, nil); r.Now != "No account blocks shell functions, the PHP default." {
		t.Errorf("loose: %q", r.Now)
	}
	broken := []secPHPIni{{User: "dave", Version: "8.3", Disabled: []string{"exec", "system"}}}
	if r, _ := secDisabledFunctionsRow(broken, nil); r.Label != "Review" || !strings.Contains(r.ActLines[0], "dave (8.3)") {
		t.Errorf("disabling exec breaks PHP-FPM and isn't optional: %q %v", r.Label, r.ActLines)
	}
	if _, ok := secDisplayErrorsRow(nil); ok {
		t.Error("no database, no row")
	}
}

func TestPHPInisReadsHomes(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mock.ExpectQuery("SELECT u.username, u.server, d.php_version FROM domains d JOIN users u").WillReturnRows(sqlmock.NewRows([]string{"username", "server", "php_version"}).
		AddRow("anna", "anna", "8.3").AddRow("anna", "anna", "8.3").AddRow("ben", "default", "8.2").
		AddRow("evil", "../etc", "8.3").AddRow("sneaky", "sneaky", "../../etc/x").AddRow("nofile", "nofile", "8.1"))
	root := t.TempDir()
	orig := SecHomeRoot
	SecHomeRoot = root
	t.Cleanup(func() { SecHomeRoot = orig })
	for ctx, body := range map[string]string{"anna": "display_errors = On\n", "ben": "allow_url_include = On\n"} {
		if err := os.MkdirAll(filepath.Join(root, ctx, "php.ini"), 0o755); err != nil {
			t.Fatal(err)
		}
		v := map[string]string{"anna": "8.3", "ben": "8.2"}[ctx]
		if err := os.WriteFile(filepath.Join(root, ctx, "php.ini", v+".ini"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	got := (&SecurityCenter{MySQL: db}).phpInis()
	if len(got) != 2 || got[0].User != "anna" || !got[0].DisplayErrors || got[1].User != "ben" || !got[1].URLInclude {
		t.Errorf("got %+v", got)
	}
}

func TestSecVulnRowSkipsBackportedFixes(t *testing.T) {
	findings := []secVulnFinding{
		{ID: "CVE-2026-1", Component: "Podman", Severity: "HIGH", Status: "open", Detail: "vulnerable < 5.8.8, fixed in 5.8.8"},
		{ID: "CVE-2026-2", Component: "Podman", Severity: "MEDIUM", Status: "open", Detail: "vulnerable < 5.8.6, fixed in 5.8.6"},
	}
	v := map[string]string{"Podman": "5.8.2"}
	// the distro package says it carries the fix for the high one
	r := secVulnRow(findings, v, map[string][]string{"Podman": {"CVE-2026-1"}, "crun": {"CVE-2026-2"}})
	if r.Label != "Review" || !strings.Contains(r.Now, "1 medium issue") || !strings.Contains(strings.Join(r.ActLines, "\n"), "1 advisory is left out") {
		t.Errorf("a changelog fix should drop only its own advisory: %q %q %v", r.Label, r.Now, r.ActLines)
	}
	if strings.Contains(strings.Join(r.ActLines, "\n"), "CVE-2026-1 ") {
		t.Errorf("patched advisory is still listed: %v", r.ActLines)
	}
	r = secVulnRow(findings, v, map[string][]string{"Podman": {"CVE-2026-1", "CVE-2026-2"}})
	if r.Label != "OK" {
		t.Errorf("everything patched should be OK, got %q %q", r.Label, r.Now)
	}
}

func TestSecVulnHostRefreshAndRetry(t *testing.T) {
	resetSecCache(t)
	calls := 0
	secVulnFeedRun = func(context.Context) ([]secVulnFinding, error) {
		calls++
		return []secVulnFinding{{ID: "CVE-2026-1", Component: "Podman", Severity: "HIGH", Status: "open", Detail: "vulnerable < 5.8.8, fixed in 5.8.8"}}, nil
	}
	version := "5.8.2"
	secVulnVersionsRun = func(context.Context) map[string]string { return map[string]string{"Podman": version} }
	wait := func() {
		t.Helper()
		for i := 0; i < 300; i++ {
			secVulnCache.Lock()
			busy := secVulnCache.fetching
			secVulnCache.Unlock()
			if !busy {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("feed fetch never finished")
	}
	secVulnData()
	wait()
	if r := secVulnRow(secVulnData()); r.Label != "At risk" {
		t.Fatalf("want At risk on the old version, got %q %q", r.Label, r.Now)
	}
	// the admin updates podman and checks again, the feed is still fresh
	version = "5.8.8"
	secVulnRefreshHost(context.Background())
	if r := secVulnRow(secVulnData()); r.Label != "OK" || calls != 1 {
		t.Errorf("a check should pick up the new version without another download: %q, %d downloads", r.Label, calls)
	}
	// a failed download keeps the old feed and comes back in minutes, not a day
	secVulnFeedRun = func(context.Context) ([]secVulnFinding, error) { return nil, context.Canceled }
	secVulnCache.Lock()
	secVulnCache.next = time.Time{}
	secVulnCache.Unlock()
	secVulnData()
	wait()
	secVulnCache.Lock()
	kept, soon := secVulnCache.findings != nil, time.Until(secVulnCache.next) < 20*time.Minute
	secVulnCache.Unlock()
	if !kept || !soon {
		t.Errorf("after a failed download: feed kept %v, retry soon %v", kept, soon)
	}
}

func TestSecReadTenantFile(t *testing.T) {
	dir := t.TempDir()
	real := filepath.Join(dir, "real.ini")
	if err := os.WriteFile(real, []byte("display_errors = On\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if b, err := secReadTenantFile(real, 1<<20); err != nil || string(b) != "display_errors = On\n" {
		t.Errorf("plain file: %q %v", b, err)
	}
	if b, _ := secReadTenantFile(real, 7); string(b) != "display" {
		t.Errorf("should stop at the cap, got %q", b)
	}
	link := filepath.Join(dir, "link.ini")
	if err := os.Symlink(real, link); err != nil {
		t.Skip("no symlinks here")
	}
	if _, err := secReadTenantFile(link, 1<<20); err == nil {
		t.Error("a symlink planted by the account must not be followed")
	}
	if _, err := secReadTenantFile(dir, 1<<20); err == nil {
		t.Error("a directory is not a file")
	}
}
