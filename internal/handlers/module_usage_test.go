package handlers

import (
	"context"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	sqlmock "github.com/DATA-DOG/go-sqlmock"

	"openadmin/internal/auth"
	"openadmin/internal/config"
	"openadmin/internal/webtemplates"
)

// scratchUsage has mark, philip (suspended) and ana, ana opted out, and user 9 was deleted
func scratchUsage(t *testing.T, on bool) (*Modules, sqlmock.Sqlmock) {
	t.Helper()
	withScratchModulesPaths(t)
	dir := t.TempDir()
	origDir, origReport, origHome, origSaved, origShare := UsageStatsDir, UsageReportDir, usageStatsHomeDir, savedUsageStatsRun, savedUsageShareRun
	t.Cleanup(func() {
		UsageStatsDir, UsageReportDir, usageStatsHomeDir, savedUsageStatsRun, savedUsageShareRun = origDir, origReport, origHome, origSaved, origShare
	})
	savedUsageShareRun = func() string { return "off" }
	UsageStatsDir, usageStatsHomeDir = filepath.Join(dir, "usage"), filepath.Join(dir, "home")
	UsageReportDir = filepath.Join(dir, "report")
	savedUsageStatsRun = func() bool { return on }
	os.MkdirAll(UsageStatsDir, 0o755)
	os.MkdirAll(filepath.Join(usageStatsHomeDir, "ana"), 0o755)
	os.WriteFile(filepath.Join(usageStatsHomeDir, "ana", usageStatsOptOutFile), nil, 0o644)
	os.WriteFile(ModulesConfigFilePath, []byte(`enabled_modules="dns,ftp,mysql,pgadmin,ai_assistant"`+"\n"), 0o644)
	os.WriteFile(ModulesFeaturesJSONPath, []byte(`[
		{"name":"dns","title":"DNS","link":"/dns","type":"community","description":""},
		{"name":"ftp","title":"FTP accounts","link":"/ftp","type":"community","description":""},
		{"name":"mysql","title":"MySQL","link":"/mysql","type":"community","description":""},
		{"name":"pgadmin","title":"pgAdmin","link":"/postgresql/pgadmin","type":"community","description":""},
		{"name":"crons","title":"Cronjobs","link":"/cronjobs","type":"community","description":""},
		{"name":"ai_assistant","title":"AI Assistant","link":"","type":"community","description":""}]`), 0o644)

	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return &Modules{MySQL: db}, mock
}

func expectUsageAccounts(mock sqlmock.Sqlmock) {
	mock.ExpectQuery("SELECT u.id, u.username").WillReturnRows(sqlmock.NewRows([]string{"id", "username", "server", "owner", "feature_set"}).
		AddRow(1, "mark", "mark", "", "default").
		AddRow(2, "SUSPENDED_20261201101010_philip", "philip", "", "default").
		AddRow(3, "ana", "ana", "", "default").
		AddRow(4, "rita", "rita", "reseller1", "default"))
}

func writeUsageDay(t *testing.T, day time.Time, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(UsageStatsDir, day.Format(time.DateOnly)+".json"), []byte(body), 0o640); err != nil {
		t.Fatal(err)
	}
}

func TestUsageReportAddsUpDays(t *testing.T) {
	m, mock := scratchUsage(t, true)
	now := time.Now()
	writeUsageDay(t, now, `{"dns":{"1":{"session":[3,1,0],"jwt":[2,2,0]},"3":{"session":[50,0,0]},"9":{"session":[7,0,0]}},"dashboard":{"1":{"session":[20,0,0]}}}`)
	writeUsageDay(t, now.AddDate(0, 0, -6), `{"dns":{"2":{"session":[1,0,0]}},"ftp":{"1":{"session":[0,0,4]}}}`)
	writeUsageDay(t, now.AddDate(0, 0, -7), `{"mysql":{"1":{"session":[9,0,0]}}}`)
	writeUsageDay(t, now.AddDate(0, 0, -1), `{broken`)

	expectUsageAccounts(mock)
	u := usageLastDays(m.MySQL, 7, nil)
	if u == nil || u.Days != 2 || u.Active != 2 || !slices.Equal(u.OptedOut, []string{"ana"}) || len(u.Features) != 2 {
		t.Fatalf("report %+v", u)
	}
	dns := u.Features[0]
	if dns.Title != "DNS" || dns.Uses != 6 || dns.Writes != 3 || !slices.Equal(dns.Users, []string{"mark", "philip"}) {
		t.Fatalf("dns %+v", dns)
	}
	// a page that only crashed was never used
	if ftp := u.Features[1]; ftp.Errors != 4 || len(ftp.Users) != 0 {
		t.Fatalf("ftp %+v", ftp)
	}
}

// the panel owns the folder, a link in it must not make root read something else
func TestUsageDayIsNotReadThroughALink(t *testing.T) {
	scratchUsage(t, true)
	other := filepath.Join(t.TempDir(), "other.json")
	os.WriteFile(other, []byte(`{"dns":{"1":{"session":[3,1,0]}}}`), 0o600)
	os.Symlink(other, filepath.Join(UsageStatsDir, "2026-12-01.json"))
	if d, _ := readUsageDay("2026-12-01"); d != nil {
		t.Errorf("read through a link: %v", d)
	}
}

func TestUsageWarningText(t *testing.T) {
	for _, c := range []struct {
		users          []string
		optedOut, days int
		want           string
	}{
		{[]string{"mark"}, 0, 7, "This feature was used by 1 user (mark) in the last 7 days."},
		{[]string{"a", "b"}, 1, 1, "This feature was used by 2 users (a, b) in the last day. 1 user has opted out of usage stats."},
		{[]string{"a", "b", "c", "d", "e", "f"}, 2, 3, "This feature was used by 6 users (a, b, c, d, e and 1 more) in the last 3 days. 2 users have opted out of usage stats."},
	} {
		if got := usageWarning(c.users, c.optedOut, c.days); got != c.want {
			t.Errorf("got %q, want %q", got, c.want)
		}
	}
}

func TestModulesPageWarnsAboutUsedModules(t *testing.T) {
	for _, on := range []bool{true, false} {
		m, mock := scratchUsage(t, on)
		writeUsageDay(t, time.Now(), `{"dns":{"1":{"session":[3,1,0]}},"crons":{"1":{"session":[1,0,0]}}}`)
		if on {
			expectUsageAccounts(mock)
		}
		srv, client := newModulesTestServer(t, m)
		resp, err := client.Get(srv.URL + "/settings/modules")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		want := 0
		if on {
			// crons is off already, nothing to warn about
			want = 1
		}
		if n := strings.Count(string(body), "This feature was used by 1 user (mark) in the last day. 1 user has opted out"); n != want {
			t.Errorf("on=%v: %d warnings, want %d", on, n, want)
		}
		if err := mock.ExpectationsWereMet(); err != nil {
			t.Error(err)
		}
	}
}

func TestUsageWarningsKeepToTheFeatureSet(t *testing.T) {
	m, mock := scratchUsage(t, true)
	writeUsageDay(t, time.Now(), `{"dns":{"1":{"session":[3,1,0]},"4":{"session":[1,0,0]}}}`)
	expectUsageAccounts(mock)
	features := []map[string]interface{}{{"name": "dns"}}
	addUsageWarnings(m.MySQL, features, func(a usageAccount) bool { return a.owner == "reseller1" })
	if features[0]["usage"] != "This feature was used by 1 user (rita) in the last day." {
		t.Fatalf("got %v", features[0]["usage"])
	}
}

func TestSummaryUsageForDay(t *testing.T) {
	m, mock := scratchUsage(t, true)
	day := time.Now().AddDate(0, 0, -1)
	if summaryUsageFor(m.MySQL, day) != nil {
		t.Fatal("no file for that day")
	}
	writeUsageDay(t, day, `{"dns":{"1":{"session":[3,1,0]},"2":{"session":[1,0,2]}},"ftp":{"2":{"session":[0,0,5]}}}`)
	expectUsageAccounts(mock)
	u := summaryUsageFor(m.MySQL, day)
	if u == nil || u.Active != 2 || u.OptedOut != 1 || len(u.Features) != 1 || len(u.Failing) != 2 || u.Failing[0].Title != "FTP accounts" {
		t.Fatalf("usage %+v", u)
	}
}

func TestFeatureTitlesNameEveryModule(t *testing.T) {
	scratchUsage(t, true)
	titles := featureTitles()
	if titles["websites"] != "Websites" || titles["dns"] != "DNS" {
		t.Errorf("titles %v", titles)
	}
}

func TestSaveUsageStats(t *testing.T) {
	scratchUsage(t, false)
	orig := setUsageStatsRun
	t.Cleanup(func() { setUsageStatsRun = orig })
	var set []string
	setUsageStatsRun = func(v string) { set = append(set, v) }
	for _, v := range []string{"", "off", "yes"} {
		if saveUsageStats(v) {
			t.Errorf("%q changed it", v)
		}
	}
	if !saveUsageStats("on") || !slices.Equal(set, []string{"on"}) {
		t.Fatalf("set %v", set)
	}
}

func TestSaveUsageShare(t *testing.T) {
	scratchUsage(t, true)
	orig := setUsageShareRun
	t.Cleanup(func() { setUsageShareRun = orig })
	for _, c := range []struct{ saved, stats, share, want string }{
		{"", "on", "on", "on"},
		{"", "on", "off", "off"},
		{"", "off", "on", ""},
		{"on", "off", "on", "off"},
		{"on", "on", "on", ""},
		{"off", "on", "", ""},
		{"on", "", "off", ""},
	} {
		set := ""
		savedUsageShareRun = func() string { return c.saved }
		setUsageShareRun = func(v string) { set = v }
		if changed := saveUsageShare(c.stats, c.share); set != c.want || changed != (c.want != "") {
			t.Errorf("%+v: set %q, changed %v", c, set, changed)
		}
	}
}

func TestUsageNotice(t *testing.T) {
	scratchUsage(t, true)
	origShare, origSeen := setUsageShareRun, UsageNoticeSeenFile
	t.Cleanup(func() { setUsageShareRun, UsageNoticeSeenFile = origShare, origSeen })
	if err := os.MkdirAll(UsageReportDir, 0o755); err != nil {
		t.Fatal(err)
	}
	idFile := filepath.Join(UsageReportDir, "install_id")
	for _, c := range []struct {
		answer, wantShare string
		code              int
		seen, id          bool
	}{
		{"on", "on", 303, true, true},
		{"off", "off", 303, true, false},
		{"", "on", 400, false, true},
		{"yes", "on", 400, false, true},
	} {
		share := "on"
		savedUsageShareRun = func() string { return share }
		setUsageShareRun = func(v string) { share = v }
		UsageNoticeSeenFile = filepath.Join(t.TempDir(), "seen")
		if err := os.WriteFile(idFile, []byte("id"), 0o600); err != nil {
			t.Fatal(err)
		}
		if !showUsageNotice() {
			t.Fatal("no notice before the first answer")
		}
		req := httptest.NewRequest("POST", "/dashboard/usage-consent", strings.NewReader("share="+c.answer))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		(&General{Sessions: auth.NewManager("test-secret", false)}).HandleUsageConsent(rec, req)
		if rec.Code != c.code || share != c.wantShare {
			t.Errorf("%+v: %d share %q", c, rec.Code, share)
		}
		if showUsageNotice() == c.seen {
			t.Errorf("%+v: notice shown again: %v", c, showUsageNotice())
		}
		if _, err := os.Stat(idFile); (err == nil) != c.id {
			t.Errorf("%+v: random ID kept: %v", c, err == nil)
		}
	}
	// nothing to say on a server that doesn't share
	savedUsageShareRun = func() string { return "" }
	UsageNoticeSeenFile = filepath.Join(t.TempDir(), "seen")
	if showUsageNotice() {
		t.Error("notice without sharing")
	}
}

func TestUsageNoticeCustomize(t *testing.T) {
	scratchUsage(t, true)
	dir := t.TempDir()
	oldConf, oldSeen, oldNotif, oldIP, oldFlag := OpenpanelSettingsConfigPath, UsageNoticeSeenFile, NotificationsConfigPath, chromeSite.PublicIP, OpenpanelSettingsRestartFlagPath
	t.Cleanup(func() {
		panelReloadJobs.Wait()
		OpenpanelSettingsConfigPath, UsageNoticeSeenFile, NotificationsConfigPath, chromeSite.PublicIP, OpenpanelSettingsRestartFlagPath = oldConf, oldSeen, oldNotif, oldIP, oldFlag
	})
	OpenpanelSettingsConfigPath, UsageNoticeSeenFile = filepath.Join(dir, "openpanel.config"), filepath.Join(dir, "seen")
	NotificationsConfigPath, OpenpanelSettingsRestartFlagPath = filepath.Join(dir, "notifications.ini"), filepath.Join(dir, "flag")
	chromeSite.PublicIP = "185.7.32.109"
	os.WriteFile(NotificationsConfigPath, []byte("[DEFAULT]\nrbl=no\n"), 0o600)
	os.WriteFile(OpenpanelSettingsConfigPath, []byte("[PANEL]\nusage_stats=on\nusage_stats_share=on\npublic_ip_url=https://ip.openpanel.com\ncountry_url=https://geo.example.com/\neol_url=https://api.openpanel.com/eol/\nimage_versions=yes\npagespeed_check=key\n[USERS]\nusername=kept\npassword_breach_check=yes\n"), 0o600)
	// the public IP lookup sends nothing, Docker Hub, an own country service and mail blocklists aren't ours, they stay as they are
	req := httptest.NewRequest("POST", "/dashboard/usage-consent", strings.NewReader("share=custom&shown=public_ip_url&shown=eol_url&shown=suffix_list&shown=image_versions&privacy_suffix_list=yes&privacy_rbl=no"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	(&General{Sessions: auth.NewManager("test-secret", false)}).HandleUsageConsent(rec, req)
	cfg := config.Load(OpenpanelSettingsConfigPath)
	for key, want := range map[string]string{"country_url": "https://geo.example.com/", "eol_url": "off", "public_ip_url": "https://ip.openpanel.com", "image_versions": "yes", "suffix_list": "", "vulnerability_check": "", "usage_stats": "on", "usage_stats_share": "off", "pagespeed_check": "key"} {
		if got := cfg.Get("PANEL", key, ""); got != want {
			t.Errorf("%s: got %q, want %q", key, got, want)
		}
	}
	if rec.Code != 303 || rec.Header().Get("Location") != "/dashboard" || cfg.Get("USERS", "username", "") != "kept" || cfg.Get("USERS", "password_breach_check", "") != "yes" {
		t.Errorf("%d %v", rec.Code, cfg)
	}
	if _, err := os.Stat(UsageNoticeSeenFile); err != nil {
		t.Error("the notice would come back")
	}
}

func TestDashboardShowsUsageNotice(t *testing.T) {
	for _, show := range []bool{true, false} {
		var data dashboardPageData
		if show {
			data.UsageNotice = &usageNotice{PrivacyServices: ourServices(config.Data{}), Facts: otherServiceFacts}
		}
		out, err := webtemplates.RenderToString("dashboard.html", data)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, `id="usage-consent"`) != show {
			t.Errorf("show %v", show)
		}
		for _, field := range []string{"usage_stats_share", "privacy_country_url", "privacy_screenshots", "privacy_temporary_links", "privacy_vulnerability_check", "privacy_eol_url"} {
			if strings.Contains(out, `name="`+field+`"`) != show {
				t.Errorf("show %v: field %s", show, field)
			}
		}
		// services of others and those that get nothing are only in Settings
		for _, field := range []string{"privacy_public_ip_url", "privacy_suffix_list", "privacy_cloudflare_ranges", "privacy_favicons", "privacy_image_versions", "privacy_rbl", "password_breach_check", "gravatar", "pagespeed_check"} {
			if strings.Contains(out, `name="`+field+`"`) {
				t.Errorf("show %v: field %s", show, field)
			}
		}
	}
}

func TestUsageReportPreview(t *testing.T) {
	orig := usageReportPreviewRun
	t.Cleanup(func() { usageReportPreviewRun = orig })
	for _, c := range []struct {
		out  string
		err  error
		code int
		want string
	}{
		{`{"schema": 1}`, nil, 200, `{"schema": 1}`},
		{"", os.ErrNotExist, 502, "opencli usage-report --dry-run"},
	} {
		usageReportPreviewRun = func(context.Context) ([]byte, error) { return []byte(c.out), c.err }
		rec := httptest.NewRecorder()
		(&General{}).ServeUsageReportPreview(rec, httptest.NewRequest("GET", "/settings/general/usage-report", nil))
		if rec.Code != c.code || !strings.Contains(rec.Body.String(), c.want) {
			t.Errorf("%d %s", rec.Code, rec.Body)
		}
	}
}
