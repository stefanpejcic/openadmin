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
	"openadmin/internal/webtemplates"
)

// scratchUsage has mark, philip (suspended) and ana, ana opted out, and user 9 was deleted
func scratchUsage(t *testing.T, on bool) (*Modules, sqlmock.Sqlmock) {
	t.Helper()
	withScratchModulesPaths(t)
	dir := t.TempDir()
	origDir, origHome, origSaved, origShare := UsageStatsDir, usageStatsHomeDir, savedUsageStatsRun, savedUsageShareRun
	t.Cleanup(func() {
		UsageStatsDir, usageStatsHomeDir, savedUsageStatsRun, savedUsageShareRun = origDir, origHome, origSaved, origShare
	})
	savedUsageShareRun = func() string { return "off" }
	UsageStatsDir, usageStatsHomeDir = filepath.Join(dir, "usage"), filepath.Join(dir, "home")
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

func TestUsageConsent(t *testing.T) {
	scratchUsage(t, false)
	origStats, origShare, origFlag := setUsageStatsRun, setUsageShareRun, GeneralOpenpanelRestartFlagPath
	t.Cleanup(func() {
		setUsageStatsRun, setUsageShareRun, GeneralOpenpanelRestartFlagPath = origStats, origShare, origFlag
	})
	GeneralOpenpanelRestartFlagPath = filepath.Join(t.TempDir(), "restart")
	for _, c := range []struct {
		answer, stats, wantStats, wantShare string
		code                                int
	}{
		{"on", "off", "on", "on", 303},
		{"on", "on", "on", "on", 303},
		{"off", "off", "off", "off", 303},
		{"off", "on", "on", "off", 303},
		{"", "off", "off", "", 400},
		{"yes", "off", "off", "", 400},
	} {
		stats, share := c.stats, ""
		savedUsageStatsRun = func() bool { return stats == "on" }
		savedUsageShareRun = func() string { return share }
		setUsageStatsRun = func(v string) { stats = v }
		setUsageShareRun = func(v string) { share = v }
		if !askUsageShare() {
			t.Fatal("not asked before the first answer")
		}
		req := httptest.NewRequest("POST", "/dashboard/usage-consent", strings.NewReader("share="+c.answer))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		rec := httptest.NewRecorder()
		(&General{Sessions: auth.NewManager("test-secret", false)}).HandleUsageConsent(rec, req)
		if rec.Code != c.code || stats != c.wantStats || share != c.wantShare {
			t.Errorf("%+v: %d stats %q share %q", c, rec.Code, stats, share)
		}
		if askUsageShare() != (c.wantShare == "") {
			t.Errorf("%+v: asked again: %v", c, askUsageShare())
		}
	}
}

func TestDashboardShowsUsageConsent(t *testing.T) {
	for _, ask := range []bool{true, false} {
		out, err := webtemplates.RenderToString("dashboard.html", dashboardPageData{AskUsageShare: ask})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, `id="usage-consent"`) != ask {
			t.Errorf("ask %v", ask)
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
