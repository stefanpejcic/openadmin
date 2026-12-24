package handlers

import (
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openadmin/internal/webtemplates"
)

func TestPanelPagePath(t *testing.T) {
	for _, c := range []struct{ uri, user, want string }{
		{"/dashboard", "alice", "/dashboard"},
		{"/domains/log/example.com?page=2", "alice", "/domains/log/*"},
		{"/domains/log/example.com/raw", "alice", "/domains/log/*/raw"},
		{"/files/shop.com/wp content/x", "alice", "/files/*"},
		{"/files", "alice", "/files"},
		{"/files.trash/old", "alice", "/files.trash/*"},
		{"/api/file-manager/edit-file/a/b.php", "alice", "/api/file-manager/edit-file/*"},
		{"/sites/42/clone", "alice", "/sites/*/clone"},
		{"/php/8.3/options", "alice", "/php/*/options"},
		{"/emails/edit/bob@example.com", "alice", "/emails/edit/*"},
		{"/mysql/import/alice_shop", "alice", "/mysql/import/*"},
		{"/git/site.json?domain=a.com", "alice", "/git/site.json"},
		{"/reset_password/REDACTED", "-", "/reset_password/*"},
		{"/containers/image/change/postgresql", "alice", "/containers/image/change/postgresql"},
		{"/postgresql/remote_postgresql_settings", "alice", "/postgresql/remote_postgresql_settings"},
		{"/services/php-fpm", "-", "/services/php-fpm"},
	} {
		if got := panelPagePath(c.uri, c.user); got != c.want {
			t.Errorf("panelPagePath(%q) = %q, want %q", c.uri, got, c.want)
		}
	}
}

func panelLogLine(at time.Time, user, request, status string) string {
	return at.Format(time.RFC3339) + ` 1.2.3.4 ` + user + ` session "` + request + ` HTTP/1.1" ` + status + ` 120 3.1ms "Mozilla/5.0 \" 500 "` + "\n"
}

func TestSummaryPanelErrorsFor(t *testing.T) {
	dir := t.TempDir()
	orig := PanelAccessLog
	t.Cleanup(func() { PanelAccessLog = orig })
	PanelAccessLog = filepath.Join(dir, "access.log")

	at := time.Date(2026, 12, 21, 10, 0, 0, 0, time.Local)
	// debian and rhel name the rotated file differently, a second rotation the same day is already compressed
	os.WriteFile(PanelAccessLog, []byte(
		panelLogLine(at, "alice", "GET /domains/log/a.com", "500")+
			panelLogLine(at, "alice", "GET /dashboard", "200")+
			panelLogLine(at.AddDate(0, 0, 1), "alice", "GET /domains/log/a.com", "500")+
			"not a log line \" 500 \n"), 0o600)
	os.WriteFile(PanelAccessLog+".1", []byte(
		panelLogLine(at.Add(4*time.Hour), "bob", `GET /domains/log/b.com?q=\"x\"`, "500")+
			panelLogLine(at.AddDate(0, 0, -1), "bob", "GET /domains/log/b.com", "500")), 0o600)
	// the same moment written in another zone still belongs to the server's day
	os.WriteFile(PanelAccessLog+"-20261221", []byte(panelLogLine(at.In(time.FixedZone("x", 9*3600)), "-", "POST /login", "502")), 0o600)
	f, err := os.Create(PanelAccessLog + "-20261221.2.gz")
	if err != nil {
		t.Fatal(err)
	}
	zw := gzip.NewWriter(f)
	zw.Write([]byte(panelLogLine(at.Add(time.Hour), "alice", "GET /domains/log/c.com", "500")))
	zw.Close()
	f.Close()

	e := summaryPanelErrorsFor("2026-12-21", 8)
	if e == nil || e.Total != 4 || e.Accounts != 2 || len(e.Pages) != 2 || e.MorePages != 0 || e.Link != "/services/logs?log_name=OpenPanel+Error+Log" {
		t.Fatalf("errors: %+v", e)
	}
	if p := e.Pages[0]; p.Path != "/domains/log/*" || p.Count != 3 || p.Status != "500" || p.Last != "14:00" || p.UsersLabel() != "alice, bob" {
		t.Errorf("the same page for different domains is one row: %+v", p)
	}
	if p := e.Pages[1]; p.Path != "/login" || p.Method != "POST" || p.Status != "502" || p.Accounts != 0 {
		t.Errorf("a request without a login has no account: %+v", p)
	}
	if e = summaryPanelErrorsFor("2026-12-21", 1); len(e.Pages) != 1 || e.MorePages != 1 || e.Total != 4 {
		t.Errorf("cut list: %+v", e)
	}
	if summaryPanelErrorsFor("2026-12-25", 8) != nil {
		t.Error("a day without errors should be nil")
	}
}

func TestPanelErrorsOnPageAndEmail(t *testing.T) {
	day := &summaryDay{PanelErrors: &summaryPanelErrors{Total: 1204, Accounts: 5, MorePages: 2, Link: "/_cluster/open?node=n2", Pages: []summaryPanelError{
		{Method: "GET", Path: "/x/<b>", Status: "500", Count: 1200, Last: "14:05", Users: []string{"alice", "bob", "carol"}, Accounts: 5}}}}
	days := []summaryServerDay{{Name: "s1.example.com", Day: day}}
	wants := []string{"Panel errors", "1,204 requests failed for 5 accounts", "alice, bob, carol and 2 more", "GET /x/&lt;b&gt;", "1,200"}

	page, err := webtemplates.RenderToString("dashboard_summary.html", dashboardPageData{Summary: &serverSummary{Date: "2026-12-21", Accounts: 1}, SummaryDays: days})
	if err != nil {
		t.Fatal(err)
	}
	email, err := webtemplates.RenderToString("email_daily_system_report.html", map[string]interface{}{"Title": "t", "Hostname": "s1", "AdminURL": "https://s1:2087/", "Days": days, "Multi": false})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range wants {
		if !strings.Contains(page, want) {
			t.Errorf("page is missing %q", want)
		}
		if !strings.Contains(email, want) {
			t.Errorf("email is missing %q", want)
		}
	}
	if !strings.Contains(page, `href="/_cluster/open?node=n2"`) {
		t.Error("the log link should be the one of the server the errors are from")
	}
	clean, err := webtemplates.RenderToString("dashboard_summary.html", dashboardPageData{Summary: &serverSummary{Date: "2026-12-21", Accounts: 1}, SummaryDays: []summaryServerDay{{Name: "s1", Day: &summaryDay{Health: &summaryHealth{Runs: 1}}}}})
	if err != nil || strings.Contains(clean, "Panel errors") {
		t.Errorf("no section on a day without errors: %v", err)
	}
}
