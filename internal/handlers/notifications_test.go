package handlers

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openadmin/internal/auth"
)

func withScratchNotificationsLog(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	orig := NotificationsLogPath
	NotificationsLogPath = filepath.Join(dir, "notifications.log")
	t.Cleanup(func() { NotificationsLogPath = orig })
	return NotificationsLogPath
}

func newNotificationsMux(n *Notifications) *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /notifications", n.ServeView)
	mux.HandleFunc("POST /notifications/delete/{line_number}", n.HandleDelete)
	mux.HandleFunc("POST /notifications/mark_as_read/{line_number}", n.HandleMarkAsRead)
	return mux
}

func TestNotificationsViewCreatesLogIfMissing(t *testing.T) {
	path := withScratchNotificationsLog(t)
	n := &Notifications{}
	srv := httptest.NewServer(newNotificationsMux(n))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/notifications?output=json")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("expected the log file to be created: %v", err)
	}
}

func TestNotificationsViewSortsNewestFirst(t *testing.T) {
	path := withScratchNotificationsLog(t)
	os.WriteFile(path, []byte(`{"time":"2026-01-01 10:00:00","status":"unread","title":"first"}`+"\n"+
		`{"time":"2026-01-02 10:00:00","status":"unread","title":"second"}`+"\n"+
		`{"time":"2026-01-03 10:00:00","status":"unread","title":"third"}`+"\n"), 0644)

	n := &Notifications{}
	srv := httptest.NewServer(newNotificationsMux(n))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/notifications?output=json")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.HasPrefix(string(body), `[{"id":"","time":"2026-01-03`) {
		t.Fatalf("expected newest-first order, got %s", truncate(string(body)))
	}
}

func TestNotificationsViewRendersHTMLForEachMessageKind(t *testing.T) {
	path := withScratchNotificationsLog(t)
	os.WriteFile(path, []byte(strings.Join([]string{
		`{"time":"2026-01-01 10:00:00","status":"unread","severity":"warning","category":"resources","title":"High Memory Usage!","message":"RAM usage is 50%.","details":{"kind":"ram","percent":50,"used_mb":4096,"total_mb":8192,"processes":"pid1 proc1\npid2 proc2"}}`,
		`{"time":"2026-01-01 11:00:00","status":"unread","severity":"warning","category":"resources","title":"High CPU Usage!","message":"CPU usage is 80%.","details":{"kind":"cpu","percent":80,"processes":"pid3 proc3"}}`,
		`{"time":"2026-01-01 12:00:00","status":"read","severity":"warning","category":"resources","title":"OOM Alert","message":"1 user process(es) killed by OOM today.","details":{"kind":"oom","system":["sys line"],"users":[{"username":"alice","entries":["alice line"]}]}}`,
		`{"time":"2026-01-01 13:00:00","status":"unread","severity":"warning","category":"resources","title":"Running out of Disk Space!","message":"Disk usage is 90%.","details":{"kind":"disk","percent":90,"partitions":"/dev/sda1 90%\n/dev/sdb1 10%"}}`,
		`{"time":"2026-01-01 14:00:00","status":"unread","severity":"info","category":"update","title":"OpenPanel updated successfully!","message":"OpenPanel updated to version 2.0.12.","details":{"log_file":"/var/log/openpanel/updates/2.0.12.log"}}`,
		`{"time":"2026-01-01 15:30:00","status":"unread","severity":"warning","category":"resources","title":"High System Load!","message":"Load average is 27.2.","details":{"kind":"load","load":"27.2","crashlog":"/var/log/openpanel/admin/crashlog/1788526911.txt"}}`,
		`{"time":"2026-01-01 16:00:00","last_seen":"2026-01-01 16:20:00","count":5,"status":"read","severity":"critical","category":"service","title":"OpenPanel container not running!","message":"Container openpanel was not running.\n\nLast log lines:\nboom","resolved_at":"2026-01-01 16:25:00"}`,
		"2026-01-01 17:00:00 UNREAD Old format MESSAGE: Just a plain message",
	}, "\n")+"\n"), 0644)

	n := &Notifications{Sessions: auth.NewManager("test-secret", false)}
	srv := httptest.NewServer(newNotificationsMux(n))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/notifications")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, truncate(string(body)))
	}
	got := string(body)
	for _, want := range []string{
		"4 of 8 GB", `stroke-dasharray="50 100"`, "pid1 proc1\npid2 proc2",
		`aria-label="CPU usage"`, `stroke-dasharray="80 100"`,
		"User processes: alice", "alice line", "sys line",
		`stroke-dasharray="90 100"`, "/dev/sda1 90%\n/dev/sdb1 10%",
		"View update log", `/settings/updates/log/?log_name=2.0.12.log`,
		"View crashlog", `/services/crashlogs/log/?log_name=1788526911.txt`,
		"Resolved after 25m", "5× · last 2026-01-01 16:20:00", "Container openpanel was not running.", "Show log", ">boom</pre>",
		"Critical", "Warning", "Info", "Just a plain message",
		`<option value="resources">Resources</option>`, "Unread (6)", "Resolved (1)", "Critical (1)",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected page to contain %q, got %s", want, truncate(got))
		}
	}
}

func TestNotificationsUpdateAvailableLinksToUpdateNow(t *testing.T) {
	path := withScratchNotificationsLog(t)
	os.WriteFile(path, []byte(`{"time":"2026-01-01 10:00:00","status":"unread","severity":"info","category":"update","title":"New OpenPanel update is available","message":"Installed version: 2.0.13 | Available version: 2.0.14"}`+"\n"), 0644)

	n := &Notifications{Sessions: auth.NewManager("test-secret", false)}
	srv := httptest.NewServer(newNotificationsMux(n))
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/notifications")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), `href="/settings/updates#update-now" class="nt-manage`) || !strings.Contains(string(body), `href="/settings/notifications#update"`) {
		t.Fatalf("expected Update Now in the row menu, got %s", truncate(string(body)))
	}
	// the link lives only in the menu now, no separate arrow next to it
	if strings.Contains(string(body), `title="Update Now"`) {
		t.Fatal("the arrow link next to the menu should be gone")
	}
}

func TestNotificationsDeleteSpecificLine(t *testing.T) {
	path := withScratchNotificationsLog(t)
	os.WriteFile(path, []byte("line1\nline2\nline3\n"), 0644)

	n := &Notifications{Sessions: auth.NewManager("test-secret", false)}
	srv := httptest.NewServer(newNotificationsMux(n))
	defer srv.Close()

	// line_number=1 is the newest / last physical line in the file ("line3")
	resp, err := http.Post(srv.URL+"/notifications/delete/1", "application/x-www-form-urlencoded", strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	remaining, _ := os.ReadFile(path)
	if strings.Contains(string(remaining), "line3") {
		t.Fatalf("expected line3 to be deleted, got %q", remaining)
	}
	if !strings.Contains(string(remaining), "line1") || !strings.Contains(string(remaining), "line2") {
		t.Fatalf("expected line1 and line2 to survive, got %q", remaining)
	}
}

func TestNotificationsDeleteAll(t *testing.T) {
	path := withScratchNotificationsLog(t)
	os.WriteFile(path, []byte("line1\nline2\n"), 0644)

	n := &Notifications{Sessions: auth.NewManager("test-secret", false)}
	srv := httptest.NewServer(newNotificationsMux(n))
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/notifications/delete/0", "application/x-www-form-urlencoded", strings.NewReader("command=delete_all"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	remaining, _ := os.ReadFile(path)
	if strings.TrimSpace(string(remaining)) != "" {
		t.Fatalf("expected an empty log after delete_all, got %q", remaining)
	}
}

func TestNotificationsDeleteInvalidLineNumberRejected(t *testing.T) {
	path := withScratchNotificationsLog(t)
	os.WriteFile(path, []byte("line1\n"), 0644)

	n := &Notifications{Sessions: auth.NewManager("test-secret", false)}
	srv := httptest.NewServer(newNotificationsMux(n))
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/notifications/delete/99", "application/x-www-form-urlencoded", strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for an out-of-range line number, got %d", resp.StatusCode)
	}

	remaining, _ := os.ReadFile(path)
	if !strings.Contains(string(remaining), "line1") {
		t.Fatalf("expected the log to be untouched, got %q", remaining)
	}
}

func TestNotificationsMarkAsReadSpecificLine(t *testing.T) {
	path := withScratchNotificationsLog(t)
	os.WriteFile(path, []byte("2026-01-01 UNREAD a\n2026-01-02 UNREAD b\n"), 0644)

	n := &Notifications{Sessions: auth.NewManager("test-secret", false)}
	srv := httptest.NewServer(newNotificationsMux(n))
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/notifications/mark_as_read/1", "application/x-www-form-urlencoded", strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	remaining, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimRight(string(remaining), "\n"), "\n")
	if !strings.Contains(lines[1], "READ b") || strings.Contains(lines[1], "UNREAD") {
		t.Fatalf("expected the last line to be marked READ, got %q", remaining)
	}
	if !strings.Contains(lines[0], "UNREAD") {
		t.Fatalf("expected the first line to remain UNREAD, got %q", remaining)
	}
}

func TestNotificationsMarkAllAsRead(t *testing.T) {
	path := withScratchNotificationsLog(t)
	os.WriteFile(path, []byte(`{"status":"unread","title":"a","extra":"kept"}`+"\n2026-01-01 10:00:00 UNREAD b MESSAGE: x\n"), 0644)

	n := &Notifications{Sessions: auth.NewManager("test-secret", false)}
	srv := httptest.NewServer(newNotificationsMux(n))
	defer srv.Close()

	resp, err := http.Post(srv.URL+"/notifications/mark_as_read/0", "application/x-www-form-urlencoded", strings.NewReader("command=mark_all_as_read"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	remaining, _ := os.ReadFile(path)
	if strings.Contains(string(remaining), "unread") || strings.Contains(string(remaining), "UNREAD") {
		t.Fatalf("expected no unread entries left, got %q", remaining)
	}
	if !strings.Contains(string(remaining), `"extra":"kept"`) {
		t.Fatalf("expected fields the page doesn't know about to be kept, got %q", remaining)
	}
}

func withScratchSentinelSnapshots(t *testing.T) string {
	t.Helper()
	orig := SentinelSnapshotsPath
	SentinelSnapshotsPath = filepath.Join(t.TempDir(), "sentinel_snapshots.jsonl")
	t.Cleanup(func() { SentinelSnapshotsPath = orig })
	return SentinelSnapshotsPath
}

func TestLastSentinelCheckMissingFile(t *testing.T) {
	withScratchSentinelSnapshots(t)
	if got := lastSentinelCheck(time.Now()); got.Ran {
		t.Fatalf("expected no check without a snapshots file, got %+v", got)
	}
}

func TestLastSentinelCheckRecent(t *testing.T) {
	path := withScratchSentinelSnapshots(t)
	os.WriteFile(path, []byte(`{"ts":"2026-09-24 10:00:00","status":0,"pass":18,"warn":0,"fail":0}`+"\n"+`{"ts":"2026-09-24 10:05:00","status":2,"pass":16,"warn":1,"fail":2}`+"\n"), 0644)
	now := time.Now()
	os.Chtimes(path, now.Add(-3*time.Minute), now.Add(-3*time.Minute))

	got := lastSentinelCheck(now)
	if !got.Ran || got.Stale || got.Ago != "3m ago" {
		t.Fatalf("unexpected check info: %+v", got)
	}
}

func TestLastSentinelCheckStale(t *testing.T) {
	path := withScratchSentinelSnapshots(t)
	os.WriteFile(path, []byte(`{"pass":1,"warn":0,"fail":0}`+"\n"), 0644)
	now := time.Now()
	os.Chtimes(path, now.Add(-2*time.Hour), now.Add(-2*time.Hour))

	got := lastSentinelCheck(now)
	if !got.Stale || got.Ago != "2h 0m ago" {
		t.Fatalf("expected a stale check 2h ago, got %+v", got)
	}
}

func TestNotificationsViewShowsLastCheck(t *testing.T) {
	withScratchNotificationsLog(t)
	path := withScratchSentinelSnapshots(t)
	os.WriteFile(path, []byte(`{"pass":18,"warn":1,"fail":0}`+"\n"), 0644)

	rec := httptest.NewRecorder()
	(&Notifications{Sessions: auth.NewManager("test-secret", false)}).ServeView(rec, httptest.NewRequest("GET", "/notifications", nil))
	body := rec.Body.String()
	if !strings.Contains(body, "Last check: just now") || strings.Contains(body, "18 pass") {
		t.Fatalf("expected the last check line in the page, got:\n%s", body)
	}
}

func TestNotificationsViewDetailTogglesNeedNoAlpinePerRow(t *testing.T) {
	path := withScratchNotificationsLog(t)
	os.WriteFile(path, []byte(
		`{"time":"2026-01-01 10:00:00","status":"unread","title":"ram","details":{"kind":"ram","percent":91,"processes":"PID 1 bash"}}`+"\n"+
			`{"time":"2026-01-01 10:01:00","status":"unread","title":"disk","details":{"kind":"disk","percent":95,"partitions":"/dev/sda1 95%"}}`+"\n"+
			`{"time":"2026-01-01 10:02:00","status":"unread","title":"oom","message":"killed","details":{"kind":"oom","system":["mysqld"]}}`+"\n"+
			`{"time":"2026-01-01 10:03:00","status":"unread","title":"plain","message":"summary line\nmore text"}`+"\n"), 0644)

	srv := httptest.NewServer(newNotificationsMux(&Notifications{Sessions: auth.NewManager("test-secret", false)}))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/notifications")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	page := string(body)
	if n := strings.Count(page, `class="nt-switch`); n != 3 {
		t.Fatalf("expected a toggle for each of the 3 with a long output, got %d", n)
	}
	for _, want := range []string{"Show snapshot", "Show partitions", "Show kernel log", "PID 1 bash", "/dev/sda1 95%", "mysqld", "more text"} {
		if !strings.Contains(page, want) {
			t.Fatalf("expected %q on the page", want)
		}
	}
	if strings.Contains(page, `x-text="open ?`) {
		t.Fatal("a detail toggle still goes through Alpine")
	}
}

func TestNotificationsViewFiltersAndPages(t *testing.T) {
	path := withScratchNotificationsLog(t)
	var lines []string
	for i := 0; i < 250; i++ {
		sev, title := "info", "Routine check"
		if i%50 == 0 {
			sev, title = "critical", "Disk failing"
		}
		lines = append(lines, `{"time":"2026-01-01 10:00:00","status":"unread","severity":"`+sev+`","title":"`+title+`","message":"m"}`)
	}
	os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0644)
	n := &Notifications{Sessions: auth.NewManager("test-secret", false)}
	srv := httptest.NewServer(newNotificationsMux(n))
	defer srv.Close()

	get := func(q string) string {
		resp, err := http.Get(srv.URL + "/notifications" + q)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return string(body)
	}
	// a row in the list and its opened version next to it
	rows := func(got string) int {
		if a, b := strings.Count(got, "<tr data-n="), strings.Count(got, "<article hidden data-n="); a != b {
			t.Errorf("%d rows but %d opened versions", a, b)
		}
		return strings.Count(got, "<tr data-n=")
	}
	if got := get(""); rows(got) != 100 || !strings.Contains(got, `aria-current="page" class="inline-flex size-8`) || !strings.Contains(got, `aria-label="Next page"`) {
		t.Errorf("first page should hold 100 of 250, got %d", rows(got))
	}
	if got := get("?page=3"); rows(got) != 50 {
		t.Errorf("last page should hold the remaining 50, got %d", rows(got))
	}
	if got := get("?severity=critical"); rows(got) != 5 || strings.Contains(got, "Routine check") {
		t.Errorf("severity filter should only keep the 5 critical ones, got %d", rows(got))
	}
	if got := get("?q=disk"); rows(got) != 5 {
		t.Errorf("search should match the title, got %d", rows(got))
	}
}

func TestNotificationLogLinkBackupGoesToLogViewer(t *testing.T) {
	orig := LogPathsFile
	LogPathsFile = filepath.Join(t.TempDir(), "log_paths.json")
	t.Cleanup(func() { LogPathsFile = orig })
	os.WriteFile(LogPathsFile, []byte(`{"OpenAdmin Backups Log":"/var/log/openpanel/admin/docker-backup.log"}`), 0644)

	text, href := notificationLogLink("/var/log/openpanel/admin/docker-backup.log")
	if text != "View log" || href != "/services/logs?log_name=OpenAdmin+Backups+Log" {
		t.Fatalf("got %q %q", text, href)
	}
	text, href = notificationLogLink(filepath.Join(UpdateLogsDir, "2.0.12.log"))
	if text != "View update log" || href != "/settings/updates/log/?log_name=2.0.12.log" {
		t.Fatalf("got %q %q", text, href)
	}
}

func TestNotificationPageLinks(t *testing.T) {
	cases := []struct {
		n    Notification
		href string
	}{
		{Notification{Title: "Rate limit reached"}, "/domains/ratelimit"},
		{Notification{Title: "Mail delivery problems", Message: "Mail log for Nov 22: 89 received"}, "/emails/reports"},
		{Notification{Title: "Mail delivery problems", Message: "The mail server (openadmin_mailserver) is not running"}, "/services"},
		{Notification{Title: "Large mail queue!"}, "/emails/queue"},
		{Notification{Title: "High SWAP usage!"}, "/server/swap"},
		{Notification{Title: "High traffic from 1.2.3.4 "}, "/security/firewall"},
		{Notification{Title: "Admin stefan accessed from new IP: 1.2.3.4"}, "/administrators/activity/stefan"},
		{Notification{Title: "User stefan is close to the disk limit", Source: "user_quota"}, "/users/stefan"},
		{Notification{Title: "User account username changed", Source: "user_rename", Message: "Username for user account 'old' has been changed to: 'new'."}, "/users/new"},
		{Notification{Title: "Domain name example.com suspended", Source: "domains_status"}, "/domains/example.com"},
		{Notification{Title: "Custom SSL set for domain", Source: "domains_ssl", Message: "Custom SSL is set for domain name: 'example.com' owned by OpenPanel user 'bob'."}, "/domains/example.com/ssl"},
		{Notification{Title: "FTP account deleted", Source: "ftp_delete"}, "/services/ftp"},
		{Notification{Title: "OpenAdmin port changed", Source: "admin_port"}, ""},
		{Notification{Title: "Something else"}, ""},
	}
	for _, c := range cases {
		if _, href := notificationPageLink(c.n); href != c.href {
			t.Errorf("%q: got %q, want %q", c.n.Title, href, c.href)
		}
	}
}

func TestNotificationSettingKeys(t *testing.T) {
	cases := map[string]Notification{
		"ratelimit":     {Title: "Rate limit reached", Source: "sentinel"},
		"swap":          {Title: "SWAP cleared — now 0%", Source: "sentinel"},
		"attack":        {Title: "High traffic from 1.2.3.4 ", Source: "sentinel"},
		"limit":         {Title: "OOM Alert - stefan", Source: "sentinel"},
		"service_caddy": {Title: "caddy container restarted", Source: "sentinel", Category: "service"},
		"services":      {Title: "Dead/required user containers started", Source: "sentinel", Category: "service"},
		"mail_queue":    {Title: "Large mail queue!", Source: "sentinel", Category: "security"},
		"user_quota":    {Title: "User stefan is close to the disk limit", Source: "user_quota"},
		"":              {Title: "Cluster node down", Source: "cluster"},
	}
	for want, n := range cases {
		if got := notificationSettingKey(n); got != want {
			t.Errorf("%q: got %q, want %q", n.Title, got, want)
		}
	}
}

func TestNotificationsRateLimitLinksPerDomain(t *testing.T) {
	path := withScratchNotificationsLog(t)
	os.WriteFile(path, []byte(`{"time":"2026-01-01 10:00:00","status":"unread","severity":"warning","category":"traffic","source":"sentinel","title":"Rate limit reached","message":"Visitors got 429 Too Many Requests on 2 domain(s) in the last 6h:\n- a.example.com: 160 of 6759 requests blocked, most from 192.0.2.1 (160)\n- b.example.com: 3 of 10 requests blocked"}`+"\n"), 0644)
	srv := httptest.NewServer(newNotificationsMux(&Notifications{Sessions: auth.NewManager("test-secret", false)}))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/notifications")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, want := range []string{
		"160 of 6759 requests blocked, most from 192.0.2.1 (160)",
		`href="/domains/log/a.example.com?status=429"`, `href="/domains/ratelimit?domain=a.example.com"`,
		`href="/domains/log/b.example.com?status=429"`, `href="/domains/ratelimit?domain=b.example.com"`, "</html>",
	} {
		if !strings.Contains(string(body), want) {
			t.Errorf("page is missing %q", want)
		}
	}
	if parseRateLimitedDomains(Notification{Title: "Rate limit reached", Message: "Visitors got 429:\nsomething else"}) != nil {
		t.Error("unknown lines should fall back to the plain text")
	}
}

func TestParseNotificationDetailsOfOtherForms(t *testing.T) {
	n := parseNotification(`{"title":"Real-time scan found malware","severity":"warning","status":"unread","message":"m","details":{"users":["a","b"],"action":"realtime_scan"}}`)
	if n.Title != "Real-time scan found malware" || len(n.Details.Users) != 2 || n.Details.Users[1].Username != "b" || n.Details.Action != "realtime_scan" {
		t.Errorf("got %+v", n)
	}
	n = parseNotification(`{"title":"OOM","details":{"kind":"oom","users":[{"username":"a","entries":["x"]}]}}`)
	if len(n.Details.Users) != 1 || n.Details.Users[0].Username != "a" || len(n.Details.Users[0].Entries) != 1 {
		t.Errorf("got %+v", n.Details)
	}
	n = parseNotification(`{"title":"T","severity":"critical","details":{"percent":"many"}}`)
	if n.Title != "T" || n.Severity != "critical" {
		t.Errorf("got %+v", n)
	}
}
