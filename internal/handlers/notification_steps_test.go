package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"openadmin/internal/activity"
	"openadmin/internal/admindb"
	"openadmin/internal/auth"
)

func withoutActor(args []string) []string {
	if len(args) > 0 && strings.HasPrefix(args[0], actorEnv+"=") {
		return args[1:]
	}
	return args
}

// one line for each kind of notification, old ones without details
var notifSamples = []Notification{
	{Title: "Caddy not active — websites down!", Category: "service"},
	{Title: "OpenPanel container not running!", Category: "service"},
	{Title: "OpenPanel can't log users in or open their files!", Category: "service", Details: &NotificationDetails{Kind: "service", Service: "openpanel-broker.service"}},
	{Title: "OpenPanel can't log users in or open their files!", Category: "service"},
	{Title: "OpenAdmin service not accessible!", Category: "service"},
	{Title: "MariaDB service not active!", Category: "service"},
	{Title: "Redis service not active!", Category: "service"},
	{Title: "Redis container stuck", Category: "service"},
	{Title: "BIND9 not active — DNS broken!", Category: "service"},
	{Title: "phpmyadmin not active — users can not access databases!", Category: "service"},
	{Title: "CSF Firewall not active — server unprotected!", Category: "service"},
	{Title: "Podman not active — user websites down!", Category: "service"},
	{Title: "Running out of Disk Space!"},
	{Title: "OOM Alert - user1"},
	{Title: "High Memory Usage!"},
	{Title: "High CPU Usage!"},
	{Title: "High System Load!"},
	{Title: "High SWAP usage!"},
	{Title: "URGENT: SWAP not cleared on server.example.com"},
	{Title: "Disk sda is failing", Details: &NotificationDetails{Kind: "smart"}},
	{Title: "Admin admin1 accessed from new IP: 203.0.113.5"},
	{Title: "Suspicious SSH login detected"},
	{Title: "SYSTEM REBOOT!"},
	{Title: "Possible SYN flood"},
	{Title: "High total connections"},
	{Title: "High traffic from 203.0.113.5"},
	{Title: "Rate limit reached"},
	{Title: "Large mail queue!"},
	{Title: "Mail delivery problems", Message: "The mail server (openadmin_mailserver) is not running"},
	{Title: "Mail delivery problems"},
	{Title: "Server IP is on a mail blocklist"},
	{Title: "Websites tried to send mail on port 25"},
	{Title: "panel.example.com does not resolve to 203.0.113.9", Category: "dns"},
	{Title: "Nameservers do not resolve to local IPs", Category: "dns"},
	{Title: "DNSSEC zones could not be signed", Category: "dns"},
	{Title: "License expires in 7 days"},
	{Title: "Sentinel checks timed out!"},
	{Title: "A domain transfer was interrupted"},
	{Title: "Podman socket restarted for 2 user(s)", Category: "service"},
	{Title: "OpenPanel update failed!", Source: "update", Category: "update"},
	{Title: "OpenPanel update completed with errors", Source: "update", Category: "update"},
	{Title: "New OpenPanel update is available", Source: "update", Category: "update"},
	{Title: "Update check failed", Source: "update", Category: "update"},
	{Title: "Port speed limits are not applied", Source: "collect_stats", Category: "bandwidth"},
	{Title: "Reboot required", Source: "update", Category: "action"},
	{Title: "Recreate openpanel_redis to use the new image", Source: "update", Category: "action"},
	{Title: "User account 'user1' created", Source: "user_create", Category: "action", Message: "Account 'user1' created; email: a@example.com; plan: Basic"},
	{Title: "User account deleted", Source: "user_delete", Category: "action", Message: "User account 'user1' has been deleted."},
	{Title: "User account suspended", Source: "user_status", Category: "action", Message: "User account 'user1' has been suspended."},
	{Title: "User account plan changed", Source: "user_plan", Category: "action", Message: "Plan of user account 'user1' was changed from 'Basic' to 'Pro'."},
	{Title: "User account password changed", Source: "user_password", Category: "action", Message: "Password for user account 'user1' has been changed."},
	{Title: "User account username changed", Source: "user_rename", Category: "action", Message: "Username for user account 'user1' has been changed to 'user2'."},
	{Title: "User near the limit", Source: "user_quota", Category: "action", Message: "'user1' disk 95% (9G of 10G)"},
	{Title: "Administrator password changed", Source: "admin_password", Category: "action", Message: "Administrator account 'admin1' has password changed."},
	{Title: "Administrator created", Source: "admin_create", Category: "action", Message: "Administrator account 'admin1' has been created."},
	{Title: "OpenAdmin API is on", Source: "admin_api", Category: "action"},
	{Title: "OpenAdmin API is off", Source: "admin_api", Category: "action"},
	{Title: "Domain added", Source: "domains_add", Category: "action", Message: "Domain name: 'example.com' has been added to OpenPanel user: 'user1'."},
	{Title: "Domain deleted", Source: "domains_delete", Category: "action", Message: "Domain name: 'example.com' has been removed from OpenPanel user: 'user1'."},
	{Title: "Domain name example.com suspended", Source: "domains_status", Category: "action"},
	{Title: "AutoSSL set for domain", Source: "domains_ssl", Category: "action", Message: "AutoSSL is set for domain name: 'example.com' owned by OpenPanel user: 'user1'"},
	{Title: "WAF Disabled for domain", Source: "waf_domain", Category: "action", Message: "WAF for 'example.com'"},
	{Title: "Backup failed", Source: "docker_backup", Category: "action", Message: "Backup of 'user1' failed"},
	{Title: "Docker Image Update failed", Source: "docker_update", Category: "action"},
	{Title: "Malware found", Source: "imunify_scan", Category: "action"},
	{Title: "Cluster problem", Source: "cluster", Category: "action"},
}

// opencli commands and the other programs the steps may use, all checked against their code
var notifKnownCmd = regexp.MustCompile(`^(opencli (email-server (start|flush)|domains-dnssec DOMAIN --check|sentinel|update --force|docker-update -y|docker-backup --account=\S+)$|podman logs --tail 50 [a-z_]+$|cd /root && podman-compose up -d [a-z_]+$|systemctl restart \S+$|journalctl |timeout 10 podman ps$|ss -l|du -xh |csf -e$|who; last |curl -sI https://hub\.docker\.com )`)

func adminPageRoutes(t *testing.T) func(string) bool {
	raw, err := os.ReadFile("../../cmd/openadmin/main.go")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	for _, m := range regexp.MustCompile(`HandleFunc\("(GET /[^"]*)"`).FindAllStringSubmatch(string(raw), -1) {
		if m[1] != "GET /{$}" && m[1] != "GET /" {
			mux.HandleFunc(m[1], func(http.ResponseWriter, *http.Request) {})
		}
	}
	return func(href string) bool {
		_, pattern := mux.Handler(httptest.NewRequest("GET", href, nil))
		return pattern != "" && !strings.HasSuffix(pattern, "...}")
	}
}

func TestNotifStepsLinksAndCommandsExist(t *testing.T) {
	exists := adminPageRoutes(t)
	if exists("/no/such/page") {
		t.Fatal("the route check lets everything through")
	}
	for _, n := range notifSamples {
		n.Severity = "critical"
		h := notifHelpFor(n)
		if len(h.Steps) == 0 || !h.Open {
			t.Errorf("%s: no steps", n.Title)
		}
		if len(h.Steps) > 5 {
			t.Errorf("%s: %d steps is too many", n.Title, len(h.Steps))
		}
		for _, s := range h.Steps {
			if s.Link != nil && !s.Link.External && !exists(strings.SplitN(s.Link.Href, "#", 2)[0]) {
				t.Errorf("%s: no page %s", n.Title, s.Link.Href)
			}
			if s.Link != nil && strings.HasPrefix(s.Link.Href, "/services/logs?") {
				name := httptest.NewRequest("GET", s.Link.Href, nil).URL.Query().Get("log_name")
				if fallbackLogFiles[name] == "" {
					t.Errorf("%s: no log %q", n.Title, name)
				}
			}
			if s.Cmd != "" && !notifKnownCmd.MatchString(s.Cmd) {
				t.Errorf("%s: unknown command %q", n.Title, s.Cmd)
			}
		}
	}
	// nothing made up for a kind nobody wrote steps for
	h := notifHelpFor(Notification{Title: "Something new", Severity: "warning"})
	if h.Why != "" || len(h.Steps) != 2 {
		t.Errorf("unknown kind: %+v", h)
	}
}

func TestNotifPortTaken(t *testing.T) {
	h := notifHelpFor(Notification{Title: "Caddy not active — websites down!", Severity: "critical", Details: &NotificationDetails{Kind: "service", State: "created", Error: "listen tcp4 :443: bind: address already in use"}})
	if h.Steps[0].Cmd != "ss -ltnup 'sport = :443'" || !strings.HasPrefix(h.Why, "Another program on the server uses port 443") {
		t.Errorf("got %+v", h)
	}
}

func TestNotifServiceWorksAgain(t *testing.T) {
	n := Notification{Title: "Caddy not active — websites down!", Category: "service", Severity: "critical", Status: "read", Time: "2026-01-01 10:00:00", ResolvedAt: "2026-01-01 10:20:00"}
	row := newNotificationRow(n, 1)
	if row.DisplayTitle() != "Caddy works again" || !strings.HasPrefix(row.View.Text, "Works again since Jan 1, 2026, 10:20.") || row.View.Help.Open || !strings.HasPrefix(row.View.Help.Why, "Nothing more to do") {
		t.Errorf("got %q %+v", row.DisplayTitle(), row.View.Help)
	}
}

func TestNotifPageOldNewAndEscaping(t *testing.T) {
	path := withScratchNotificationsLog(t)
	lines := []string{
		`2024-05-05 10:00:00 UNREAD Old alert MESSAGE: from before 2.0.12`,
		`{"time":"2026-01-01 10:00:00","status":"read","severity":"info","category":"action","source":"user_delete","title":"User account deleted","message":"User account 'user9' has been deleted."}`,
		`{"id":"n1","time":"2026-01-01 10:01:00","status":"unread","severity":"info","category":"action","source":"user_create","title":"User account 'user1' created","message":"Account 'user1' created; email: a@example.com; plan: Basic","details":{"action":"user_create","actor":{"via":"api","name":"billing","ip":"203.0.113.7"}}}`,
		`{"id":"n2","time":"2026-01-01 10:02:00","last_seen":"2026-01-01 11:02:00","count":12,"status":"unread","severity":"critical","category":"service","source":"sentinel","title":"Redis service not active!","message":"Container openpanel_redis was not running. Sentinel tried to start it, but it is still not running. Check with: podman logs openpanel_redis\n\nLast log lines:\n<script>alert(1)</script> password=hunter22","details":{"kind":"service","service":"openpanel_redis","state":"exited","exit_code":137,"oom_killed":true,"error":"<img src=x onerror=alert(2)>"}}`,
		`{"id":"n3","time":"2026-01-01 10:03:00","status":"unread","severity":"info","category":"action","source":"domains_add","title":"Domain added","message":"Domain name: 'example.com' has been added to OpenPanel user: 'user1'.","details":{"actor":{"via":"openadmin","name":"<b>x</b>","ip":"\"><script>"}}}`,
	}
	os.WriteFile(path, []byte(strings.Join(lines, "\n")+"\n"), 0o644)
	rec := httptest.NewRecorder()
	(&Notifications{Sessions: auth.NewManager("test-secret", false)}).ServeView(rec, httptest.NewRequest("GET", "/notifications", nil))
	body := rec.Body.String()
	for _, want := range []string{"from before 2.0.12", "billing · API · 203.0.113.7", "137, killed, it ran out of memory", "12 times, first Jan 1, 2026, 10:02, last Jan 1, 2026, 11:02",
		"What to do next", "podman-compose up -d openpanel_redis", "/notifications/now/2?id=n2", "&lt;script&gt;alert(1)", "password=***", "Who did this?"} {
		if !strings.Contains(body, want) {
			t.Errorf("no %q on the page", want)
		}
	}
	for _, bad := range []string{"<script>alert(1)", "<img src=x", "<b>x</b>", "hunter22", `"><script>`} {
		if strings.Contains(body, bad) {
			t.Errorf("%q is on the page", bad)
		}
	}
}

func TestNotifResellerSeesNoServerParts(t *testing.T) {
	for _, cat := range []string{"disk", "malware", "ssl", "limits", "other"} {
		n := Notification{Title: "x", Source: resellerNotificationSource, Category: cat, Severity: "warning",
			Details: &NotificationDetails{Account: "user1", Actor: &NotificationActor{Via: "openadmin", Name: "root-admin", IP: "203.0.113.7"}}}
		row := newNotificationRow(n, 1)
		if row.NowHref() != "" || row.View.Who != "" || len(row.View.Help.Steps) == 0 {
			t.Errorf("%s: %q %q", cat, row.NowHref(), row.View.Who)
		}
		for _, s := range row.View.Help.Steps {
			if s.Cmd != "" {
				t.Errorf("%s has a command: %s", cat, s.Cmd)
			}
			if s.Link != nil && !strings.HasPrefix(s.Link.Href, "/users") && !strings.HasPrefix(s.Link.Href, "/domains/") {
				t.Errorf("%s: %s isn't a page of a reseller", cat, s.Link.Href)
			}
		}
	}
}

func TestNotifNow(t *testing.T) {
	orig := notifNowRun
	t.Cleanup(func() { notifNowRun = orig })
	calls := 0
	state := "exited|137|false|0|"
	notifNowRun = func(_ context.Context, name string, args ...string) string {
		calls++
		if args[0] == "logs" {
			return "token=abc123 stop"
		}
		return state
	}
	path := withScratchNotificationsLog(t)
	os.WriteFile(path, []byte(`{"id":"a","title":"Redis service not active!","severity":"critical"}`+"\n"+`{"id":"b","title":"plain"}`+"\n"), 0o644)
	get := func(line, id string) (int, notifNow) {
		r := httptest.NewRequest("GET", "/notifications/now/"+line+"?id="+id, nil)
		r.SetPathValue("line_number", line)
		rec := httptest.NewRecorder()
		(&Notifications{}).ServeNow(rec, r)
		var out notifNow
		json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	// the line moved, the id still finds it
	code, out := get("1", "a")
	if code != 200 || len(out.Lines) != 1 || !strings.Contains(out.Lines[0].Text, "exit code 137") || out.Log != "token=*** stop" || calls != 2 {
		t.Fatalf("got %d %+v after %d calls", code, out, calls)
	}
	state = "running|0|false|1700000000|"
	if _, out = get("2", "a"); len(out.Lines) != 1 || out.Lines[0].Tone != "ok" || out.Log != "" || calls != 3 {
		t.Fatalf("running: %+v after %d calls", out, calls)
	}
	if code, _ = get("9", ""); code != 404 {
		t.Errorf("missing line gives %d", code)
	}
	if _, out = get("1", "b"); len(out.Lines) != 0 || calls != 3 {
		t.Errorf("a kind without live data ran something: %+v", out)
	}
	// a unit name from the log doesn't get into a command unless it's one of ours
	if k := notifNowKind(Notification{Title: "OpenPanel can't log users in or open their files!", Details: &NotificationDetails{Service: "x; rm -rf /"}}); k != "" {
		t.Errorf("odd unit gives %q", k)
	}
}

func TestFindNotifActor(t *testing.T) {
	oldDir, oldUsers := activity.Dir, CombinedActivityLogsDir
	t.Cleanup(func() { activity.Dir, CombinedActivityLogsDir = oldDir, oldUsers })
	activity.Dir, CombinedActivityLogsDir = t.TempDir(), t.TempDir()
	at := time.Now().Add(-time.Minute)
	stamp := func(d time.Duration) string { return at.Add(d).Format(notificationTimeFormat) }
	os.WriteFile(filepath.Join(activity.Dir, "admin1.log"), []byte(
		stamp(-time.Hour)+"  203.0.113.1  Deleted user bob\n"+stamp(2*time.Second)+"  203.0.113.2  Deleted user bobby\n"+stamp(5*time.Second)+"  203.0.113.3  Deleted user bob\n"), 0o600)
	n := Notification{Source: "user_delete", Time: stamp(0), Message: "User account 'bob' has been deleted."}
	if got := findNotifActor(n); got != "admin1 · 203.0.113.3 · Deleted user bob" {
		t.Errorf("got %q", got)
	}
	n.Message = "User account 'carl' has been deleted."
	if got := findNotifActor(n); got != "" {
		t.Errorf("found %q for another account", got)
	}
	os.MkdirAll(filepath.Join(CombinedActivityLogsDir, "carl"), 0o755)
	os.WriteFile(filepath.Join(CombinedActivityLogsDir, "carl", "activity.log"), []byte(stamp(time.Second)+"  203.0.113.4  User carl added domain example.com\n"), 0o644)
	n = Notification{Source: "domains_add", Time: stamp(0), Message: "Domain name: 'example.com' has been added to OpenPanel user: 'carl'."}
	if got := findNotifActor(n); got != "203.0.113.4 User carl added domain example.com" {
		t.Errorf("got %q", got)
	}
}

func TestActorGoesToOpencli(t *testing.T) {
	r := httptest.NewRequest("POST", "/x", nil)
	r.RemoteAddr = "203.0.113.5:1234"
	if a := requestActor(r); a != "" {
		t.Errorf("nobody signed in, got %q", a)
	}
	r = auth.WithCurrentUser(r, &admindb.User{Username: "admin1", Role: "admin"})
	if a := requestActor(r); a != "openadmin|admin1|203.0.113.5" {
		t.Errorf("got %q", a)
	}
	api := withAPIUsername(r, "billing")
	if a := requestActor(api); a != "api|billing|203.0.113.5" {
		t.Errorf("got %q", a)
	}
	api.Header.Set("User-Agent", "OpenPanel-WHMCS/2")
	if a := requestActor(api); a != "whmcs|billing|203.0.113.5" {
		t.Errorf("got %q", a)
	}
	cmd := openCLICommand(by(r, "opencli", "user-delete", "x")...)
	if cmd.Args[0] != "opencli" || len(cmd.Args) != 3 || cmd.Env[len(cmd.Env)-1] != actorEnv+"=openadmin|admin1|203.0.113.5" {
		t.Errorf("args %v", cmd.Args)
	}
	if got := strings.Join(afterActor(by(r, "a.com", "auto"), "opencli", "domains-ssl"), " "); got != actorEnv+"=openadmin|admin1|203.0.113.5 opencli domains-ssl a.com auto" {
		t.Errorf("got %q", got)
	}
}

func TestCleanNotifLog(t *testing.T) {
	got := cleanNotifLog("mysql://root:hunter22@db\n\"db_password\": \"hunter22\"\nAuthorization: Bearer hunter2222\nplain line, port 3306")
	if strings.Contains(got, "hunter2") || !strings.Contains(got, "plain line, port 3306") {
		t.Errorf("got %q", got)
	}
}
