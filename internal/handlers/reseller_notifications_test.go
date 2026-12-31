package handlers

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openadmin/internal/admindb"
	"openadmin/internal/auth"
	"openadmin/internal/config"

	"github.com/DATA-DOG/go-sqlmock"
)

func asUser(t *testing.T, name, role string, h http.HandlerFunc, method, target, body, contentType string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	req.Header.Set("Content-Type", contentType)
	rec := httptest.NewRecorder()
	withTestUser(t, &admindb.User{Username: name, Role: role}, h).ServeHTTP(rec, req)
	return rec
}

const formType = "application/x-www-form-urlencoded"

func resellerFixtures(t *testing.T) {
	t.Helper()
	log, dir, settings := NotificationsLogPath, ResellerNotificationsDir, ResellerSettingsDir
	tmp := t.TempDir()
	NotificationsLogPath, ResellerNotificationsDir, ResellerSettingsDir = tmp+"/notifications.log", tmp+"/resellers", tmp+"/settings"
	t.Cleanup(func() { NotificationsLogPath, ResellerNotificationsDir, ResellerSettingsDir = log, dir, settings })
	line := func(id, title, cat, account string) string {
		return `{"id":"` + id + `","time":"2026-12-30 10:00:00","status":"unread","severity":"warning","category":"` + cat + `","source":"reseller","title":"` + title + `","message":"- shop.example.com: expired","details":{"account":"` + account + `"}}` + "\n"
	}
	os.MkdirAll(ResellerNotificationsDir, 0o755)
	os.WriteFile(NotificationsLogPath, []byte(`{"id":"1","time":"2026-12-30 10:00:00","status":"unread","severity":"critical","category":"resources","title":"High CPU Usage!","message":"x"}`+"\n"), 0o644)
	os.WriteFile(ResellerNotificationsDir+"/alfa.log", []byte(line("2", "Alfa disk", "disk", "acca")+line("3", "Alfa SSL", "ssl", "acca")), 0o644)
	os.WriteFile(ResellerNotificationsDir+"/beta.log", []byte(line("4", "Beta SSL", "ssl", "accb")), 0o644)
}

func TestResellerSeesOnlyOwnNotifications(t *testing.T) {
	resellerFixtures(t)
	n := &Notifications{Sessions: auth.NewManager("test-secret", false)}
	body := asUser(t, "alfa", "reseller", n.ServeView, "GET", "/notifications", "", "").Body.String()
	for _, want := range []string{"Alfa disk", "Alfa SSL", "/users/acca", "/domains/shop.example.com/ssl", "/settings/notifications#ssl"} {
		if !strings.Contains(body, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, bad := range []string{"High CPU", "Beta SSL", "/notifications/pause", "/notifications/snooze", "sentinel-last-check"} {
		if strings.Contains(body, bad) {
			t.Errorf("a reseller must not see %q", bad)
		}
	}
	body = asUser(t, "root", "admin", n.ServeView, "GET", "/notifications", "", "").Body.String()
	if !strings.Contains(body, "High CPU") || strings.Contains(body, "Alfa") || !strings.Contains(body, "/notifications/pause") || !strings.Contains(body, "/notifications/snooze") {
		t.Error("the administrator's page changed")
	}
	// a new reseller has no log yet
	if rec := asUser(t, "gama", "reseller", n.ServeView, "GET", "/notifications", "", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), "No notifications yet") {
		t.Errorf("empty log: %d", rec.Code)
	}
}

func TestResellerChangesOnlyOwnNotifications(t *testing.T) {
	resellerFixtures(t)
	n := &Notifications{Sessions: auth.NewManager("test-secret", false)}
	asUser(t, "alfa", "reseller", n.HandleDelete, "POST", "/notifications/delete/9999", url.Values{"command": {"delete_all"}}.Encode(), formType)
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }
	if read(ResellerNotificationsDir+"/alfa.log") != "" || read(ResellerNotificationsDir+"/beta.log") == "" || read(NotificationsLogPath) == "" {
		t.Fatal("only alfa's log should be empty")
	}
	res, _ := notificationsBulkBatch(ResellerNotificationsDir+"/alfa.log")("delete", "", []string{"id:4", "id:1"})
	if res[0].OK || res[1].OK {
		t.Fatal("notifications of others were found")
	}
	if notificationsLogFor(httptest.NewRequest("GET", "/", nil)) != NotificationsLogPath {
		t.Fatal("without a reseller it's the main log")
	}
}

func TestResellerNotificationSettings(t *testing.T) {
	resellerFixtures(t)
	n := &NotificationSettings{Sessions: auth.NewManager("test-secret", false)}
	post := func(v url.Values) {
		asUser(t, "alfa", "reseller", n.HandleUpdate, "POST", "/settings/notifications", v.Encode(), formType)
	}
	post(url.Values{"email": {"alfa@example.com"}, "disk": {"on"}, "limits": {"on"}})
	d := config.Load(resellerSettingsPath("alfa"))
	if resellerContactEmail("alfa") != "alfa@example.com" || d.Get("DEFAULT", "disk", "") != "yes" || d.Get("DEFAULT", "ssl", "") != "no" {
		t.Fatalf("%v", d)
	}
	post(url.Values{"email": {"nope"}, "ssl": {"on"}})
	if resellerContactEmail("alfa") != "alfa@example.com" || resellerContactEmail("beta") != "" {
		t.Fatal("a bad address must not be saved")
	}
	body := asUser(t, "alfa", "reseller", n.ServeSettings, "GET", "/settings/notifications", "", "").Body.String()
	if !strings.Contains(body, "alfa@example.com") || strings.Contains(body, "mail_password") {
		t.Fatal("wrong settings page")
	}
}

func usageFixtures(t *testing.T) {
	t.Helper()
	orig := userSummariesDir
	userSummariesDir = t.TempDir()
	t.Cleanup(func() { userSummariesDir = orig })
	save := func(user, day, body string) {
		dir := filepath.Join(userSummariesDir, user, "summaries")
		os.MkdirAll(dir, 0o755)
		os.WriteFile(filepath.Join(dir, day+".json"), []byte(body), 0o644)
	}
	save("acca", "2026-10-31", `{"disk_used":1,"websites":[{"name":"old.example.com","requests":9,"bytes":9}]}`)
	save("acca", "2026-11-01", `{"websites":[{"name":"a.example.com","requests":10,"bytes":1000}],"usage":[{"title":"Disk space","used":"1.50 GB"}]}`)
	save("acca", "2026-11-30", `{"disk_used":4096,"websites":[{"name":"a.example.com","requests":5,"bytes":24},{"name":"b.example.com","requests":1,"bytes":1}]}`)
	save("acca", "2026-11-15", `broken`)
}

func TestMonthlyUsage(t *testing.T) {
	usageFixtures(t)
	rows, total := monthlyUsage([]usageReportRow{{Account: "acca"}, {Account: "empty"}}, "2026-11", nil)
	a := rows[0]
	if a.Traffic != 1025 || a.Requests != 16 || a.Websites != 2 || a.Days != 2 || a.Disk != 4096 {
		t.Errorf("%+v", a)
	}
	if e := rows[1]; e.Disk != -1 || e.Days != 0 || e.DiskLabel() != "-" {
		t.Errorf("no data: %+v", e)
	}
	if total.Disk != 4096 || total.Traffic != 1025 {
		t.Errorf("total %+v", total)
	}
	if d := loadUsageDay("acca", "2026-11-01"); d.Disk != 1610612736 {
		t.Errorf("disk from the usage text: %d", d.Disk)
	}
	rows, _ = monthlyUsage([]usageReportRow{{Account: "acca"}}, "2026-11", map[string]int64{"acca": 7})
	if rows[0].Disk != 7 {
		t.Error("the current usage wins")
	}
	if m := usageMonths([]string{"2026-10-31", "2026-11-01"}, time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)); len(m) != 3 || m[0].Value != "2026-12" || m[2].Label != "October 2026" {
		t.Errorf("%v", m)
	}
}

func TestUsageCSV(t *testing.T) {
	rec := httptest.NewRecorder()
	writeUsageCSV(rec, "2026-11", []usageReportRow{{Account: `=cmd|"x",1`, Disk: -1, Traffic: 5}, {Account: "acca", Disk: 10}})
	recs, err := csv.NewReader(rec.Body).ReadAll()
	if err != nil || len(recs) != 3 {
		t.Fatalf("%v %v", recs, err)
	}
	if recs[1][1] != `'=cmd|"x",1` || recs[1][2] != "" || recs[2][1] != "acca" || recs[2][2] != "10" {
		t.Errorf("%q", recs)
	}
	rec = httptest.NewRecorder()
	writeUsageCSV(rec, "2026-11", nil)
	if s := rec.Body.String(); strings.Count(s, "\n") != 1 || strings.Contains(s, "owner") {
		t.Errorf("empty report: %q", s)
	}
}

func usersMock(t *testing.T, owner string, rows ...[]string) *Users {
	t.Helper()
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	out := sqlmock.NewRows([]string{"username", "email", "owner", "server"})
	for _, r := range rows {
		out.AddRow(r[0], r[1], owner, r[0])
	}
	q := mock.ExpectQuery("FROM users")
	if owner != "" {
		q = q.WithArgs(owner)
	}
	q.WillReturnRows(out)
	return &Users{MySQL: db, Sessions: auth.NewManager("test-secret", false)}
}

func TestUsageReportAsksForOwnAccounts(t *testing.T) {
	usageFixtures(t)
	u := usersMock(t, "alfa", []string{"acca", ""})
	rec := asUser(t, "alfa", "reseller", u.ServeUsageReport, "GET", "/reports/usage?month=2026-11&output=csv", "", "")
	if s := rec.Body.String(); !strings.Contains(s, "2026-11,acca,4096,1025,16,2,2") {
		t.Errorf("%s", s)
	}
	u = usersMock(t, "beta")
	if s := asUser(t, "beta", "reseller", u.ServeUsageReport, "GET", "/reports/usage", "", "").Body.String(); !strings.Contains(s, "No accounts yet") {
		t.Error("a reseller without accounts needs an empty table")
	}
	for _, role := range []string{"admin", "user"} {
		if rec := asUser(t, "root", role, u.ServeUsageReport, "GET", "/reports/usage?output=csv", "", ""); rec.Code != http.StatusForbidden {
			t.Errorf("%s got %d, the report is for resellers", role, rec.Code)
		}
	}
}

func TestUserMessageRecipients(t *testing.T) {
	resellerFixtures(t)
	orig := mailerSendRun
	defer func() { mailerSendRun = orig }()
	var got []string
	mailerSendRun = func(cfg mailerSMTPConfig, to, subject, html string) error {
		if to == "bad@example.com" {
			return errors.New("connection refused")
		}
		if cfg.ReplyTo != "alfa@example.com" || strings.Contains(html, "<b>") || strings.Contains(html, "notification preferences") {
			t.Errorf("reply-to %q, html %s", cfg.ReplyTo, html)
		}
		got = append(got, to)
		return nil
	}
	accounts := [][]string{{"acca", "a@example.com"}, {"SUSPENDED_20261201101010_accb", "b@example.com"}, {"same", "A@example.com"}, {"nomail", ""}, {"badone", "bad@example.com"}}
	send := func(m userMessage) (*httptest.ResponseRecorder, map[string]BulkResult) {
		got = nil
		raw, _ := json.Marshal(m)
		rec := asUser(t, "alfa", "reseller", usersMock(t, "alfa", accounts...).HandleMessage, "POST", "/users/message", string(raw), "application/json")
		var out struct {
			Results []BulkResult `json:"results"`
		}
		json.Unmarshal(rec.Body.Bytes(), &out)
		by := map[string]BulkResult{}
		for _, r := range out.Results {
			by[r.Item] = r
		}
		return rec, by
	}
	msg := userMessage{Subject: "Hello", Message: "<b>Hi</b>", ReplyTo: "alfa@example.com"}
	msg.Items = []string{"acca", "acca", "notmine"}
	_, res := send(msg)
	if len(got) != 1 || !res["acca"].OK || res["notmine"].OK {
		t.Fatalf("%v %v", got, res)
	}
	msg.All, msg.Items = true, nil
	_, res = send(msg)
	if strings.Join(got, " ") != "a@example.com b@example.com" || len(res) != 5 {
		t.Fatalf("%v %v", got, res)
	}
	if !res["accb"].OK || !res["same"].OK || res["badone"].OK || !strings.Contains(res["nomail"].Message, "no email address") {
		t.Fatalf("%v", res)
	}
	for _, bad := range []userMessage{{All: true, Message: "x", ReplyTo: "a@example.com"}, {All: true, Subject: "x", Message: "x"}, {All: true, Subject: "x", Message: "x", ReplyTo: "a@example.com\r\nBcc: c@example.com"}} {
		if rec, _ := send(bad); rec.Code != http.StatusBadRequest || len(got) != 0 {
			t.Errorf("%+v was accepted", bad)
		}
	}
}

func TestReplyToHeader(t *testing.T) {
	if s := buildMIMEMessage("a@example.com", "b@example.com", "c@example.com", "x", "y"); !strings.Contains(s, "\r\nReply-To: c@example.com\r\n") {
		t.Error(s)
	}
	if strings.Contains(buildMIMEMessage("a@example.com", "b@example.com", "", "x", "y"), "Reply-To") {
		t.Error("no reply-to, no header")
	}
}
