package handlers

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openadmin/internal/auth"
	"openadmin/internal/config"
)

func TestNotifView(t *testing.T) {
	view := func(n Notification) notifView { return newNotifView(n, notificationSettingKey(n)) }

	v := view(Notification{Source: "sentinel", Severity: "critical", Category: "service", Title: "Caddy not active — websites down!", Message: "Container caddy was not running. Sentinel tried to start it, but it is still not running. Check with: podman ps -a --filter name=caddy and podman logs caddy\n\nLast log lines:\nboom"})
	if v.Text != "Container caddy was not running. Sentinel tried to start it, but it is still not running." || len(v.Commands) != 2 || v.Commands[1] != "podman logs caddy" || v.Pre != "boom" {
		t.Errorf("service: %+v", v)
	}
	if len(v.Settings) != 1 || v.Settings[0].Href != "/settings/notifications#service_caddy" {
		t.Errorf("service settings: %+v", v.Settings)
	}

	v = view(Notification{Source: "sentinel", Severity: "warning", Category: "email", Title: "Mail delivery problems", Message: "Mail log for Dec 24: 43 received, 8 delivered, 115 rejected (93%).\n- 15 deferred (65%, 153 retries, threshold 20%): receiving servers are refusing mail\nDetails in OpenAdmin > Emails."})
	if v.Value != "65%" || !v.Ring || v.Percent != 65 || len(v.Stats) != 4 || v.Stats[2].Text != "15" || v.Text != "Receiving servers are refusing mail." {
		t.Errorf("mail: %+v", v)
	}

	v = view(Notification{Source: "sentinel", Severity: "warning", Category: "resources", Title: "OOM Alert - bob", Message: "3 user process(es) killed by OOM since 2026-12-16 18:00.\n- user bob: redis-server (pid 1, container abc, 508 MB) at 2026-12-16 18:02, container memory limit of 512 MB\n- user bob: redis-server (pid 2, container abc, 490 MB) at 2026-12-16 18:02, container memory limit of 512 MB\n- user bob: php-fpm (pid 3, 90 MB) at 2026-12-16 18:03, container memory limit of 512 MB\nCheck with: journalctl -k --since '2026-12-16 18:00' | grep 'Killed process'"})
	if v.Value != "3" || len(v.Items) != 1 || v.Items[0].Href != "/users/bob" || v.Items[0].Text != "2× redis-server, php-fpm · container memory limit of 512 MB" || len(v.Commands) != 1 {
		t.Errorf("oom: %+v", v)
	}

	v = view(Notification{Source: "user_create", Severity: "info", Category: "action", Title: "User account 'bob' created", Message: "Account 'bob' created; email: b@example.com; plan: Basic"})
	if v.Value != "bob" || v.ValueHref != "/users/bob" || v.Note != "Basic · b@example.com" || len(v.Actions)+len(v.Settings) != 0 {
		t.Errorf("user: %+v", v)
	}

	v = view(Notification{Source: "sentinel", Severity: "warning", Category: "dns", Title: "Nameservers do not resolve to local IPs", Message: "NS1 (ns1.example.com) → 203.0.113.10 (expected: 192.0.2.1)\nUpdate the glue/A records."})
	if len(v.Items) != 1 || v.Items[0].Name != "ns1.example.com" || v.Items[0].Text != "203.0.113.10, should be 192.0.2.1" {
		t.Errorf("dns: %+v", v)
	}

	// anything it doesn't know stays readable
	v = view(Notification{Title: "Something new", Message: "First line\nsecond line"})
	if v.Text != "First line second line" || v.IconPath() == "" {
		t.Errorf("unknown: %+v", v)
	}
	if v = view(Notification{Title: "Empty"}); v.Value != "" || v.Text != "" {
		t.Errorf("empty: %+v", v)
	}
}

func TestNotifNewAdminIPs(t *testing.T) {
	n := Notification{Severity: "warning", Category: "security", Title: "Admin ana accessed from new IPs", Count: 62, Details: &NotificationDetails{IPs: []NotificationIP{{"192.0.2.2", "2026-11-12 18:00:00"}, {"192.0.2.1", "2026-11-12 17:00:00"}}}}
	v := newNotifView(n, notificationSettingKey(n))
	if v.Icon != "login" || v.Value != "62" || len(v.Items) != 2 || v.Items[0].Name != "192.0.2.2" || v.Items[0].Text != "2026-11-12 18:00:00" || v.Actions[0].Href != "/administrators/activity/ana" {
		t.Errorf("%+v", v)
	}
	if _, href := notificationPageLink(n); href != "/administrators/activity/ana" {
		t.Error(href)
	}
}

func TestNotifSSHIPs(t *testing.T) {
	n := Notification{Severity: "critical", Category: "security", Title: "Suspicious SSH login detected", Message: "from: 192.0.2.2 192.0.2.1. Check with: who.", Details: &NotificationDetails{IPs: []NotificationIP{{"192.0.2.2", "2026-11-12 18:00:00"}}}}
	if v := newNotifView(n, notificationSettingKey(n)); v.Note != "Connected over SSH now" || len(v.Items) != 0 {
		t.Errorf("one: %+v", v)
	}
	n.Details.IPs = append(n.Details.IPs, NotificationIP{"192.0.2.1", "2026-11-12 17:00:00"})
	if v := newNotifView(n, notificationSettingKey(n)); v.Value != "2" || len(v.Items) != 2 || v.Items[1].Name != "192.0.2.1" {
		t.Errorf("two: %+v", v)
	}
}

func TestNotifArt(t *testing.T) {
	art := func(n Notification) (notifView, *notifArt) {
		v := newNotifView(n, notificationSettingKey(n))
		return v, v.Art
	}
	for _, c := range []struct {
		n                  Notification
		kind, state, badge string
	}{
		{Notification{Source: "sentinel", Severity: "critical", Category: "service", Title: "Caddy not active — websites down!"}, "rack", "bad", "x"},
		{Notification{Source: "sentinel", Severity: "critical", Category: "service", Title: "Caddy not active — websites down!", ResolvedAt: "2026-01-01 10:00:00"}, "rack", "", "ok"},
		{Notification{Source: "user_delete", Severity: "info", Category: "action", Title: "User account deleted", Message: "User account 'bob' has been deleted."}, "user", "note", "minus"},
		{Notification{Source: "user_status", Severity: "info", Category: "action", Title: "User account unsuspended", Message: "User account 'bob' has been unsuspended."}, "user", "", "ok"},
		{Notification{Source: "docker_backup", Severity: "critical", Category: "action", Title: "Backup failed", Message: "Backup of account 'bob' failed."}, "box", "bad", "alert"},
		{Notification{Source: "whatever", Severity: "info", Title: "Something new"}, "rack", "note", "edit"},
	} {
		v, a := art(c.n)
		if a == nil || a.Type != c.kind || a.State != c.state || a.Badge != c.badge {
			t.Errorf("%s: %+v", c.n.Title, a)
		}
		if a != nil && a.Small != v.OneLine() {
			t.Errorf("%s: small %v", c.n.Title, a.Small)
		}
	}

	// 90% and more is red in the circle and in the drawing
	v, a := art(Notification{Source: "sentinel", Severity: "warning", Category: "resources", Title: "High Memory Usage!", Message: "RAM usage is 91% (8133MB of 8937MB, threshold 85%).", Details: &NotificationDetails{Kind: "ram", Percent: 91}})
	if a == nil || a.Type != "ram" || a.State != "bad" || v.Color != "stroke-red-500" || len(a.Squares) != 48 || a.Squares[43].Class == "" || a.Squares[44].Class != "" {
		t.Errorf("ram: %+v %+v", v, a)
	}
}

func TestNotifAvatars(t *testing.T) {
	old := config.OpenpanelConfigPath
	config.OpenpanelConfigPath = filepath.Join(t.TempDir(), "openpanel.config")
	t.Cleanup(func() { config.OpenpanelConfigPath = old })
	avatar := func(kind string) string {
		os.WriteFile(config.OpenpanelConfigPath, []byte("[USERS]\navatar_type="+kind+"\n"), 0o644)
		rows := []notificationRow{newNotificationRow(Notification{Source: "user_create", Severity: "info", Category: "action", Title: "User account 'bob' created", Message: "Account 'bob' created; email: User@Example.com; plan: Basic"}, 1)}
		addAvatars(nil, rows)
		return rows[0].View.Art.Avatar
	}
	if got := avatar("gravatar"); got != "b58996c504c5638798eb6b511e6f49af" {
		t.Errorf("gravatar: %q", got)
	}
	if got := avatar("letter"); got != "" {
		t.Errorf("nothing may be sent when Gravatar is off: %q", got)
	}
}

func TestMalwareFiles(t *testing.T) {
	for found, want := range map[int]string{1: "", 4: "", 9: "", 10: "+2", 1008: "+1K", 1250: "+1.2K", 34567: "+34K", 6344433: "+6.3M"} {
		files, more := malwareFiles(found)
		bad := 0
		for _, f := range files {
			if f.Bad {
				bad++
			}
		}
		if more != want || bad != min(found, 9-len(more[:min(len(more), 1)])) || len(files) > 9 {
			t.Errorf("%d found: %d red of %d, %q", found, bad, len(files), more)
		}
	}
}

func TestNotifDrawingOnlyWithData(t *testing.T) {
	path := withScratchNotificationsLog(t)
	srv := httptest.NewServer(newNotificationsMux(&Notifications{Sessions: auth.NewManager("test-secret", false)}))
	defer srv.Close()
	for line, want := range map[string]bool{
		`{"time":"2026-01-01 10:00:00","status":"unread","severity":"warning","category":"resources","title":"High Memory Usage!","message":"RAM usage is 91%.","details":{"kind":"ram","percent":91}}`:            true,
		`{"time":"2026-01-01 10:00:00","status":"unread","severity":"critical","category":"service","source":"sentinel","title":"Caddy not active — websites down!","message":"Container caddy was not running."}`: false,
	} {
		_ = os.WriteFile(path, []byte(line+"\n"), 0o644)
		resp, err := http.Get(srv.URL + "/notifications")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if got := strings.Contains(string(body), `<div class="nd-row">`); got != want || !strings.Contains(string(body), "<article data-n=") {
			t.Errorf("drawing %v, want %v: %s", got, want, line)
		}
	}
}
