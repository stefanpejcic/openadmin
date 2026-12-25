package handlers

import "testing"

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
