package handlers

import (
	"testing"
	"time"
)

func TestPickUrgent(t *testing.T) {
	now := time.Now()
	note := func(severity, category, title string, age time.Duration) Notification {
		return Notification{Status: "unread", Severity: severity, Category: category, Title: title, Message: title + " message\nmore", Time: now.Add(-age).Format("2006-01-02 15:04:05")}
	}
	disk := note("warning", "resources", "Running out of Disk Space!", time.Hour)
	caddy := note("critical", "service", "Caddy is not active", 30*time.Hour)
	read, resolved := caddy, caddy
	read.Status, resolved.ResolvedAt = "read", now.Format("2006-01-02 15:04:05")
	for name, c := range map[string]struct {
		in    []Notification
		title string
		more  int
	}{
		"nothing":           {nil, "", 0},
		"only news":         {[]Notification{note("warning", "security", "Admin stefan accessed from new IP: 1.1.1.1", 0), note("warning", "system", "SYSTEM REBOOT!", 0), note("info", "action", "User account deleted", 0)}, "", 0},
		"handled":           {[]Notification{read, resolved}, "", 0},
		"old":               {[]Notification{note("warning", "resources", "High Memory Usage!", 25*time.Hour), note("critical", "service", "x", 8*24*time.Hour)}, "", 0},
		"warning":           {[]Notification{disk, disk}, "Running out of Disk Space", 0},
		"license":           {[]Notification{note("warning", "system", "License expires tomorrow", 0)}, "License expires tomorrow", 0},
		"critical is first": {[]Notification{disk, caddy}, "Caddy is not active", 1},
	} {
		got := pickUrgent(c.in, now)
		if c.title == "" {
			if got != nil {
				t.Errorf("%s: got %+v", name, got)
			}
			continue
		}
		if got == nil || got.Title != c.title || got.More != c.more || got.LinkHref == "" || got.Text == "" {
			t.Errorf("%s: got %+v", name, got)
		}
	}
}
