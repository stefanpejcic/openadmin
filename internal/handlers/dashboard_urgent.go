package handlers

import (
	"strings"
	"time"
)

// urgentProblem is the most urgent unread notification, More counts the others
type urgentProblem struct {
	Title, Text, LinkText, LinkHref string
	Critical                        bool
	More                            int
}

func urgentNotification(now time.Time) *urgentProblem {
	entries, err := readNotifications()
	if err != nil {
		return nil
	}
	return pickUrgent(entries, now)
}

// isUrgent leaves out what is only news, like a login from a new IP, a reboot or a deleted account
func isUrgent(n Notification, now time.Time) bool {
	if !n.Unread() || n.ResolvedAt != "" {
		return false
	}
	seen := n.LastSeen
	if seen == "" {
		seen = n.Time
	}
	at, err := time.ParseInLocation("2006-01-02 15:04:05", seen, time.Local)
	if err != nil {
		return false
	}
	switch n.Severity {
	case "critical":
		return now.Sub(at) < 7*24*time.Hour
	case "warning":
		news := n.Category == "action" || n.Title == "SYSTEM REBOOT!" || n.Title == "Rate limit reached" || strings.Contains(n.Title, " accessed from new IP")
		return !news && now.Sub(at) < 24*time.Hour
	}
	return false
}

// pickUrgent takes the newest critical one, else the newest warning, the same problem reported twice counts once
func pickUrgent(newestFirst []Notification, now time.Time) *urgentProblem {
	var best *Notification
	titles := map[string]bool{}
	for i := range newestFirst {
		n := &newestFirst[i]
		if titles[n.Title] || !isUrgent(*n, now) {
			continue
		}
		if _, snoozed := currentNotificationSnooze(n.Title); snoozed {
			continue
		}
		titles[n.Title] = true
		if best == nil || (n.Severity == "critical" && best.Severity != "critical") {
			best = n
		}
	}
	if best == nil {
		return nil
	}
	text, _, _ := strings.Cut(strings.TrimSpace(best.Message), "\n")
	p := &urgentProblem{Title: strings.TrimRight(strings.TrimSpace(best.Title), "!."), Text: text, Critical: best.Severity == "critical", More: len(titles) - 1}
	if p.LinkText, p.LinkHref = notificationPageLink(*best); p.LinkHref == "" {
		p.LinkText, p.LinkHref = "View", "/notifications"
	}
	return p
}
