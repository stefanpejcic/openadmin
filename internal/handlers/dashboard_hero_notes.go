package handlers

import (
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"openadmin/internal/config"
	"openadmin/internal/webtemplates"
)

// seenAt is when the problem was last reported, zero when the line has no date
func (n Notification) seenAt() time.Time {
	seen := n.LastSeen
	if seen == "" {
		seen = n.Time
	}
	at, _ := time.ParseInLocation(notificationTimeFormat, seen, time.Local)
	return at
}

// leftMalware is how many malicious files a scan found and left in place
func (n Notification) leftMalware() int {
	if n.Details == nil || (n.Source != "imunify_scan" && n.Source != "realtime_scan") {
		return 0
	}
	return max(n.Details.Malicious-n.Details.Quarantined-n.Details.Removed, 0)
}

// isUrgent leaves out what is only news, like a login from a new IP, a reboot or a deleted account
func isUrgent(n Notification, now time.Time) bool {
	at := n.seenAt()
	if !n.Unread() || n.ResolvedAt != "" || at.IsZero() {
		return false
	}
	switch {
	case n.Severity == "critical", n.leftMalware() > 0:
		return now.Sub(at) < 7*heroDay
	case n.Severity == "warning":
		news := n.Category == "action" || n.Title == "SYSTEM REBOOT!" || n.Title == "Rate limit reached" || strings.Contains(n.Title, " accessed from new IP")
		return !news && now.Sub(at) < heroDay
	}
	return false
}

// urgentNotifications keeps the newest one of each title
func urgentNotifications(newestFirst []Notification, now time.Time) []Notification {
	var out []Notification
	seen := map[string]bool{}
	for _, n := range newestFirst {
		if seen[n.Title] || !isUrgent(n, now) {
			continue
		}
		if _, snoozed := currentNotificationSnooze(n.Title); snoozed {
			continue
		}
		seen[n.Title] = true
		out = append(out, n)
	}
	return out
}

func urgentNotification(now time.Time) []Notification {
	entries, _ := readNotifications()
	return urgentNotifications(entries, now)
}

// heroNotes is urgentNotifications without the ones that are over but nobody closed
func heroNotes(newestFirst []Notification, lastCheck, now time.Time) []Notification {
	var out []Notification
	for _, n := range urgentNotifications(newestFirst, now) {
		if _, service := notifServiceOf(n.Title); service {
			// this page wouldn't open without OpenAdmin
			if strings.HasPrefix(n.Title, "OpenAdmin service") {
				continue
			}
			// every check reports a stopped service again, so this one was turned off or isn't watched anymore
			if now.Sub(lastCheck) < heroCheckLate && lastCheck.Sub(n.seenAt()) > 2*time.Hour {
				continue
			}
		}
		if n.Title == "OpenPanel update failed!" && updatedSince(n.Message, chromeSite.PanelVersion) {
			continue
		}
		out = append(out, n)
	}
	return out
}

var heroVersionRe = regexp.MustCompile(`\b\d+\.\d+\.\d+\b`)

// updatedSince is true when the version that failed to install, or a newer one, runs now
func updatedSince(message, installed string) bool {
	v, now := heroVersionRe.FindString(message), heroVersionRe.FindString(installed)
	return v != "" && now != "" && compareVersionTags(now, v) >= 0
}

// alreadySaid is true for a notification about something the dashboard looked at itself
func (f heroFacts) alreadySaid(n Notification, said []heroState) bool {
	has := func(levels ...heroLevel) bool {
		for _, h := range said {
			for _, l := range levels {
				if h.Level == l {
					return true
				}
			}
		}
		return false
	}
	switch t := n.Title; {
	case strings.HasPrefix(t, "MariaDB service"):
		// the page just asked the database, so it knows better
		return true
	case t == "Running out of Disk Space!":
		for _, d := range f.Disks {
			if d.Mount == "/" {
				return true
			}
		}
	case n.Details != nil && n.Details.Kind == "smart":
		return f.SmartKnown
	case strings.HasPrefix(t, "License expires"):
		return has(heroLicenseInvalid, heroLicenseEnds)
	case t == "Backup failed":
		return has(heroBackupsFail) || n.seenAt().Before(f.Backup.Good)
	case t == "Sentinel checks timed out!":
		return f.CheckStopped
	case t == "Update check failed", t == "New OpenPanel update is available":
		// it's tried again every night and nothing is broken
		return true
	}
	return false
}

var backupFailedForRe = regexp.MustCompile(`failed for (\d+) of (\d+) users`)

// noteSituation writes a notification as a sentence with the page where it's fixed
func noteSituation(n Notification) heroState {
	text, _, _ := strings.Cut(strings.TrimSpace(n.Message), "\n")
	h := heroState{Title: strings.TrimRight(strings.TrimSpace(n.Title), "!."), Text: text, Tone: "warn", Level: heroWarning, At: n.seenAt()}
	if t, err := time.ParseInLocation(notificationTimeFormat, n.Time, time.Local); err == nil {
		// when it began, a problem that lasts is seen again on every check
		h.At = t
	}
	if h.LinkText, h.LinkHref = notificationPageLink(n); h.LinkHref == "" {
		h.LinkText, h.LinkHref = "Read the notification", "/notifications"
	}
	if n.Severity == "critical" {
		h.Tone, h.Level = "bad", heroCritical
	}
	set := func(level heroLevel, title, text, link, href string) heroState {
		h.Level, h.Title, h.Text, h.Tone, h.LinkText, h.LinkHref = level, title, text, "bad", link, href
		return h
	}
	const see = " The notification has the log and the steps."
	if s, ok := notifServiceOf(n.Title); ok {
		switch s.Kind {
		case "caddy":
			return set(heroWebDown, "Websites are down", "Caddy, the web server in front of them, doesn't start."+see, "Open Services", "/services")
		case "podman":
			return set(heroWebDown, "Podman is not active", "No service or website can be started until it works again."+see, "Open Services", "/services")
		case "openpanel":
			return set(heroPanelDown, "OpenPanel is down", "Users can't log in, their websites and email still work."+see, "Open Services", "/services")
		case "helpers":
			return set(heroPanelDown, "Users can't log in to OpenPanel", "A service that it needs doesn't answer, websites still work."+see, "Open Services", "/services")
		case "redis":
			return set(heroPanelDown, "Users can't log in to OpenPanel", "Redis, where it keeps the logins, doesn't work. Websites still do."+see, "Open Services", "/services")
		case "dns":
			return set(heroPanelDown, "The DNS server is down", "Domains that use its nameservers stop opening within a few hours."+see, "Open Services", "/services")
		case "csf":
			return set(heroSecurity, "The firewall is off", "Every open port of the server can be reached from the internet. Turn it on again.", "Open the firewall", "/security/firewall")
		case "phpmyadmin":
			return set(heroCritical, "phpMyAdmin is down", "Users can't open their databases in it, the databases and websites work."+see, "Open Services", "/services")
		}
	}
	switch t := n.Title; {
	case t == "A domain transfer was interrupted":
		return set(heroWebDown, "A domain transfer was interrupted", "Its websites can be down. Open the domain and choose Transfer to another user to finish it.", "See the domains", "/domains")
	case t == "Mail delivery problems" && strings.Contains(n.Message, "is not running"):
		return set(heroPanelDown, "The mail server is down", "No mail is sent or received. Start it again, other servers keep trying for a few days.", "Open Services", "/services")
	case strings.HasPrefix(t, "Podman socket restarted for ") && n.Severity == "critical":
		return set(heroPanelDown, "Services of some accounts don't work", text, "See the users", "/users")
	case t == "Sentinel checks timed out!":
		return set(heroCheckStopped, "Nobody watches the services", "The health check didn't finish, usually because Podman hangs. Restart it with systemctl restart podman.socket.", "Open the terminal", "/terminal")
	case t == "Real-time scan is failing":
		return set(heroSecurity, "Changed files are not scanned for malware", text, "Open the Security center", "/security/center")
	case n.leftMalware() > 0:
		title := countWord(n.leftMalware(), "malicious file", "malicious files") + " left on the server"
		link, href := "See the files", "/security/imunify/"
		if n.Source == "realtime_scan" {
			link, href = "See the accounts", "/users"
			if len(n.Details.Users) == 1 {
				link, href = "See the account", userLink(n.Details.Users[0].Username)
			}
		}
		return set(heroSecurity, title, "They can send spam or open the website to others. Clean or delete them, then change the passwords of the account.", link, href)
	case t == "Backup failed":
		h = set(heroBackupsFail, "Backup failed", text, "See the backups", "/backups/user#runs")
		if m := backupFailedForRe.FindStringSubmatch(n.Message); m != nil {
			failed, _ := strconv.Atoi(m[1])
			all, _ := strconv.Atoi(m[2])
			h.Title = fmt.Sprintf("Backup failed for %d of %s", failed, countWord(all, "account", "accounts"))
			h.Text = "The log of the run says why. Correct it and run the backup again."
			if failed*2 <= all {
				h.Level, h.Tone = heroWarning, "warn"
			}
		} else if strings.HasPrefix(n.Message, "Backup failed for user ") {
			h.Level, h.Tone = heroWarning, "warn"
		}
	}
	return h
}

// smartNote is what a disk reports about itself
type smartNote struct {
	Title, Text string
	Critical    bool
}

// heroSmart reads the disks from the last check, so a bad one stays for as long as it's bad
func heroSmart(entries []Notification) (out []smartNote, known bool) {
	if config.Load(NotificationsConfigPath).Get("DEFAULT", "smart", "yes") == "no" {
		return nil, false
	}
	var state struct {
		CheckedAt int64 `json:"checked_at"`
		Disks     []struct {
			Problems []struct{ Severity, Title, Text string }
		}
	}
	raw, err := os.ReadFile(DiskHealthPath)
	if err != nil || json.Unmarshal(raw, &state) != nil || time.Since(time.Unix(state.CheckedAt, 0)) > heroDay {
		return nil, false
	}
	for _, d := range state.Disks {
		for _, p := range d.Problems {
			critical := p.Severity == "critical"
			if _, snoozed := currentNotificationSnooze(p.Title); snoozed || !critical && acknowledged(entries, p.Title) {
				continue
			}
			out = append(out, smartNote{p.Title, p.Text, critical})
		}
	}
	return out, true
}

// acknowledged is true when the admin marked the newest notification with this title as read
func acknowledged(newestFirst []Notification, title string) bool {
	for _, n := range newestFirst {
		if n.Title == title {
			return !n.Unread()
		}
	}
	return false
}

var heroServiceNames = map[string]string{"openpanel": "OpenPanel", "openpanel_mysql": "MariaDB", "openpanel_redis": "Redis", "caddy": "Caddy", "openpanel_dns": "The DNS server"}

func heroServiceName(container string) string {
	if name := heroServiceNames[container]; name != "" {
		return name
	}
	return container
}

// heroDiskBusy keeps one read going, statfs waits forever on a network disk that is gone
var heroDiskBusy = make(chan struct{}, 1)

const heroDiskWait = time.Second

// heroDisks are the disks from 80% full, only the root one when the others don't answer in a second
func heroDisks() []heroDisk {
	select {
	case heroDiskBusy <- struct{}{}:
		done := make(chan []heroDisk, 1)
		go func() {
			defer func() { <-heroDiskBusy }()
			done <- fullDisks(diskUsageSnapshot())
		}()
		select {
		case disks := <-done:
			return disks
		case <-time.After(heroDiskWait):
		}
	default:
	}
	return fullDisks([]map[string]any{mountUsageRow("/", "/", "")})
}

// fullDisks has each device once, a folder can be mounted in more places
func fullDisks(mounts []map[string]any) []heroDisk {
	var out []heroDisk
	seen := map[string]bool{}
	for _, m := range mounts {
		mount, _ := m["mountpoint"].(string)
		device, _ := m["device"].(string)
		fstype, _ := m["fstype"].(string)
		pct, ok := m["percent"].(float64)
		// like the top bar, /mnt is left out, and an image that is read only is always full
		if !ok || strings.HasPrefix(mount, "/mnt") || fstype == "iso9660" || fstype == "squashfs" || fstype == "udf" || fstype == "erofs" {
			continue
		}
		if seen[device] && strings.HasPrefix(device, "/dev/") {
			continue
		}
		seen[device] = true
		if pct >= webtemplates.UseWarn {
			out = append(out, heroDisk{mount, pct})
		}
	}
	return out
}
