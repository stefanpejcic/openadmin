package handlers

import (
	"fmt"
	"html"
	"io"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"openadmin/internal/cluster"
	"openadmin/internal/webtemplates"
)

var heroNow = time.Date(2027, 1, 10, 14, 0, 0, 0, time.Local)

func heroIn(days int) time.Time { return heroNow.AddDate(0, 0, days) }

func heroNote(severity, title, message string, age time.Duration) Notification {
	at := heroNow.Add(-age).Format(notificationTimeFormat)
	return Notification{Status: "unread", Severity: severity, Category: "service", Source: "sentinel", Title: title, Message: message, Time: at, LastSeen: at}
}

// a healthy server, the check ran a few minutes ago
func heroFine() heroFacts {
	return heroFacts{OS: "Ubuntu 22.04", LastCheck: heroNow.Add(-3 * time.Minute)}
}

type heroCase struct {
	name        string
	set         func(f *heroFacts)
	level       heroLevel
	title, tone string
	href        string
}

func withNote(n Notification) func(f *heroFacts) {
	return func(f *heroFacts) { f.Notes = append(f.Notes, n) }
}

func malwareNote(source string, found, quarantined int, users ...string) Notification {
	n := heroNote("warning", "Scan found malicious files", "x", time.Hour)
	n.Source, n.Details = source, &NotificationDetails{Malicious: found, Quarantined: quarantined}
	for _, u := range users {
		n.Details.Users = append(n.Details.Users, NotificationUser{Username: u})
	}
	return n
}

func withNode(n cluster.NodeHealth) func(f *heroFacts) {
	n.Name, n.CheckedAt = "node2.example.com", heroNow
	return func(f *heroFacts) { f.Nodes = append(f.Nodes, n) }
}

// one row for every situation, in the order they win
func heroCases() []heroCase {
	return []heroCase{
		{"database", func(f *heroFacts) { f.DBDown = true }, heroDatabaseDown, "The database doesn't answer", "bad", "/services"},
		{"caddy", withNote(heroNote("critical", "Caddy not active — websites down!", "x", 5*time.Hour)), heroWebDown, "Websites are down", "bad", "/services"},
		{"podman", withNote(heroNote("critical", "Podman not active — user websites down!", "x", 5*time.Hour)), heroWebDown, "Podman is not active", "bad", "/services"},
		{"transfer", withNote(heroNote("critical", "A domain transfer was interrupted", "x", 5*time.Hour)), heroWebDown, "A domain transfer was interrupted", "bad", "/domains"},
		{"panel", withNote(heroNote("critical", "OpenPanel container not running!", "x", 4*time.Hour)), heroPanelDown, "OpenPanel is down", "bad", "/services"},
		{"helpers", withNote(heroNote("critical", "OpenPanel can't log users in!", "x", 4*time.Hour)), heroPanelDown, "Users can't log in to OpenPanel", "bad", "/services"},
		{"redis", withNote(heroNote("critical", "Redis service not active", "x", 4*time.Hour)), heroPanelDown, "Users can't log in to OpenPanel", "bad", "/services"},
		{"dns", withNote(heroNote("critical", "BIND9 not active — DNS broken!", "x", 4*time.Hour)), heroPanelDown, "The DNS server is down", "bad", "/services"},
		{"mail", withNote(heroNote("warning", "Mail delivery problems", "The mail server (openadmin_mailserver) is not running, mail is not being sent or received.", 4*time.Hour)), heroPanelDown, "The mail server is down", "bad", "/services"},
		{"sockets", withNote(heroNote("critical", "Podman socket restarted for 3 user(s)", "x", 4*time.Hour)), heroPanelDown, "Services of some accounts don't work", "bad", "/users"},
		{"server off", withNode(cluster.NodeHealth{}), heroServerDown, "node2.example.com doesn't answer", "bad", "/server/cluster"},
		{"server without a service", withNode(cluster.NodeHealth{Online: true, Users: 2, Domains: 2, Down: []string{"caddy"}}), heroServerDown, "Caddy doesn't run on node2.example.com", "bad", "/server/cluster"},
		{"disk full", func(f *heroFacts) { f.Disks = append(f.Disks, heroDisk{"/", 96}) }, heroDiskFull, "Disk is 96% full", "bad", "/server/resource-usage#disk"},
		{"disk dying", func(f *heroFacts) { f.Smart = append(f.Smart, smartNote{"Disk sda is failing", "Replace it.", true}) }, heroDiskFailing, "Disk sda is failing", "bad", "/server/resource-usage#disk"},
		{"check stopped", func(f *heroFacts) { f.LastCheck, f.CheckStopped = heroNow.Add(-26*time.Hour), true }, heroCheckStopped, "Nobody watches the services", "bad", "/server/crons"},
		{"check timed out", withNote(heroNote("critical", "Sentinel checks timed out!", "x", 3*time.Hour)), heroCheckStopped, "Nobody watches the services", "bad", "/terminal"},
		{"license invalid", func(f *heroFacts) { f.LicenseInvalid = true }, heroLicenseInvalid, "Enterprise license is not active", "bad", "/license"},
		{"certificate expired", func(f *heroFacts) { f.Expired, f.ExpiredAt = 1, heroIn(-2) }, heroCertExpired, "1 certificate has expired", "bad", "/domains?ssl=expired"},
		{"certificate in days", func(f *heroFacts) { f.Certs, f.CertsEnd = 3, heroIn(1) }, heroCertDays, "3 certificates expire soon", "bad", "/domains?ssl=expiring"},
		{"backup old", func(f *heroFacts) { f.Backup = heroBackups{Last: heroIn(-4), Why: "It didn't run."} }, heroBackupsFail, "No backup for 4 days", "bad", "/backups/user#runs"},
		{"backup never", func(f *heroFacts) { f.Backup = heroBackups{Failing: true, Why: "It didn't run."} }, heroBackupsFail, "Account backups don't work", "bad", "/backups/user#runs"},
		{"backup of most", func(f *heroFacts) { f.Backup = heroBackups{Failed: 99, Accounts: 100} }, heroBackupsFail, "Backup failed for 99 of 100 accounts", "bad", "/backups/user#runs"},
		{"backup notification", withNote(heroNote("critical", "Backup failed", "Backup failed for 6 of 7 users: a, b", 2*time.Hour)), heroBackupsFail, "Backup failed for 6 of 7 accounts", "bad", "/backups/user#runs"},
		{"malware", withNote(malwareNote("realtime_scan", 5, 2, "user1")), heroSecurity, "3 malicious files left on the server", "bad", userLink("user1")},
		{"malware of more accounts", withNote(malwareNote("imunify_scan", 1, 0, "user1", "user2")), heroSecurity, "1 malicious file left on the server", "bad", "/security/imunify/"},
		{"firewall", withNote(heroNote("critical", "CSF Firewall not active — server unprotected!", "x", 2*time.Hour)), heroSecurity, "The firewall is off", "bad", "/security/firewall"},
		{"scanner", withNote(heroNote("critical", "Real-time scan is failing", "x", 2*time.Hour)), heroSecurity, "Changed files are not scanned for malware", "bad", "/security/center"},
		{"system ended", func(f *heroFacts) { f.OSEnd = heroIn(-31) }, heroOSEnded, "31 days without security updates", "bad", "/server/migrate"},
		{"system ends in days", func(f *heroFacts) { f.OSEnd = heroIn(12) }, heroOSEnded, "Security updates stop in 12 days", "bad", "/server/migrate"},
		{"update", withNote(heroNote("critical", "OpenPanel update failed!", "Update to 99.1.1 failed", 2*time.Hour)), heroCritical, "OpenPanel update failed", "bad", "/settings/updates"},
		{"phpmyadmin", withNote(heroNote("critical", "phpmyadmin not active — users can not access databases!", "x", 2*time.Hour)), heroCritical, "phpMyAdmin is down", "bad", "/services"},
		{"disk high", func(f *heroFacts) { f.Disks = append(f.Disks, heroDisk{"/home", 82}) }, heroDiskHigh, "Disk /home is 82% full", "warn", "/server/resource-usage#disk"},
		{"disk getting worse", func(f *heroFacts) { f.Smart = append(f.Smart, smartNote{"Disk sda is hot", "x", false}) }, heroWarning, "Disk sda is hot", "warn", "/server/resource-usage#disk"},
		{"backup of a few", withNote(heroNote("critical", "Backup failed", "Backup failed for 1 of 7 users: a", time.Hour)), heroWarning, "Backup failed for 1 of 7 accounts", "warn", "/backups/user#runs"},
		{"warning", withNote(heroNote("warning", "Nameservers do not resolve to local IPs", "x", time.Hour)), heroWarning, "Nameservers do not resolve to local IPs", "warn", "/settings/open-panel"},
		{"restart", func(f *heroFacts) { f.KernelNew, f.KernelRunning, f.KernelAt = "6.8.0-91", "6.8.0-90", heroIn(-9) }, heroRestart, "Restart to finish the kernel update", "warn", "/server/reboot"},
		{"system updates", func(f *heroFacts) { f.Updates, f.UpdatesSince = 12, heroIn(-3) }, heroOSUpdates, "12 security updates wait", "warn", "/terminal"},
		{"trial ends", func(f *heroFacts) { f.LicenseStart, f.LicenseEnd = heroIn(-27), heroIn(3) }, heroLicenseEnds, "3 days of Enterprise left", "warn", "/license"},
		{"license due", func(f *heroFacts) { f.LicenseStart, f.LicenseEnd = heroIn(-362), heroIn(3) }, heroLicenseEnds, "License is due in 3 days", "warn", "/license"},
		{"license late", func(f *heroFacts) { f.LicenseStart, f.LicenseEnd = heroIn(-362), heroIn(-1) }, heroLicenseEnds, "License payment is 1 day late", "warn", "/license"},
		{"certificate soon", func(f *heroFacts) { f.Certs, f.CertsEnd = 1, heroIn(7) }, heroCertSoon, "1 certificate expires soon", "warn", "/domains?ssl=expiring"},
		{"certificate of a moved domain", func(f *heroFacts) { f.ExpiredUnused = 1 }, heroCertSoon, "1 old certificate has expired", "warn", "/domains?ssl=expired"},
		{"check failed", func(f *heroFacts) { f.Failed, f.FailedNames = 1, []string{"mail_queue"} }, heroCheckFailed, "Still a problem: mail queue", "warn", "/emails/queue"},
		{"check of an older opencli", func(f *heroFacts) { f.Failed = 2 }, heroCheckFailed, "2 checks failed", "warn", "/notifications"},
		{"no backups", func(f *heroFacts) { f.NoBackups = true }, heroNoBackups, "Account backups are not set up", "warn", "/backups/user"},
		{"system ends", func(f *heroFacts) { f.OSEnd = heroIn(84) }, heroOSEnds, "Ubuntu 22.04 support ends in 84 days", "warn", "/server/migrate"},
		{"php ends", func(f *heroFacts) { f.PHP, f.PHPDomains, f.PHPEnd = "8.2", 14, heroIn(61) }, heroPHPEnds, "PHP 8.2 support ends in 61 days", "warn", "/domains"},
		{"year", func(f *heroFacts) { f.Uptime = 367 * heroDay }, 0, "1 year without a restart", "ok", "/server/resource-usage/history"},
		{"fine", func(f *heroFacts) {}, 0, "Everything is running", "ok", "/user/new"},
	}
}

func TestHeroEverySituation(t *testing.T) {
	seen := map[heroLevel]bool{}
	for _, c := range heroCases() {
		f := heroFine()
		c.set(&f)
		h := pickHero(f, heroNow)
		if h.Title != c.title || h.Tone != c.tone || h.Level != c.level || h.LinkHref != c.href || h.LinkText == "" || h.Text == "" {
			t.Errorf("%s: got %q %s level %d %q, text %q", c.name, h.Title, h.Tone, h.Level, h.LinkHref, h.Text)
		}
		if len(h.Also)+len(h.Rest) != 0 {
			t.Errorf("%s: also %+v %+v", c.name, h.Also, h.Rest)
		}
		if l := h.Line; l != nil && (l.Now < 0 || l.Now > 100 || l.A > l.B || l.FromDate == "" || l.ToDate == "") {
			t.Errorf("%s: wrong line %+v", c.name, l)
		}
		seen[h.Level] = true
	}
	for l := heroDatabaseDown; l <= heroPHPEnds; l++ {
		if !seen[l] {
			t.Errorf("level %d has no case", l)
		}
	}
}

// every situation against the first one of the next level, the notifications of the lower levels are newer
func TestHeroOrder(t *testing.T) {
	cases := heroCases()
	for i, c := range cases {
		for _, lower := range cases[i+1:] {
			if lower.level == c.level || c.level == 0 {
				continue
			}
			f := heroFine()
			lower.set(&f)
			c.set(&f)
			h := pickHero(f, heroNow)
			if h.Level != c.level {
				t.Errorf("%s and %s: %q won", c.name, lower.name, h.Title)
			}
			if lower.level > c.level+1 {
				break
			}
		}
	}
	// the newest first within a level
	f := heroFine()
	withNote(heroNote("warning", "Older", "x", 3*time.Hour))(&f)
	withNote(heroNote("warning", "Newer", "x", time.Hour))(&f)
	if h := pickHero(f, heroNow); h.Title != "Newer" || len(h.Also) != 1 || h.Also[0].Title != "Older" {
		t.Errorf("within a level: %q, also %+v", h.Title, h.Also)
	}
}

func TestHeroSeveral(t *testing.T) {
	f := heroFine()
	all := []string{"caddy", "disk full", "certificate expired", "restart", "no backups", "php ends"}
	for _, c := range heroCases() {
		for _, name := range all {
			if c.name == name {
				c.set(&f)
			}
		}
	}
	// the same full disk from sentinel isn't another problem
	f.Notes = append(f.Notes, heroNote("warning", "Running out of Disk Space!", "Disk usage is 96%", time.Hour))
	h := pickHero(f, heroNow)
	if h.Title != "Websites are down" || len(h.Also) != 3 || h.Also[0].Title != "Disk is 96% full" || len(h.Rest) != 2 {
		t.Fatalf("%q also %+v rest %+v", h.Title, h.Also, h.Rest)
	}
	// a single one that is left is shown, not counted
	f.PHPDomains = 0
	if h := pickHero(f, heroNow); len(h.Also) != 4 || h.Rest != nil {
		t.Errorf("one left: also %d, rest %d", len(h.Also), len(h.Rest))
	}
}

func TestHeroFalseAlarms(t *testing.T) {
	never := func(f *heroFacts) { f.LastCheck, f.Failed = time.Time{}, -1 }
	for name, c := range map[string]struct {
		set   func(f *heroFacts)
		title string
	}{
		"no check yet":              {never, "Server is up"},
		"weeks after the year":      {func(f *heroFacts) { f.Uptime = 400 * heroDay }, "Everything is running"},
		"paused server":             {withNode(cluster.NodeHealth{Paused: true}), "Everything is running"},
		"updating server":           {withNode(cluster.NodeHealth{Updating: true}), "Everything is running"},
		"server not reached yet":    {func(f *heroFacts) { f.Nodes = []cluster.NodeHealth{{Name: "node2.example.com"}} }, "Everything is running"},
		"server without accounts":   {withNode(cluster.NodeHealth{Online: true, Down: []string{"caddy", "openpanel", "podman"}}), "Everything is running"},
		"trial with weeks left":     {func(f *heroFacts) { f.LicenseStart, f.LicenseEnd = heroIn(-10), heroIn(20) }, "Everything is running"},
		"monthly license":           {func(f *heroFacts) { f.LicenseStart, f.LicenseEnd, f.LicenseCycle = heroIn(-85), heroIn(5), "Monthly" }, "Everything is running"},
		"updates since yesterday":   {func(f *heroFacts) { f.Updates, f.UpdatesSince = 3, heroIn(-1) }, "Everything is running"},
		"system supported for long": {func(f *heroFacts) { f.OSEnd = heroIn(200) }, "Everything is running"},
		"MariaDB that answers":      {withNote(heroNote("critical", "MariaDB service not active", "x", time.Hour)), "Everything is running"},
		"failed login only":         {func(f *heroFacts) { f.Failed, f.FailedNames = 1, []string{"new_logins"} }, "Server is up"},
		"backup fixed by a later run": {func(f *heroFacts) {
			withNote(heroNote("critical", "Backup failed", "Backup failed for 6 of 7 users: a", 9*time.Hour))(f)
			f.Backup.Good = heroNow.Add(-time.Hour)
		}, "Everything is running"},
		"disk that the last check knows": {func(f *heroFacts) {
			n := heroNote("critical", "Disk sda is failing", "x", time.Hour)
			n.Details = &NotificationDetails{Kind: "smart"}
			f.Notes, f.SmartKnown = []Notification{n}, true
		}, "Everything is running"},
	} {
		f := heroFine()
		c.set(&f)
		if h := pickHero(f, heroNow); h.Title != c.title || h.Tone != "ok" {
			t.Errorf("%s: %q, %s", name, h.Title, h.Text)
		}
	}
}

func TestHeroOldData(t *testing.T) {
	f := heroFine()
	f.LastCheck, f.CheckStopped, f.Failed = heroNow.Add(-26*time.Hour), true, 1
	withNote(heroNote("critical", "phpmyadmin not active — users can not access databases!", "x", 26*time.Hour))(&f)
	h := pickHero(f, heroNow)
	if !strings.Contains(h.Text, "1d 2h ago") {
		t.Errorf("the age is missing: %q", h.Text)
	}
	if len(h.Also) != 1 || !strings.Contains(h.Also[0].Text, "Nothing was checked since 9 January") {
		t.Errorf("also %+v", h.Also)
	}
}

func TestFailedChecksExplained(t *testing.T) {
	f := heroFine()
	f.Failed, f.FailedNames = 2, []string{"phpmyadmin", "swap_usage"}
	withNote(heroNote("critical", "phpmyadmin not active — users can not access databases!", "x", time.Hour))(&f)
	h := pickHero(f, heroNow)
	if len(h.Also) != 1 || h.Also[0].Title != "Still a problem: swap" || h.Also[0].LinkHref != "/server/swap" {
		t.Errorf("also %+v", h.Also)
	}
	f = heroFine()
	f.Failed, f.FailedNames = 2, []string{"caddy", "named"}
	if h := pickHero(f, heroNow); h.Title != "2 checks still fail" || !strings.Contains(h.Text, "Caddy and DNS server") || h.LinkText != "Open Services" {
		t.Errorf("%q %q %q", h.Title, h.Text, h.LinkText)
	}
}

func TestHeroNotes(t *testing.T) {
	orig := chromeSite.PanelVersion
	t.Cleanup(func() { chromeSite.PanelVersion = orig })
	chromeSite.PanelVersion = "2.2.1"
	withScratchNotificationsLogForChrome(t)
	check := heroNow.Add(-3 * time.Minute)
	off := heroNote("critical", "phpmyadmin not active — users can not access databases!", "x", 30*time.Hour)
	read, resolved := heroNote("critical", "a", "x", time.Hour), heroNote("critical", "b", "x", time.Hour)
	read.Status, resolved.ResolvedAt = "read", "2027-01-10 13:00:00"
	news := heroNote("warning", "Domain deleted", "x", time.Hour)
	news.Category = "action"
	for name, c := range map[string]struct {
		n     Notification
		check time.Time
		shown bool
	}{
		"stopped now":               {heroNote("critical", off.Title, "x", 5*time.Minute), check, true},
		"turned off by the admin":   {off, check, false},
		"no newer check":            {off, heroNow.Add(-29 * time.Hour), true},
		"read":                      {read, check, false},
		"resolved":                  {resolved, check, false},
		"news":                      {news, check, false},
		"login":                     {heroNote("warning", "Admin user1 accessed from new IP: 192.0.2.1", "x", 0), check, false},
		"reboot":                    {heroNote("warning", "SYSTEM REBOOT!", "x", 0), check, false},
		"old warning":               {heroNote("warning", "High Memory Usage!", "x", 25*time.Hour), check, false},
		"old critical":              {heroNote("critical", "x", "x", 8*heroDay), check, false},
		"OpenAdmin itself":          {heroNote("critical", "OpenAdmin service not accessible!", "x", 0), check, false},
		"failed update to an older": {heroNote("critical", "OpenPanel update failed!", "OpenPanel 2.2.1 didn't start, the server still runs the previous version.", 0), check, false},
		"failed update to a newer":  {heroNote("critical", "OpenPanel update failed!", "Update to version 2.2.2 did not finish within 30 minutes", 0), check, true},
		"malware":                   {malwareNote("imunify_scan", 2, 0), check, true},
		"cleaned malware":           {func() Notification { n := malwareNote("imunify_scan", 2, 2); n.Severity = "info"; return n }(), check, false},
	} {
		if got := heroNotes([]Notification{c.n, c.n}, c.check, heroNow); (len(got) == 1) != c.shown || len(got) > 1 {
			t.Errorf("%s: %d shown", name, len(got))
		}
	}
	if n := parseNotification(`{"status":"unread","severity":"error","title":"x","time":"2027-01-10 13:00:00"}`); n.Severity != "critical" {
		t.Errorf("severity error is %q", n.Severity)
	}
}

func TestFullDisks(t *testing.T) {
	m := func(dev, mount, fs string, pct float64) map[string]any {
		return map[string]any{"device": dev, "mountpoint": mount, "fstype": fs, "percent": pct}
	}
	got := fullDisks([]map[string]any{m("/dev/sda1", "/", "ext4", 91), m("/dev/sda1", "/var/lib/x", "ext4", 91), m("/dev/sdb1", "/home", "xfs", 79.9),
		m("/dev/sr0", "/media/cd", "iso9660", 100), m("/dev/sdc1", "/mnt/backup", "ext4", 99), m("/dev/loop1", "/snap/x", "squashfs", 100), {"device": "x", "mountpoint": "/y", "error": "no"}})
	if len(got) != 1 || got[0].Mount != "/" || got[0].name() != "Disk" {
		t.Errorf("%+v", got)
	}
}

func TestHeroSmart(t *testing.T) {
	orig := DiskHealthPath
	t.Cleanup(func() { DiskHealthPath = orig })
	DiskHealthPath = filepath.Join(t.TempDir(), "disk_health.json")
	withScratchNotificationsLogForChrome(t)
	write := func(at time.Time) {
		os.WriteFile(DiskHealthPath, []byte(fmt.Sprintf(`{"checked_at":%d,"disks":[{"name":"sda","problems":[{"severity":"critical","title":"Disk sda is failing","text":"Replace it."},{"severity":"warning","title":"Disk sda is hot","text":"Cool it."}]}]}`, at.Unix())), 0o644)
	}
	if _, known := heroSmart(nil); known {
		t.Error("known without a file")
	}
	write(time.Now())
	read := []Notification{{Title: "Disk sda is failing", Status: "read"}, {Title: "Disk sda is hot", Status: "read"}}
	if got, _ := heroSmart(nil); len(got) != 2 {
		t.Errorf("%+v", got)
	}
	// a failing disk stays after its notification is read
	if got, known := heroSmart(read); !known || len(got) != 1 || !got[0].Critical {
		t.Errorf("after reading: %+v", got)
	}
	write(time.Now().Add(-25 * time.Hour))
	if _, known := heroSmart(nil); known {
		t.Error("a day old state is used")
	}
}

func TestHeroDates(t *testing.T) {
	now := time.Date(2027, 1, 5, 14, 0, 0, 0, time.UTC)
	failed := func(n int) []summaryBackupAccount { return make([]summaryBackupAccount, n) }
	missed := &summaryBackup{Tone: "bad", Status: "The scheduled backup didn't run."}
	good := &summaryBackup{Ran: true, Finished: true, OK: true, Done: 4, Tone: "ok", Started: "02:00"}
	for name, c := range map[string]struct {
		days map[string]*summaryBackup
		want heroBackups
	}{
		"none":           {nil, heroBackups{}},
		"still running":  {map[string]*summaryBackup{"05": {Ran: true, Tone: "ok"}, "04": missed, "02": good}, heroBackups{Last: now.AddDate(0, 0, -3), Why: missed.Status}},
		"good today":     {map[string]*summaryBackup{"05": good, "04": missed}, heroBackups{Good: time.Date(2027, 1, 5, 2, 0, 0, 0, time.UTC)}},
		"never good":     {map[string]*summaryBackup{"05": missed, "04": missed}, heroBackups{Why: missed.Status, Failing: true}},
		"most failed":    {map[string]*summaryBackup{"05": {Ran: true, Finished: true, Done: 1, Failed: failed(9), Tone: "bad", Status: "x"}, "04": good}, heroBackups{Last: now.AddDate(0, 0, -1), Why: "x", Failed: 9, Accounts: 10}},
		"one of ten bad": {map[string]*summaryBackup{"05": {Ran: true, Finished: true, Done: 9, Failed: failed(1), Tone: "bad", Status: "x"}}, heroBackups{}},
	} {
		if got := recentBackups(now, func(d string) *summaryBackup { return c.days[strings.TrimPrefix(d, "2027-01-")] }); got != c.want {
			t.Errorf("%s: %+v, want %+v", name, got, c.want)
		}
	}
	v, n, end := nextPHPEnd(map[string]int{"8.1": 9, "8.3": 2, "8.4": 5}, map[string]phpVersionStatus{"8.1": {EOLDate: "2025-12-31"}, "8.3": {EOLDate: "2027-12-31"}, "8.4": {EOLDate: "2028-12-31"}}, now)
	if v != "8.3" || n != 2 || end.Year() != 2027 {
		t.Errorf("next PHP %s %d %v", v, n, end)
	}
	if s, e, cycle := licenseDates(`{"Registration Date":"2026-12-21","Next Due Date":"0000-00-00","Billing Cycle":"Monthly"}`, time.UTC); s.IsZero() || !e.IsZero() || cycle != "Monthly" {
		t.Errorf("a license without an end gave %v %v %q", s, e, cycle)
	}
	if got := osShortNameRe.FindString("Ubuntu 22.04.5 LTS"); got != "Ubuntu 22.04" {
		t.Errorf("short name %q", got)
	}

	orig := heroUpdatesSincePath
	t.Cleanup(func() { heroUpdatesSincePath = orig })
	heroUpdatesSincePath = filepath.Join(t.TempDir(), "since")
	first := updatesWaitSince(true, now)
	if again := updatesWaitSince(true, now.Add(50*time.Hour)); !again.Equal(first) {
		t.Errorf("waits since %v, then %v", first, again)
	}
	if updatesWaitSince(false, now); !updatesWaitSince(true, now.Add(60*time.Hour)).Equal(now.Add(60 * time.Hour)) {
		t.Error("starts again after they were installed")
	}
}

func TestNoBackupsSetUp(t *testing.T) {
	origType, origValid := chromeSite.LicenseType, ChromeLicenseValid
	t.Cleanup(func() { chromeSite.LicenseType, ChromeLicenseValid = origType, origValid })
	ChromeLicenseValid = nil
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, c := range []struct {
		license, schedule string
		old               int
		want              bool
	}{
		{"Community", "", 0, false}, {"Enterprise", "0 3 * * *", 3, false}, {"Enterprise", "", 0, false}, {"Enterprise", "", 3, true},
	} {
		chromeSite.LicenseType = c.license
		cron := "# no backups\n"
		if c.schedule != "" {
			cron = c.schedule + " root opencli docker-backup --all\n"
		}
		withScratchCronFile(t, cron)
		if c.license == "Enterprise" && backupsUserSchedule() == backupScheduleChoices["disabled"] {
			mock.ExpectQuery("SELECT COUNT").WillReturnRows(sqlmock.NewRows([]string{"n"}).AddRow(c.old))
		}
		if got := noBackupsSetUp(db); got != c.want {
			t.Errorf("%+v: %v", c, got)
		}
	}
}

func TestUptimeText(t *testing.T) {
	for d, want := range map[time.Duration]string{
		5 * time.Minute: "5 minutes", 61 * time.Minute: "1 hour 1 minute", 24 * time.Hour: "1 day", 50 * time.Hour: "2 days 2 hours",
	} {
		if got := uptimeText(d); got != want {
			t.Errorf("%v: %q, want %q", d, got, want)
		}
	}
}

func TestHeroOnDashboard(t *testing.T) {
	r := httptest.NewRequest("GET", "/dashboard", nil)
	f := heroFine()
	for _, c := range heroCases() {
		switch c.name {
		case "caddy", "disk full", "certificate expired", "restart", "no backups", "php ends":
			c.set(&f)
		}
	}
	many := pickHero(f, heroNow)
	for _, hero := range append([]heroState{many, pickHero(heroFine(), heroNow)}, many.Also...) {
		w := httptest.NewRecorder()
		if err := webtemplates.Render(w, "dashboard.html", dashboardPageData{Chrome: buildChrome(r, "Dashboard"), Layout: (&Dashboard{}).layout(r), Hero: &hero}); err != nil {
			t.Fatal(err)
		}
		out := html.UnescapeString(w.Body.String())
		if !strings.Contains(out, hero.Text) || (hero.Line != nil) != strings.Contains(out, `class="tm-bar"`) || !strings.Contains(out, "</html>") {
			t.Errorf("%s: the top of the dashboard is missing something", hero.Title)
		}
		if strings.Contains(out, ">2 more</a>") != (len(hero.Rest) == 2) {
			t.Errorf("%s: wrong number of the others", hero.Title)
		}
	}
}

func TestDashboardWithoutDatabase(t *testing.T) {
	withScratchNotificationsLogForChrome(t, `{"status":"unread","severity":"critical","source":"sentinel","title":"MariaDB service not active","message":"x","time":"`+time.Now().Format(notificationTimeFormat)+`"}`)
	get := func(role string) string {
		db, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		mock.ExpectQuery(`SELECT`).WillReturnError(sqlErrConnRefused{})
		srv, client := dashboardTestServer(t, &Dashboard{MySQL: db}, role)
		resp, err := client.Get(srv.URL + "/dashboard")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 200 || !strings.Contains(string(body), "</html>") {
			t.Fatalf("%s: status %d, %d bytes", role, resp.StatusCode, len(body))
		}
		return string(body)
	}
	if out := get("admin"); !strings.Contains(out, "The database doesn&#39;t answer") || strings.Contains(out, "MariaDB service not active</a>") || strings.Contains(out, "<!-- STATISTICS -->") {
		t.Error("the admin isn't told that the database is down")
	}
	if out := get("reseller"); strings.Contains(out, "op-hero") || strings.Contains(out, "The database doesn") {
		t.Error("a reseller sees the state of the server")
	}
}

func TestHeroSecurity(t *testing.T) {
	confs, certs := withScratchCaddyDomainsDir(t), withScratchSSLBaseDir(t)
	orig := heroUpdatesSincePath
	heroUpdatesSincePath = filepath.Join(t.TempDir(), "since")
	secCache.Lock()
	origRep := secCache.report
	secCache.report = &secReport{Layers: []secLayer{
		{ID: "ssl", Facts: map[string]any{"expiring": []any{"soon.example.com", "renewed.example.com"}, "expired": []any{"visited.example.com", "moved.example.com", "own.example.com", "off.example.com"}, "acme_failed_24h": []any{"visited.example.com"}}},
		{ID: "os_updates", Facts: map[string]any{"security_updates": 4.0, "kernel_updates": 1.0}},
	}}
	secCache.Unlock()
	t.Cleanup(func() {
		heroUpdatesSincePath = orig
		secCache.Lock()
		secCache.report = origRep
		secCache.Unlock()
	})
	for domain, days := range map[string]int{"soon": 5, "renewed": 80, "visited": -3, "moved": -40, "off": -2} {
		domain += ".example.com"
		conf := "tls {\n on_demand\n}\nreverse_proxy x\n"
		if domain == "off.example.com" {
			conf = "tls {\n on_demand\n}\nfile_server\n"
		}
		os.WriteFile(filepath.Join(confs, domain+".conf"), []byte(conf), 0o644)
		writeTestCert(t, filepath.Join(certs, "acme-v02.api.letsencrypt.org-directory", domain, domain+".crt"), time.Now().AddDate(0, 0, days))
	}
	var d heroDates
	d.addSecurity(time.Now())
	if d.Certs != 1 || d.Expired != 1 || d.ExpiredUnused != 1 || daysBetween(time.Now(), d.ExpiredAt) != -3 || d.Updates != 5 || d.UpdatesSince.IsZero() {
		t.Errorf("%+v", d)
	}
}
