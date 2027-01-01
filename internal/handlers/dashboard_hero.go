package handlers

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"openadmin/internal/cluster"
	"openadmin/internal/webtemplates"
)

// heroState is the big sentence of the dashboard with one thing to do next, Tone is ok, warn or bad
type heroState struct {
	Title, Text, Tone, LinkText, LinkHref string
	Uptime                                string
	Line                                  *heroLine
	// Level is the place in heroOrder, newest At first within one
	Level heroLevel
	At    time.Time
	// Also is what else waits, less urgent than the title, Rest is what didn't fit there
	Also, Rest []heroState
}

// heroLine is the time line under the sentence, Now, A and B are percents and A to B is colored
type heroLine struct {
	From, FromDate, To, ToDate string
	Now, A, B                  int
	Ticks                      []heroTick
}

type heroTick struct {
	At   int
	Name string
}

func timesOf(n int, one string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %ss", n, one)
}

func uptimeText(d time.Duration) string {
	days, hours, mins := int(d.Hours())/24, int(d.Hours())%24, int(d.Minutes())%60
	switch {
	case days > 0 && hours > 0:
		return timesOf(days, "day") + " " + timesOf(hours, "hour")
	case days > 0:
		return timesOf(days, "day")
	case hours > 0:
		return timesOf(hours, "hour") + " " + timesOf(mins, "minute")
	}
	return timesOf(mins, "minute")
}

// heroLevel is how urgent a situation is, the first one in this list is the headline
type heroLevel int

const (
	heroDatabaseDown heroLevel = iota + 1
	// websites don't open
	heroWebDown
	// logins, DNS or mail don't work
	heroPanelDown
	// another server of the cluster is off or has a stopped service
	heroServerDown
	heroDiskFull
	heroDiskFailing
	heroCheckStopped
	heroLicenseInvalid
	heroCertExpired
	heroCertDays
	heroBackupsFail
	// malware, no firewall or a scanner that doesn't scan
	heroSecurity
	heroOSEnded
	// failed update, full swap and every other critical notification
	heroCritical
	heroDiskHigh
	heroWarning
	heroRestart
	heroOSUpdates
	heroLicenseEnds
	heroCertSoon
	heroCheckFailed
	heroNoBackups
	heroOSEnds
	heroPHPEnds
)

// heroFacts is everything the sentence can be about, a zero date or number means it isn't known
type heroFacts struct {
	DBDown bool
	// unread notifications that still matter
	Notes []Notification
	// other servers of a cluster master
	Nodes []cluster.NodeHealth
	Disks []heroDisk
	// SmartKnown is set when the state of the disks is known, notifications about them say nothing more then
	Smart      []smartNote
	SmartKnown bool
	// last check of sentinel, CheckStopped when it should have run again by now
	LastCheck    time.Time
	CheckStopped bool
	// failed checks of the last run, -1 when there was none, older opencli doesn't name them
	Failed      int
	FailedNames []string
	// the key is an Enterprise one but the license server doesn't accept it
	LicenseInvalid bool
	Uptime         time.Duration

	OS                       string
	OSEnd                    time.Time
	KernelNew, KernelRunning string
	KernelAt                 time.Time
	heroDates
}

// heroDisk is a mounted disk that is filling up
type heroDisk struct {
	Mount string
	Used  float64
}

func (d heroDisk) name() string {
	if d.Mount == "/" {
		return "Disk"
	}
	return "Disk " + d.Mount
}

const heroDay = 24 * time.Hour

// daysBetween counts calendar days, so tomorrow is 1 also late in the evening
func daysBetween(from, to time.Time) int {
	day := func(t time.Time) time.Time {
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	}
	return int(day(to).Sub(day(from)).Hours() / 24)
}

// heroSituations is everything that needs the admin, in the order of heroLevel
func heroSituations(f heroFacts, now time.Time) []heroState {
	var out []heroState
	add := func(level heroLevel, h heroState) {
		h.Level = level
		out = append(out, h)
	}
	short := func(t time.Time) string { return t.Format("2 Jan") }
	long := func(t time.Time) string { return t.Format("2 Jan 2006") }
	day := func(t time.Time) string { return t.Format("2 January") }

	if f.DBDown {
		add(heroDatabaseDown, heroState{Title: "The database doesn't answer", Text: "Nobody can log in to OpenPanel and accounts can't be changed. Check the log of MariaDB and start it again.", Tone: "bad", LinkText: "Open Services", LinkHref: "/services"})
	}
	if h, ok := heroNodes(f.Nodes); ok {
		add(heroServerDown, h)
	}
	for _, d := range f.Disks {
		h := heroState{Title: fmt.Sprintf("%s is %.0f%% full", d.name(), d.Used), Text: "Databases, mail and backups stop when it fills up. Delete what isn't needed or add space.", Tone: "warn", LinkText: "See what takes the space", LinkHref: "/server/resource-usage#disk"}
		switch {
		case d.Used >= webtemplates.UseBad:
			h.Tone = "bad"
			add(heroDiskFull, h)
		case d.Used >= webtemplates.UseWarn:
			add(heroDiskHigh, h)
		}
	}
	for _, p := range f.Smart {
		h := heroState{Title: p.Title, Text: p.Text, Tone: "warn", LinkText: "See the disk", LinkHref: "/server/resource-usage#disk"}
		if p.Critical {
			h.Tone = "bad"
			add(heroDiskFailing, h)
		} else {
			add(heroWarning, h)
		}
	}
	if f.CheckStopped {
		add(heroCheckStopped, heroState{Title: "Nobody watches the services", Text: "The last health check ran " + humanizeAgo(f.LastCheck, now) + ", it should run every 5 minutes. Check that cron runs and that the sentinel job is on.", Tone: "bad", LinkText: "See the cron jobs", LinkHref: "/server/crons"})
	}
	if f.LicenseInvalid {
		add(heroLicenseInvalid, heroState{Title: "Enterprise license is not active", Text: "Emails and resellers are turned off. Renew the license, or check that this server can reach the license server.", Tone: "bad", LinkText: "Check the license", LinkHref: "/license"})
	}

	if f.Expired > 0 {
		h := heroState{Title: countWord(f.Expired, "certificate has expired", "certificates have expired"), Text: "Visitors see a security warning. Point the domain to this server so it renews, or upload a new certificate.", Tone: "bad", LinkText: "See the domains", LinkHref: "/domains?ssl=expired",
			Line: &heroLine{From: "Expired", FromDate: short(f.ExpiredAt), To: "Today", ToDate: short(now), Now: 100, B: 100}}
		if f.Expired > 1 {
			h.Text, h.Line.From = "Visitors see a security warning. Point the domains to this server so they renew, or upload new certificates.", "First one expired"
		}
		add(heroCertExpired, h)
	}
	if f.ExpiredUnused > 0 {
		h := heroState{Title: countWord(f.ExpiredUnused, "old certificate has expired", "old certificates have expired"), Text: "The domain probably points to another server now. Point it back here or delete it.", Tone: "warn", LinkText: "See the domains", LinkHref: "/domains?ssl=expired"}
		if f.ExpiredUnused > 1 {
			h.Text = "These domains probably point to another server now. Point them back here or delete them."
		}
		add(heroCertSoon, h)
	}
	if certDays := daysBetween(now, f.CertsEnd); f.Certs > 0 && certDays >= 0 {
		h := heroState{Title: fmt.Sprintf("%d certificates expire soon", f.Certs), Text: "They couldn't renew, usually because the domain points to another server.", Tone: "warn", LinkText: "See the domains", LinkHref: "/domains?ssl=expiring",
			Line: &heroLine{From: "14 days before", FromDate: short(f.CertsEnd.Add(-sslExpiringSoonWindow)), To: "First one expires", ToDate: short(f.CertsEnd)}}
		if f.Certs == 1 {
			h.Title, h.Text, h.Line.To = "1 certificate expires soon", "It couldn't renew, usually because the domain points to another server.", "Expires"
		}
		h.Line.left(f.CertsEnd.Add(-sslExpiringSoonWindow), f.CertsEnd, now)
		level := heroCertSoon
		if certDays <= 3 {
			level, h.Tone = heroCertDays, "bad"
		}
		add(level, h)
	}

	backup, ok := f.backupSituation(now)
	if ok {
		add(heroBackupsFail, backup)
	}
	if f.NoBackups {
		add(heroNoBackups, heroState{Title: "Account backups are not set up", Text: "If a disk dies or someone deletes a website, there is nothing to restore. Choose where the backups go and how often.", Tone: "warn", LinkText: "Set up backups", LinkHref: "/backups/user"})
	}

	if !f.OSEnd.IsZero() {
		osDays := daysBetween(now, f.OSEnd)
		h := heroState{Title: f.OS + " support ends in " + timesOf(osDays, "day"), Text: "After " + day(f.OSEnd) + " this server gets no more security updates. Move the accounts to a new server before that.", Tone: "warn", LinkText: "Plan a move", LinkHref: "/server/migrate"}
		start := f.OSEnd.Add(-90 * heroDay)
		level := heroOSEnded
		switch {
		case osDays < 0:
			h.Title, h.Tone = timesOf(-osDays, "day")+" without security updates", "bad"
			h.Text = f.OS + " support ended on " + long(f.OSEnd) + ". New holes in the system stay open until you move."
			h.Line = &heroLine{From: "Support ended", FromDate: short(f.OSEnd), To: "Today", ToDate: short(now), Now: 100, B: 100}
		case osDays == 0:
			h.Title, h.Tone = f.OS+" support ends today", "bad"
		case osDays <= 14:
			h.Title, h.Tone = "Security updates stop in "+timesOf(osDays, "day"), "bad"
			h.Text = f.OS + " support ends on " + day(f.OSEnd) + ". Move the accounts to a server with a current release."
		default:
			level = heroOSEnds
		}
		if h.Line == nil {
			h.Line = &heroLine{From: "90 days before", FromDate: short(start), To: "Support ends", ToDate: long(f.OSEnd)}
			h.Line.left(start, f.OSEnd, now)
			h.Line.months(start, f.OSEnd)
		}
		if osDays <= 90 {
			add(level, h)
		}
	}
	if f.KernelNew != "" {
		h := heroState{Title: "Restart to finish the kernel update", Text: "Kernel " + f.KernelNew + " is installed, the server still runs " + f.KernelRunning + ".", Tone: "warn", LinkText: "Reboot", LinkHref: "/server/reboot"}
		if !f.KernelAt.IsZero() && daysBetween(f.KernelAt, now) > 0 {
			h.Line = &heroLine{From: "Installed", FromDate: short(f.KernelAt), To: "Today", ToDate: short(now), Now: 100, B: 100}
		}
		add(heroRestart, h)
	}
	// most servers install these on their own within a day
	if f.Updates > 0 && now.Sub(f.UpdatesSince) >= 2*heroDay {
		add(heroOSUpdates, heroState{Title: countWord(f.Updates, "security update waits", "security updates wait"), Text: "Known holes stay open until they're installed. Run opencli update --system in the terminal.", Tone: "warn", LinkText: "Open the terminal", LinkHref: "/terminal"})
	}
	if h, ok := f.licenseSituation(now); ok && !f.LicenseInvalid {
		add(heroLicenseEnds, h)
	}
	if phpDays := daysBetween(now, f.PHPEnd); f.PHPDomains > 0 && phpDays >= 0 && phpDays <= 90 {
		h := heroState{Title: "PHP " + f.PHP + " support ends in " + timesOf(phpDays, "day"), Text: countWord(f.PHPDomains, "domain still uses it.", "domains still use it."), Tone: "warn", LinkText: "See the domains", LinkHref: "/domains",
			Line: &heroLine{From: "90 days before", FromDate: short(f.PHPEnd.Add(-90 * heroDay)), To: "Support ends", ToDate: long(f.PHPEnd)}}
		if phpDays == 0 {
			h.Title = "PHP " + f.PHP + " support ends today"
		}
		h.Line.left(f.PHPEnd.Add(-90*heroDay), f.PHPEnd, now)
		h.Line.months(f.PHPEnd.Add(-90*heroDay), f.PHPEnd)
		add(heroPHPEnds, h)
	}

	for _, n := range f.Notes {
		if f.alreadySaid(n, out) {
			continue
		}
		h := noteSituation(n)
		if f.CheckStopped && (n.Source == "sentinel" || n.Source == "") {
			h.Text += " Nothing was checked since " + f.LastCheck.Format("2 January 15:04") + "."
		}
		out = append(out, h)
	}
	if h, ok := f.failedChecks(now); ok {
		add(heroCheckFailed, h)
	}
	slices.SortStableFunc(out, func(a, b heroState) int {
		if a.Level != b.Level {
			return int(a.Level - b.Level)
		}
		return b.At.Compare(a.At)
	})
	return out
}

// heroNodes is about the other servers, a paused, updating or never reached one isn't a problem
func heroNodes(nodes []cluster.NodeHealth) (heroState, bool) {
	h := heroState{Tone: "bad", LinkText: "See the servers", LinkHref: "/server/cluster"}
	var bad []string
	for _, n := range nodes {
		if n.Paused || n.Updating || n.CheckedAt.IsZero() {
			continue
		}
		if !n.Online {
			bad = append(bad, n.Name)
			h.Title, h.Text = n.Name+" doesn't answer", "This server can't reach it. Check that it's on and that the port of its OpenAdmin is open."
			continue
		}
		var down []string
		for _, svc := range n.Down {
			// not started before the first account or domain, and podman only answers late while containers restart
			if svc == "podman" || svc == "openpanel" && n.Users == 0 || svc == "caddy" && n.Domains == 0 {
				continue
			}
			down = append(down, heroServiceName(svc))
		}
		if len(down) > 0 {
			bad = append(bad, n.Name)
			verb := " doesn't run on "
			if len(down) > 1 {
				verb = " don't run on "
			}
			h.Title, h.Text = joinWords(down)+verb+n.Name, "Open OpenAdmin of that server to see why and start it again."
		}
	}
	if len(bad) > 1 {
		h.Title, h.Text = fmt.Sprintf("%d servers have problems", len(bad)), "Off or with a stopped service: "+joinFirst(bad, 5)+"."
	}
	return h, len(bad) > 0
}

// licenseSituation is the end of a license that still works
func (f heroFacts) licenseSituation(now time.Time) (heroState, bool) {
	if f.LicenseEnd.IsZero() {
		return heroState{}, false
	}
	days := daysBetween(now, f.LicenseEnd)
	short := func(t time.Time) string { return t.Format("2 Jan") }
	h := heroState{Tone: "warn", LinkText: "Keep Enterprise", LinkHref: "/license"}
	// the first month is a trial or the first payment, later ones renew on their own when a card is saved
	if daysBetween(f.LicenseStart, f.LicenseEnd) <= 31 {
		h.Title, h.Text = timesOf(days, "day")+" of Enterprise left", "Accounts keep working after that, emails and resellers turn off."
		if days == 0 {
			h.Title = "Last day of Enterprise"
		}
		h.Line = &heroLine{From: "Started", FromDate: short(f.LicenseStart), To: "Ends", ToDate: short(f.LicenseEnd)}
		h.Line.left(f.LicenseStart, f.LicenseEnd, now)
		return h, days >= 0 && days <= 7
	}
	ahead := 7
	if strings.EqualFold(f.LicenseCycle, "monthly") {
		ahead = 3
	}
	h.LinkText = "See the license"
	h.Title, h.Text = "License is due in "+timesOf(days, "day"), "It renews on its own if a card is saved. If not, pay the invoice, so emails and resellers stay on."
	switch {
	case days == 0:
		h.Title = "License is due today"
	case days < 0:
		h.Title, h.Text = "License payment is "+timesOf(-days, "day")+" late", "Emails and resellers turn off if the invoice isn't paid."
	}
	return h, days >= -30 && days <= ahead
}

// heroCheck is a check of sentinel that can fail, Note is how the title of its notification starts
var heroChecks = map[string]struct{ Name, Note, Href string }{
	"caddy":            {"Caddy", "Caddy not active", "/services"},
	"csf":              {"firewall", "CSF Firewall not active", "/security/firewall"},
	"podman":           {"Podman", "Podman not active", "/services"},
	"docker":           {"Podman", "Podman not active", "/services"},
	"mysql":            {"MariaDB", "MariaDB service", "/services"},
	"panel":            {"OpenPanel", "OpenPanel", "/services"},
	"phpmyadmin":       {"phpMyAdmin", "phpmyadmin not active", "/services"},
	"named":            {"DNS server", "BIND9 not active", "/services"},
	"traffic":          {"connections", "High", "/security/firewall"},
	"system_load":      {"system load", "High System Load", "/server/processes?sort=cpu"},
	"ram_usage":        {"memory", "High Memory Usage", "/server/processes?sort=memory"},
	"cpu_usage":        {"CPU", "High CPU Usage", "/server/processes?sort=cpu"},
	"swap_usage":       {"swap", "", "/server/swap"},
	"podman_sockets":   {"services of some accounts", "Podman socket", "/users"},
	"domain_transfers": {"domain transfer", "A domain transfer", "/domains"},
	"dnssec":           {"DNSSEC", "DNSSEC", "/domains/dns"},
	"guard_root_dns":   {"protection of the internal DNS", "", "/security/firewall"},
	"mail_queue":       {"mail queue", "Large mail queue", "/emails/queue"},
	"mail_report":      {"mail server", "Mail delivery problems", "/services"},
	"if_panel_domain_and_ns_resolve_to_server": {"domain of the panels", "", "/settings/general"},
}

// failedChecks is for what no other sentence explains, usually because its notification was marked as read
func (f heroFacts) failedChecks(now time.Time) (heroState, bool) {
	h := heroState{Tone: "warn"}
	if f.Failed <= 0 || f.CheckStopped {
		return h, false
	}
	ago := ""
	if !f.LastCheck.IsZero() {
		ago = " " + humanizeAgo(f.LastCheck, now)
	}
	if f.FailedNames == nil {
		// without names a new login counts as failed too, and that is in the notifications
		for _, n := range f.Notes {
			if n.seenAt().After(f.LastCheck.Add(-10 * time.Minute)) {
				return h, false
			}
		}
		h.Title, h.Text = timesOf(f.Failed, "check")+" failed", "Something didn't pass the health check"+ago+". The notifications say what it was."
		h.LinkText, h.LinkHref = "See the notifications", "/notifications"
		return h, true
	}
	var names []string
	for _, id := range f.FailedNames {
		c, ok := heroChecks[id]
		if !ok || id == "mysql" || slices.Contains(names, c.Name) || slices.ContainsFunc(f.Notes, func(n Notification) bool {
			t := n.Title
			switch id {
			case "swap_usage":
				return strings.Contains(t, "SWAP")
			case "if_panel_domain_and_ns_resolve_to_server":
				return strings.Contains(t, "resolve to")
			case "panel":
				return strings.HasPrefix(t, "OpenPanel c") || strings.HasPrefix(t, "Redis")
			}
			return c.Note != "" && strings.HasPrefix(t, c.Note)
		}) {
			continue
		}
		if names = append(names, c.Name); len(names) == 1 {
			h.LinkText, h.LinkHref = "See the "+c.Name, c.Href
			if c.Href == "/services" {
				h.LinkText = "Open Services"
			}
		}
	}
	if len(names) == 0 {
		return h, false
	}
	h.Title = "Still a problem: " + names[0]
	if len(names) > 1 {
		h.Title = fmt.Sprintf("%d checks still fail", len(names))
	}
	h.Text = "Didn't pass the health check" + ago + ": " + joinWords(names) + "."
	return h, true
}

// left colors the line from today to its end
func (l *heroLine) left(from, to, now time.Time) {
	l.Now = heroPercent(from, to, now)
	l.A, l.B = l.Now, 100
}

func heroPercent(from, to, at time.Time) int {
	if !to.After(from) {
		return 0
	}
	return int(min(max(at.Sub(from).Hours()/to.Sub(from).Hours()*100, 0), 100))
}

// months marks the first of each month, not where it would touch the words at the ends
func (l *heroLine) months(from, to time.Time) {
	for m := time.Date(from.Year(), from.Month()+1, 1, 0, 0, 0, 0, from.Location()); m.Before(to); m = m.AddDate(0, 1, 0) {
		if at := heroPercent(from, to, m); at >= 34 && at <= 72 {
			l.Ticks = append(l.Ticks, heroTick{at, m.Format("Jan")})
		}
	}
}

// pickHero says the most urgent thing and keeps the next ones, when nothing waits it says so
func pickHero(f heroFacts, now time.Time) heroState {
	if all := heroSituations(f, now); len(all) > 0 {
		h := all[0]
		h.Also = all[1:min(len(all), 4)]
		h.Rest = all[1+len(h.Also):]
		// one more line is shorter than saying that there's one more
		if len(h.Rest) == 1 {
			h.Also, h.Rest = all[1:], nil
		}
		return h
	}
	h := heroState{Title: "Everything is running", Text: "The last health check found no problems.", Tone: "ok", LinkText: "Add an account", LinkHref: "/user/new"}
	// what failed was already marked as read or is only news
	if f.Failed != 0 {
		h.Title, h.Text = "Server is up", "Nothing needs your attention."
	}
	// for a week after each year
	if days := int(f.Uptime.Hours()) / 24; days >= 365 && days%365 < 7 {
		h.Title, h.Text = "1 year without a restart", "The server has been up since "+now.Add(-f.Uptime).Format("2 January 2006")+"."
		if years := days / 365; years > 1 {
			h.Title = fmt.Sprintf("%d years without a restart", years)
		}
		h.LinkText, h.LinkHref = "See the history", "/server/resource-usage/history"
		h.Line = &heroLine{From: "Last restart", FromDate: now.Add(-f.Uptime).Format("2 Jan 2006"), To: "Today", ToDate: now.Format("2 Jan 2006"), Now: 100, B: 100}
	}
	return h
}

// heroCheckLate is when a check that runs every 5 minutes counts as stopped, an update can pause it for half an hour
const heroCheckLate = 45 * time.Minute

// dashboardHero only reads memory and files, dbDown is from the query the page makes anyway
func dashboardHero(dbDown bool, now time.Time) *heroState {
	f := heroFacts{DBDown: dbDown, Failed: -1, Disks: heroDisks(), heroDates: savedHeroDates(), LicenseInvalid: chromeSite.LicenseType == "Enterprise" && licenseType() != "Enterprise"}
	if ClusterManager != nil && ClusterManager.IsMaster() {
		f.Nodes = ClusterManager.OtherServers()
	}
	boot, booted := upgradeNoticeBootTime()
	if booted {
		f.Uptime = now.Sub(boot)
	}
	if st, err := os.Stat(ResourceUsageSnapshotFile); err == nil && st.Size() > 0 {
		f.LastCheck = st.ModTime()
		f.CheckStopped = now.Sub(f.LastCheck) > heroCheckLate && (!booted || f.Uptime > heroCheckLate) && !updateNowRunning()
	}
	if last := loadResourceUsageSnapshots(15); len(last) > 0 {
		var row struct {
			Fail   *int     `json:"fail"`
			Failed []string `json:"failed"`
		}
		if json.Unmarshal(last[len(last)-1], &row) == nil && row.Fail != nil {
			f.Failed, f.FailedNames = *row.Fail, row.Failed
		}
	}
	entries, _ := readNotifications()
	f.Notes = heroNotes(entries, f.LastCheck, now)
	f.Smart, f.SmartKnown = heroSmart(entries)
	f.addSystem()
	h := pickHero(f, now)
	if booted {
		h.Uptime = uptimeText(f.Uptime)
	}
	return &h
}
