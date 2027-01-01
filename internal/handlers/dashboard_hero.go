package handlers

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// heroState is the big sentence of the dashboard with one thing to do next, Tone is ok, warn or bad
type heroState struct {
	Title, Text, Tone, LinkText, LinkHref string
	Uptime                                string
	Line                                  *heroLine
	// Also is what else waits, less urgent than the title
	Also []heroState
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

// heroFacts is everything the sentence can be about, a zero date or number means it isn't known
type heroFacts struct {
	Urgent   *urgentProblem
	DiskName string
	Disk     float64
	// failed checks of the last health run, -1 when there was none
	Failed int
	Uptime time.Duration

	OS                       string
	OSEnd                    time.Time
	KernelNew, KernelRunning string
	KernelAt                 time.Time
	heroDates
}

const heroDay = 24 * time.Hour

// daysBetween counts calendar days, so tomorrow is 1 also late in the evening
func daysBetween(from, to time.Time) int {
	day := func(t time.Time) time.Time {
		return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, time.UTC)
	}
	return int(day(to).Sub(day(from)).Hours() / 24)
}

// heroSituations is what needs the admin, the most urgent first: what is broken now, then what breaks soon, then what has months left
func heroSituations(f heroFacts, now time.Time) []heroState {
	var out []heroState
	add := func(ok bool, h func() heroState) {
		if ok {
			out = append(out, h())
		}
	}
	short := func(t time.Time) string { return t.Format("2 Jan") }
	long := func(t time.Time) string { return t.Format("2 Jan 2006") }
	day := func(t time.Time) string { return t.Format("2 January") }

	urgent := func() heroState {
		tone := "warn"
		if f.Urgent.Critical {
			tone = "bad"
		}
		return heroState{Title: f.Urgent.Title, Text: f.Urgent.Text, Tone: tone, LinkText: f.Urgent.LinkText, LinkHref: f.Urgent.LinkHref}
	}
	disk := func() heroState {
		tone := "warn"
		if f.Disk >= 95 {
			tone = "bad"
		}
		return heroState{Title: fmt.Sprintf("%s is %.0f%% full", f.DiskName, f.Disk), Text: "Databases, mail and backups stop when it fills up.", Tone: tone, LinkText: "See what takes the space", LinkHref: "/server/resource-usage#disk"}
	}
	certDays := daysBetween(now, f.CertsEnd)
	certs := func() heroState {
		h := heroState{Title: fmt.Sprintf("%d certificates expire soon", f.Certs), Text: "They couldn't renew, usually because the domain points to another server.", Tone: "warn", LinkText: "See the domains", LinkHref: "/domains",
			Line: &heroLine{From: "14 days before", FromDate: short(f.CertsEnd.Add(-sslExpiringSoonWindow)), To: "First one expires", ToDate: short(f.CertsEnd)}}
		if f.Certs == 1 {
			h.Title, h.Text, h.Line.To = "1 certificate expires soon", "It couldn't renew, usually because the domain points to another server.", "Expires"
		}
		if certDays <= 3 {
			h.Tone = "bad"
		}
		h.Line.left(f.CertsEnd.Add(-sslExpiringSoonWindow), f.CertsEnd, now)
		return h
	}
	hasCerts := f.Certs > 0 && certDays >= 0
	osDays := daysBetween(now, f.OSEnd)
	osEnds := func() heroState {
		h := heroState{Title: f.OS + " support ends in " + timesOf(osDays, "day"), Text: "After " + day(f.OSEnd) + " this server gets no more security updates. Move the accounts to a new server before that.", Tone: "warn", LinkText: "Plan a move", LinkHref: "/server/migrate"}
		start := f.OSEnd.Add(-90 * heroDay)
		switch {
		case osDays < 0:
			h.Title, h.Tone = timesOf(-osDays, "day")+" without security updates", "bad"
			h.Text = f.OS + " support ended on " + long(f.OSEnd) + ". New holes in the system stay open until you move."
			h.Line = &heroLine{From: "Support ended", FromDate: short(f.OSEnd), To: "Today", ToDate: short(now), Now: 100, B: 100}
			return h
		case osDays == 0:
			h.Title, h.Tone = f.OS+" support ends today", "bad"
		case osDays <= 14:
			h.Title, h.Tone = "Security updates stop in "+timesOf(osDays, "day"), "bad"
			h.Text = f.OS + " support ends on " + day(f.OSEnd) + ". Move the accounts to a server with a current release."
		}
		h.Line = &heroLine{From: "90 days before", FromDate: short(start), To: "Support ends", ToDate: long(f.OSEnd)}
		h.Line.left(start, f.OSEnd, now)
		h.Line.months(start, f.OSEnd)
		return h
	}
	licenseDays := daysBetween(now, f.LicenseEnd)
	phpDays := daysBetween(now, f.PHPEnd)

	add(f.Urgent != nil && f.Urgent.Critical, urgent)
	add(f.Disk >= 95, disk)
	add(!f.BackupLast.IsZero() && daysBetween(f.BackupLast, now) >= 2, func() heroState {
		return heroState{Title: "No backup for " + timesOf(daysBetween(f.BackupLast, now), "day"), Text: f.BackupWhy, Tone: "bad", LinkText: "See the backups", LinkHref: "/backups/user#runs",
			Line: &heroLine{From: "Last good backup", FromDate: short(f.BackupLast), To: "Today", ToDate: short(now), Now: 100, B: 100}}
	})
	add(hasCerts && certDays <= 3, certs)
	add(f.Disk >= 80 && f.Disk < 95, disk)
	add(f.Urgent != nil && !f.Urgent.Critical, urgent)
	add(!f.OSEnd.IsZero() && osDays <= 14, osEnds)
	add(f.KernelNew != "", func() heroState {
		h := heroState{Title: "Restart to finish the kernel update", Text: "Kernel " + f.KernelNew + " is installed, the server still runs " + f.KernelRunning + ".", Tone: "warn", LinkText: "Reboot", LinkHref: "/server/reboot"}
		if !f.KernelAt.IsZero() && daysBetween(f.KernelAt, now) > 0 {
			h.Line = &heroLine{From: "Installed", FromDate: short(f.KernelAt), To: "Today", ToDate: short(now), Now: 100, B: 100}
		}
		return h
	})
	// the first month is a trial or the first payment, later ones renew on their own
	add(!f.LicenseEnd.IsZero() && licenseDays >= 0 && licenseDays <= 7 && daysBetween(f.LicenseStart, f.LicenseEnd) <= 31, func() heroState {
		h := heroState{Title: timesOf(licenseDays, "day") + " of Enterprise left", Text: "Accounts keep working after that, emails and resellers turn off.", Tone: "warn", LinkText: "Keep Enterprise", LinkHref: "/license",
			Line: &heroLine{From: "Started", FromDate: short(f.LicenseStart), To: "Ends", ToDate: short(f.LicenseEnd)}}
		if licenseDays == 0 {
			h.Title = "Last day of Enterprise"
		}
		h.Line.left(f.LicenseStart, f.LicenseEnd, now)
		return h
	})
	add(hasCerts && certDays > 3, certs)
	add(f.Failed > 0, func() heroState {
		return heroState{Title: timesOf(f.Failed, "check") + " failed", Text: "The last health check found a problem.", Tone: "warn", LinkText: "Check the services", LinkHref: "/services"}
	})
	add(!f.OSEnd.IsZero() && osDays > 14 && osDays <= 90, osEnds)
	add(f.PHPDomains > 0 && phpDays >= 0 && phpDays <= 90, func() heroState {
		h := heroState{Title: "PHP " + f.PHP + " support ends in " + timesOf(phpDays, "day"), Text: countWord(f.PHPDomains, "domain still uses it.", "domains still use it."), Tone: "warn", LinkText: "See the domains", LinkHref: "/domains",
			Line: &heroLine{From: "90 days before", FromDate: short(f.PHPEnd.Add(-90 * heroDay)), To: "Support ends", ToDate: long(f.PHPEnd)}}
		if phpDays == 0 {
			h.Title = "PHP " + f.PHP + " support ends today"
		}
		h.Line.left(f.PHPEnd.Add(-90*heroDay), f.PHPEnd, now)
		h.Line.months(f.PHPEnd.Add(-90*heroDay), f.PHPEnd)
		return h
	})
	return out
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
		return h
	}
	h := heroState{Title: "Everything is running", Text: "The last health check found no problems.", Tone: "ok", LinkText: "Add an account", LinkHref: "/user/new"}
	if f.Failed < 0 {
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

func dashboardHero(urgent *urgentProblem, now time.Time) *heroState {
	f := heroFacts{Urgent: urgent, DiskName: "Disk", Failed: -1, heroDates: savedHeroDates()}
	for _, m := range diskUsageSnapshot() {
		mount, _ := m["mountpoint"].(string)
		// like the top bar, /mnt is left out
		if pct, ok := m["percent"].(float64); ok && pct > f.Disk && !strings.HasPrefix(mount, "/mnt") {
			f.Disk, f.DiskName = pct, "Disk"
			if mount != "/" {
				f.DiskName = "Disk " + mount
			}
		}
	}
	if last := loadResourceUsageSnapshots(15); len(last) > 0 {
		var row struct {
			Fail *int `json:"fail"`
		}
		if json.Unmarshal(last[len(last)-1], &row) == nil && row.Fail != nil {
			f.Failed = *row.Fail
		}
	}
	f.addSystem()
	boot, booted := upgradeNoticeBootTime()
	if booted {
		f.Uptime = now.Sub(boot)
	}
	h := pickHero(f, now)
	if booted {
		h.Uptime = uptimeText(f.Uptime)
	}
	return &h
}
