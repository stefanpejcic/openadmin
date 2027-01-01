package handlers

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"openadmin/internal/config"
)

// heroDates is what the dashboard sentence needs but takes too long to look up while the page waits
type heroDates struct {
	// certificates that end within 14 days, CertsEnd is the first of them
	Certs    int
	CertsEnd time.Time

	// certificates that already ended, ExpiredUnused are the ones no visitor asked for in the last day
	Expired, ExpiredUnused int
	ExpiredAt              time.Time

	LicenseStart, LicenseEnd time.Time
	LicenseCycle             string

	PHP        string
	PHPDomains int
	PHPEnd     time.Time

	Backup heroBackups
	// accounts exist for a week and neither the admin nor the users have backups
	NoBackups bool

	// security updates of the system, and since when they wait
	Updates      int
	UpdatesSince time.Time
}

// heroBackups is how the scheduled account backups of the last two weeks went
type heroBackups struct {
	// Last is the last good day, set only when a run after it was missed or failed
	Last time.Time
	Why  string
	// Failing is when there was no good one in two weeks
	Failing bool
	// accounts that failed in the newest run when it was more than half of them
	Failed, Accounts int
	// Good is the start of the newest run when nothing failed in it
	Good time.Time
}

var heroDatesSaved struct {
	sync.Mutex
	val heroDates
}

// heroSecurityChanged is poked when the security check has new results, so a renewed certificate doesn't wait for the next hour
var heroSecurityChanged = make(chan struct{}, 1)

func pokeHeroDates() {
	select {
	case heroSecurityChanged <- struct{}{}:
	default:
	}
}

// heroSecurityEvery is how often the checks the sentence needs run on a server where nobody opens the Security center
const heroSecurityEvery = 12 * time.Hour

func savedHeroDates() heroDates {
	heroDatesSaved.Lock()
	defer heroDatesSaved.Unlock()
	return heroDatesSaved.val
}

// WatchHeroDates looks the dates up every hour
func WatchHeroDates(db *sql.DB) {
	go func() {
		// the security check and the php.watch list load at startup too
		time.Sleep(20 * time.Second)
		var checked time.Time
		for {
			now := time.Now()
			v := loadHeroDates(db, now)
			saveHeroDates(func(d *heroDates) { *d = v })
			secCache.Lock()
			have, at := secCache.report != nil, secCache.at
			secCache.Unlock()
			if checked.IsZero() {
				checked = at
			}
			if have && now.Sub(checked) > heroSecurityEvery {
				checked = now
				recheckSecurity("os", "os_updates", "ssl")
			}
			for next := time.After(time.Hour); next != nil; {
				select {
				case <-next:
					next = nil
				case <-heroSecurityChanged:
					saveHeroDates(func(d *heroDates) { d.addSecurity(time.Now()) })
				}
			}
		}
	}()
}

func saveHeroDates(change func(d *heroDates)) {
	v := savedHeroDates()
	change(&v)
	heroDatesSaved.Lock()
	defer heroDatesSaved.Unlock()
	heroDatesSaved.val = v
}

func loadHeroDates(db *sql.DB, now time.Time) heroDates {
	var d heroDates
	d.addSecurity(now)
	if out, _, err := licenseRunOpenCLI("opencli", "license", "info", "--json"); err == nil {
		d.LicenseStart, d.LicenseEnd, d.LicenseCycle = licenseDates(out, now.Location())
	}
	if status, err := phpWatchStatuses(); err == nil {
		d.PHP, d.PHPDomains, d.PHPEnd = nextPHPEnd((&SecurityCenter{MySQL: db}).domainPHPVersions(), status, now)
	}
	d.Backup = recentBackups(now, summaryBackupFor)
	d.NoBackups = noBackupsSetUp(db)
	return d
}

// addSecurity takes the certificates and the system updates from the last security check
func (d *heroDates) addSecurity(now time.Time) {
	d.Certs, d.CertsEnd, d.Expired, d.ExpiredUnused, d.ExpiredAt = 0, time.Time{}, 0, 0, time.Time{}
	if f := securityFacts("ssl"); f != nil {
		asked := f.list("acme_failed_24h")
		for _, domain := range append(slices.Clone(f.list("expiring")), f.list("expired")...) {
			conf := readDomainConf(domain)
			if conf.Status == "suspended" {
				continue
			}
			// read again, it may be renewed since the check
			h := checkDomainSSLHealth(domain, conf.SSL, getCaddyTLSIndex())
			end := h.NotAfter.In(now.Location())
			switch {
			case h.Status == "expiring":
				if d.Certs++; d.CertsEnd.IsZero() || end.Before(d.CertsEnd) {
					d.CertsEnd = end
				}
			case h.Status == "expired" && conf.SSL == "automatic" && !slices.Contains(asked, domain):
				d.ExpiredUnused++
			case h.Status == "expired":
				if d.Expired++; d.ExpiredAt.IsZero() || end.Before(d.ExpiredAt) {
					d.ExpiredAt = end
				}
			}
		}
	}
	d.Updates, d.UpdatesSince = 0, time.Time{}
	// without the number the package manager gave no answer
	if f := securityFacts("os_updates"); f["security_updates"] != nil {
		d.Updates = f.num("security_updates") + f.num("kernel_updates")
		d.UpdatesSince = updatesWaitSince(d.Updates > 0, now)
	}
}

// heroUpdatesSincePath keeps when the first waiting security update was seen
var heroUpdatesSincePath = "/var/lib/openpanel/security_updates_since"

func updatesWaitSince(waiting bool, now time.Time) time.Time {
	if !waiting {
		os.Remove(heroUpdatesSincePath)
		return time.Time{}
	}
	if b, err := os.ReadFile(heroUpdatesSincePath); err == nil {
		if t, err := time.Parse(time.RFC3339, strings.TrimSpace(string(b))); err == nil && !t.After(now) {
			return t
		}
	}
	if err := os.WriteFile(heroUpdatesSincePath, []byte(now.Format(time.RFC3339)+"\n"), 0o644); err != nil {
		log.Printf("dashboard: %v", err)
	}
	return now
}

// noBackupsSetUp needs Enterprise and an account older than a week, a new server isn't asked yet
func noBackupsSetUp(db *sql.DB) bool {
	if db == nil || licenseType() != "Enterprise" {
		return false
	}
	if _, err := os.Stat(CronFilePath); err != nil || backupsUserSchedule() != backupScheduleChoices["disabled"] {
		return false
	}
	mods := config.Load(config.OpenpanelConfigPath).Get("DEFAULT", "enabled_modules", "")
	for _, m := range strings.Split(strings.Trim(mods, `"`), ",") {
		if strings.TrimSpace(m) == "backups" {
			return false
		}
	}
	var n int
	return db.QueryRow("SELECT COUNT(*) FROM users WHERE registered_date < NOW() - INTERVAL 7 DAY").Scan(&n) == nil && n > 0
}

// securityFacts is one layer of the last security check, nil before the first one
func securityFacts(id string) secFacts {
	secCache.Lock()
	defer secCache.Unlock()
	if secCache.report != nil {
		for _, l := range secCache.report.Layers {
			if l.ID == id {
				return l.Facts
			}
		}
	}
	return nil
}

func licenseDates(raw string, loc *time.Location) (start, end time.Time, cycle string) {
	var info map[string]any
	if json.Unmarshal([]byte(raw), &info) != nil {
		return
	}
	date := func(key string) time.Time {
		s, _ := info[key].(string)
		// 0000-00-00 is a license without an end and doesn't parse
		t, _ := time.ParseInLocation("2006-01-02", s[:min(len(s), 10)], loc)
		return t
	}
	if start, end = date("Registration Date"), date("Next Due Date"); start.IsZero() {
		return time.Time{}, time.Time{}, ""
	}
	cycle, _ = info["Billing Cycle"].(string)
	return start, end, cycle
}

// nextPHPEnd is the used PHP version that loses support next
func nextPHPEnd(counts map[string]int, status map[string]phpVersionStatus, now time.Time) (version string, domains int, end time.Time) {
	for v, n := range counts {
		t, err := time.ParseInLocation("2006-01-02", status[v].EOLDate[:min(len(status[v].EOLDate), 10)], now.Location())
		if err != nil || n == 0 || daysBetween(now, t) < 0 || !end.IsZero() && !t.Before(end) {
			continue
		}
		version, domains, end = v, n, t
	}
	return
}

// recentBackups goes back two weeks, a run that failed for more than half of the accounts isn't a good one
func recentBackups(now time.Time, run func(day string) *summaryBackup) heroBackups {
	var out heroBackups
	for i, newest := 0, true; i <= 14; i++ {
		day := now.AddDate(0, 0, -i)
		b := run(day.Format("2006-01-02"))
		// today's run may still be going
		if b == nil || i == 0 && b.Ran && !b.Finished && b.Error == "" {
			continue
		}
		failed, total := len(b.Failed), b.Done+len(b.Failed)
		mostly := failed*2 > total
		if newest && b.Ran {
			if mostly {
				out.Failed, out.Accounts = failed, total
			}
			if b.OK {
				out.Good, _ = time.ParseInLocation("2006-01-02 15:04", day.Format("2006-01-02 ")+b.Started, now.Location())
			}
		}
		if b.Done > 0 && !mostly {
			if out.Why != "" {
				out.Last = day
			}
			return out
		}
		if b.Tone == "bad" && out.Why == "" {
			out.Why = b.Status
		}
		newest = false
	}
	out.Failing = out.Why != ""
	return out
}

// backupSituation is one sentence about the account backups, false when they're fine or only a few accounts failed
func (f heroFacts) backupSituation(now time.Time) (heroState, bool) {
	b := f.Backup
	h := heroState{Tone: "bad", LinkText: "See the backups", LinkHref: "/backups/user#runs"}
	switch days := daysBetween(b.Last, now); {
	case !b.Last.IsZero() && days >= 2:
		h.Title, h.Text = "No backup for "+timesOf(days, "day"), b.Why
		h.Line = &heroLine{From: "Last good backup", FromDate: b.Last.Format("2 Jan"), To: "Today", ToDate: now.Format("2 Jan"), Now: 100, B: 100}
	case b.Failing:
		h.Title, h.Text = "Account backups don't work", b.Why+" There is no good one from the last two weeks."
	case b.Failed > 0:
		h.Title, h.Text = fmt.Sprintf("Backup failed for %d of %s", b.Failed, countWord(b.Accounts, "account", "accounts")), "The log of the last run says why. Correct it and run the backup again."
	default:
		return h, false
	}
	return h, true
}

var osShortNameRe = regexp.MustCompile(`^[^0-9]*\d+(?:\.\d+)?`)

// addSystem takes the end of support and a kernel that waits for a restart from the last security check
func (f *heroFacts) addSystem() {
	facts := securityFacts("os")
	if facts == nil {
		return
	}
	if end, err := time.ParseInLocation("2006-01-02", facts.str("eol"), time.Local); err == nil {
		if f.OS = osShortNameRe.FindString(facts.str("name")); f.OS != "" {
			f.OSEnd = end
		}
	}
	running, err := os.ReadFile("/proc/sys/kernel/osrelease")
	// the check may be from before a restart, and livepatch keeps the running kernel safe
	if err != nil || !facts.flag("kernel_pending") || facts.str("livepatch") != "" || strings.TrimSpace(string(running)) != facts.str("kernel_running") {
		return
	}
	f.KernelNew, f.KernelRunning = facts.str("kernel_newest"), facts.str("kernel_running")
	// the package keeps the time the kernel was built, the inode changed when it was installed
	if st, err := os.Stat(filepath.Join("/boot", "vmlinuz-"+f.KernelNew)); err == nil {
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			f.KernelAt = time.Unix(sys.Ctim.Unix())
		}
	}
}
