package handlers

import (
	"database/sql"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"
)

// heroDates is what the dashboard sentence needs but takes too long to look up while the page waits
type heroDates struct {
	// certificates that end within 14 days, CertsEnd is the first of them
	Certs    int
	CertsEnd time.Time

	LicenseStart, LicenseEnd time.Time

	PHP        string
	PHPDomains int
	PHPEnd     time.Time

	// BackupLast is set only when a run after it was missed or failed
	BackupLast time.Time
	BackupWhy  string
}

var heroDatesSaved struct {
	sync.Mutex
	val heroDates
}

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
		for {
			v := loadHeroDates(db, time.Now())
			heroDatesSaved.Lock()
			heroDatesSaved.val = v
			heroDatesSaved.Unlock()
			time.Sleep(time.Hour)
		}
	}()
}

func loadHeroDates(db *sql.DB, now time.Time) heroDates {
	var d heroDates
	if f := securityFacts("ssl"); f != nil {
		for _, domain := range f.list("expiring") {
			h := checkDomainSSLHealth(domain, readDomainConf(domain).SSL, getCaddyTLSIndex())
			if h.Status != "expiring" {
				continue
			}
			if d.Certs++; d.CertsEnd.IsZero() || h.NotAfter.Before(d.CertsEnd) {
				d.CertsEnd = h.NotAfter.In(now.Location())
			}
		}
	}
	if out, _, err := licenseRunOpenCLI("opencli", "license", "info", "--json"); err == nil {
		d.LicenseStart, d.LicenseEnd = licenseDates(out, now.Location())
	}
	if status, err := phpWatchStatuses(); err == nil {
		d.PHP, d.PHPDomains, d.PHPEnd = nextPHPEnd((&SecurityCenter{MySQL: db}).domainPHPVersions(), status, now)
	}
	d.BackupLast, d.BackupWhy = lastGoodBackup(now, summaryBackupFor)
	return d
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

func licenseDates(raw string, loc *time.Location) (start, end time.Time) {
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
		return time.Time{}, time.Time{}
	}
	return start, end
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

// lastGoodBackup goes back two weeks, zero when the newest scheduled run was fine or no good one is found
func lastGoodBackup(now time.Time, run func(day string) *summaryBackup) (time.Time, string) {
	why := ""
	for i := 0; i <= 14; i++ {
		day := now.AddDate(0, 0, -i)
		b := run(day.Format("2006-01-02"))
		switch {
		case b == nil:
		case b.Done > 0:
			if why == "" {
				return time.Time{}, ""
			}
			return day, why
		// today's run may still be going
		case b.Tone == "bad" && why == "" && (i > 0 || b.Finished || b.Error != ""):
			why = b.Status
		}
	}
	return time.Time{}, ""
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
