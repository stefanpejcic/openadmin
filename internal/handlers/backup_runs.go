package handlers

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// backupLogAccount is one account inside a run of opencli docker-backup
type backupLogAccount struct {
	Name     string
	State    string // done, failed, skipped, running or unfinished
	Duration string
	Archive  string
	Error    string
	Warnings []string
	Log      string
	lines    []string
	contErr  string
}

// backupLogRun is one run in docker-backup.log, Account is set when it was started for that account only
type backupLogRun struct {
	Account  string
	Started  string
	Duration string
	State    string // done, failed, warning, running or unfinished
	Error    string
	Accounts []*backupLogAccount
	Done     int
	Failed   int
	Skipped  int
	Log      string
	lines    []string
	start    time.Time
	last     time.Time
	ended    bool
}

var (
	backupRunStartRe   = regexp.MustCompile(`^=== Backup (?:of user (\S+) )?started at `)
	backupRunEndRe     = regexp.MustCompile(`^=== Backup (?:of user \S+ )?finished at `)
	backupRunAccountRe = regexp.MustCompile(`^Processing user: (\S+)`)
	backupRunWarningRe = regexp.MustCompile(`^WARNING: (.+)$`)
)

// parseBackupRuns turns the log into runs, newest first. A run without its last line is still running when running is true,
// otherwise it was interrupted.
func parseBackupRuns(log string, running bool) []*backupLogRun {
	var runs []*backupLogRun
	var run *backupLogRun
	var acc *backupLogAccount
	account := func(name string) *backupLogAccount {
		for _, a := range run.Accounts {
			if a.Name == name {
				return a
			}
		}
		a := &backupLogAccount{Name: name, State: "unfinished"}
		run.Accounts = append(run.Accounts, a)
		return a
	}
	for _, line := range strings.Split(log, "\n") {
		m := backupLogLineRe.FindStringSubmatch(line)
		if m != nil {
			if s := backupRunStartRe.FindStringSubmatch(m[3]); s != nil {
				run, acc = &backupLogRun{Account: s[1], Started: m[1] + " " + m[2]}, nil
				run.start, _ = time.Parse("2006-01-02 15:04:05", run.Started)
				run.last = run.start
				runs = append(runs, run)
			}
		}
		if run == nil {
			continue // the log is read from its end, so it can begin in the middle of a run
		}
		run.lines = append(run.lines, line)
		if m == nil {
			if acc != nil {
				acc.lines = append(acc.lines, line)
				if a := backupArchiveRe.FindStringSubmatch(line); a != nil {
					acc.Archive = a[1][strings.LastIndex(a[1], "/")+1:]
				}
				if e := backupContErrorRe.FindStringSubmatch(line); e != nil && acc.contErr == "" {
					acc.contErr, _ = strconv.Unquote(`"` + e[1] + `"`)
				}
			}
			continue
		}
		msg := m[3]
		run.last, _ = time.Parse("2006-01-02 15:04:05", m[1]+" "+m[2])
		if s := backupRunAccountRe.FindStringSubmatch(msg); s != nil {
			acc = account(s[1])
		} else if s := backupBlockRe.FindStringSubmatch(msg); s != nil {
			acc = account(s[2])
		} else if s := backupDoneRe.FindStringSubmatch(msg); s != nil {
			acc = account(s[1])
			secs, _ := strconv.Atoi(s[3])
			acc.State, acc.Duration = "done", backupDuration(secs)
		} else if s := backupFailedRe.FindStringSubmatch(msg); s != nil {
			acc = account(s[1])
			acc.State = "failed"
			if s[4] != "" {
				secs, _ := strconv.Atoi(s[4])
				acc.Duration = backupDuration(secs)
			}
			switch {
			case s[5] != "":
				acc.Error = s[5]
			case acc.contErr != "":
				acc.Error = acc.contErr
			case s[3] != "":
				acc.Error = "The backup container exited with code " + s[3]
			}
		} else if s := backupLockedRe.FindStringSubmatch(msg); s != nil {
			acc = account(s[1])
			acc.State, acc.Error = "skipped", "A backup of this account was already running"
		} else if s := backupSkippedRe.FindStringSubmatch(msg); s != nil {
			n, _ := strconv.Atoi(s[1])
			run.Skipped += n
		} else if s := backupRunWarningRe.FindStringSubmatch(msg); s != nil && acc != nil {
			acc.Warnings = append(acc.Warnings, s[1])
		} else if e, found := strings.CutPrefix(msg, "ERROR: "); found && run.Error == "" {
			run.Error = e
		} else if backupRunEndRe.MatchString(msg) || strings.HasPrefix(msg, "No users to back up") {
			run.ended = true
			continue
		}
		if acc != nil {
			acc.lines = append(acc.lines, line)
		}
	}
	for i, r := range runs {
		live := running && !r.ended && i == len(runs)-1
		warned := false
		for _, a := range r.Accounts {
			switch a.State {
			case "done":
				r.Done++
			case "failed":
				r.Failed++
			case "skipped":
				r.Skipped++
			case "unfinished":
				if live && a == r.Accounts[len(r.Accounts)-1] {
					a.State = "running"
				}
			}
			warned = warned || len(a.Warnings) > 0
			a.Log = strings.TrimSpace(strings.Join(a.lines, "\n"))
		}
		r.Log = strings.TrimSpace(strings.Join(r.lines, "\n"))
		r.Duration = backupDuration(int(r.last.Sub(r.start).Seconds()))
		switch {
		case live:
			r.State = "running"
		case r.Failed > 0 || r.Error != "":
			r.State = "failed"
		case !r.ended:
			r.State = "unfinished"
		case warned:
			r.State = "warning"
		default:
			r.State = "done"
		}
	}
	for i, j := 0, len(runs)-1; i < j; i, j = i+1, j-1 {
		runs[i], runs[j] = runs[j], runs[i]
	}
	return runs
}
