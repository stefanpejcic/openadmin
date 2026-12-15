// This file implements the /tasks page: a single list of opencli commands
// that are either currently running on the server or scheduled to run via
// cron (internal/handlers/cronjobs.go). Running tasks are detected by
// scanning /proc the same way the process manager does (process_manager.go),
// filtered to processes whose argv[0] is opencli. Clicking a running task
// links to the process manager's existing strace view for that PID.
package handlers

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/csrf"
	"github.com/robfig/cron/v3"

	"openadmin/internal/auth"
	"openadmin/internal/webtemplates"
)

// Tasks bundles the /tasks handlers.
type Tasks struct {
	Sessions *auth.Manager
}

type taskInfo struct {
	PID           int     `json:"pid"`
	Command       string  `json:"command"`
	Owner         string  `json:"owner"`
	CPUPercent    float64 `json:"cpu_percent"`
	MemoryPercent float64 `json:"memory_percent"`
	StartedAt     string  `json:"started_at"`
	Elapsed       string  `json:"elapsed"`
}

// opencli is a bash script so it shows as /bin/bash /usr/local/bin/opencli ..., check every field, its child scripts don't have opencli in cmdline so only the top command matches
func isOpencliCommand(command string) bool {
	for _, field := range strings.Fields(command) {
		if filepath.Base(field) == "opencli" {
			return true
		}
	}
	return false
}

// displayOpencliCommand drops the interpreter and path, leaving opencli sentinel
func displayOpencliCommand(command string) string {
	fields := strings.Fields(command)
	for i, field := range fields {
		if filepath.Base(field) == "opencli" {
			return strings.Join(append([]string{"opencli"}, fields[i+1:]...), " ")
		}
	}
	return command
}

// listOpencliTasks is the /proc snapshot filtered to opencli, with start times
func listOpencliTasks() []taskInfo {
	var tasks []taskInfo
	for _, p := range listProcesses(isOpencliCommand) {
		startedAt, elapsed := processStartedAgo(p.PID)
		tasks = append(tasks, taskInfo{
			PID:           p.PID,
			Command:       displayOpencliCommand(p.Command),
			Owner:         p.Owner,
			CPUPercent:    p.CPUPercent,
			MemoryPercent: p.MemoryPercent,
			StartedAt:     startedAt,
			Elapsed:       elapsed,
		})
	}
	sort.Slice(tasks, func(i, j int) bool { return tasks[i].PID < tasks[j].PID })
	return tasks
}

type scheduledTaskInfo struct {
	LineNumber int    `json:"line_number"`
	Schedule   string `json:"schedule"`
	Command    string `json:"command"`
	NextRun    string `json:"next_run"`
	In         string `json:"in"`
}

// plain 5-field cron like /etc/cron.d/openpanel, @ lines are already filtered out
var cronScheduleParser = cron.NewParser(cron.Minute | cron.Hour | cron.Dom | cron.Month | cron.Dow)

// opencli entries from the same crontab /server/crons reads, with next run times
func listScheduledOpencliTasks() []scheduledTaskInfo {
	jobs, fileMissing := readCronJobs()
	if fileMissing {
		return nil
	}

	now := time.Now()
	var scheduled []scheduledTaskInfo
	for _, job := range jobs {
		if !isOpencliCommand(job.Command) {
			continue
		}
		schedule, err := cronScheduleParser.Parse(job.Schedule)
		if err != nil {
			continue
		}
		next := schedule.Next(now)
		if next.IsZero() {
			// like Feb 31st, never matches a real date, skip it instead of a confusing never row
			continue
		}
		scheduled = append(scheduled, scheduledTaskInfo{
			LineNumber: job.LineNumber,
			Schedule:   job.Schedule,
			Command:    job.Command,
			NextRun:    next.Format("2006-01-02 15:04:05"),
			In:         humanizeUntil(next, now),
		})
	}
	sort.Slice(scheduled, func(i, j int) bool { return scheduled[i].NextRun < scheduled[j].NextRun })
	return scheduled
}

// humanizeUntil gives in Xd Yh, in Xh Ym, in Xm Ys or in Xs
func humanizeUntil(t, now time.Time) string {
	d := t.Sub(now).Round(time.Second)
	if d <= 0 {
		return "due now"
	}
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	minutes := int(d.Minutes()) % 60
	seconds := int(d.Seconds()) % 60
	switch {
	case days > 0:
		return fmt.Sprintf("in %dd %dh", days, hours)
	case hours > 0:
		return fmt.Sprintf("in %dh %dm", hours, minutes)
	case minutes > 0:
		return fmt.Sprintf("in %dm %ds", minutes, seconds)
	default:
		return fmt.Sprintf("in %ds", seconds)
	}
}

// systemBootTime reads the kernel's boot time from /proc/uptime.
func systemBootTime() (time.Time, bool) {
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return time.Time{}, false
	}
	fields := strings.Fields(string(raw))
	if len(fields) == 0 {
		return time.Time{}, false
	}
	uptimeSeconds, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return time.Time{}, false
	}
	return time.Now().Add(-time.Duration(uptimeSeconds * float64(time.Second))), true
}

// start time from field 22 of /proc/[pid]/stat, ticks since boot, as a timestamp plus elapsed text
func processStartedAgo(pid int) (string, string) {
	statRaw, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return "", ""
	}
	closeParen := strings.LastIndex(string(statRaw), ")")
	if closeParen == -1 {
		return "", ""
	}
	rest := strings.Fields(string(statRaw)[closeParen+1:])
	if len(rest) < 20 {
		return "", ""
	}
	startTicks, err := strconv.ParseFloat(rest[19], 64) // field 22
	if err != nil {
		return "", ""
	}
	boot, ok := systemBootTime()
	if !ok {
		return "", ""
	}
	started := boot.Add(time.Duration(startTicks / processManagerUserHZ * float64(time.Second)))
	return started.Format("2006-01-02 15:04:05"), time.Since(started).Round(time.Second).String()
}

// one /tasks row, running process or cron entry, PID only for running ones for strace/kill, LineNumber only for scheduled ones to link to /server/crons
type taskRow struct {
	Status     string `json:"status"` // "running" or "scheduled"
	Command    string `json:"command"`
	PID        int    `json:"pid,omitempty"`
	LineNumber int    `json:"line_number,omitempty"`
	Schedule   string `json:"schedule,omitempty"` // cron expression, the master shows a job scheduled the same on several servers once
	Time       string `json:"time"`               // elapsed ("4s") for running, countdown ("in 4h 26m") for scheduled
	Seconds    int    `json:"seconds,omitempty"`  // how long a running task has been going, the dashboard flags long ones
}

// running tasks first, then scheduled soonest first, both lists come sorted already
func listTasks() []taskRow {
	rows := make([]taskRow, 0, 8)
	for _, t := range listOpencliTasks() {
		secs := 0
		if d, err := time.ParseDuration(t.Elapsed); err == nil {
			secs = int(d.Seconds())
		}
		rows = append(rows, taskRow{Status: "running", Command: t.Command, PID: t.PID, Time: t.Elapsed, Seconds: secs})
	}
	for _, s := range listScheduledOpencliTasks() {
		rows = append(rows, taskRow{Status: "scheduled", Command: s.Command, LineNumber: s.LineNumber, Schedule: s.Schedule, Time: s.In})
	}
	return rows
}

// ServeTasks handles GET /tasks.
func (t *Tasks) ServeTasks(w http.ResponseWriter, r *http.Request) {
	tasks := listTasks()

	if r.URL.Query().Get("output") == "json" {
		writeJSON(w, tasks)
		return
	}

	webtemplates.Render(w, "tasks.html", mergeChrome(map[string]interface{}{
		"Tasks":       tasks,
		"CSRFToken":   csrf.Token(r),
		"Flashes":     auth.PopFlashes(w, r, t.Sessions),
		"BulkActions": ProcessesBulkActions(),
	}, r, "Tasks"))
}
