package handlers

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// updateRun is one update log as a line of the history on /settings/updates
type updateRun struct {
	File, Version, What, When, Time string
	State, StateText, Problem       string // State is ok, warning, error, running or empty when the log doesn't say
}

var (
	updateLogNameRe = regexp.MustCompile(`^(\d+(?:\.\d+)+(?:-beta)?)(?:_\d{8}_\d{6})?(?:-(.+))?\.log$`)
	updateLogErrsRe = regexp.MustCompile(`completed with (\d+) error\(s\): ?-*\s*(?:- (.+))?`)
	// docker-update ends with this, only its last run in the log counts
	imageFailedRe = regexp.MustCompile(`(?m) : FAILED: \d+ problem`)
	updateLogWhat = map[string]string{"": "OpenPanel", "php": "PHP and service images", "openlitespeed": "OpenLiteSpeed", "manual": "Manual steps"}
)

// updateHistory reads how each update ended from the last lines of its log
func updateHistory(logs []updateLogEntry, now time.Time) []updateRun {
	out := make([]updateRun, 0, len(logs))
	for _, l := range logs {
		at := time.Unix(l.Timestamp, 0)
		run := updateRun{File: l.File, Version: strings.TrimSuffix(l.File, ".log"), Time: l.HumanReadableTimestamp, When: notificationWhen(l.HumanReadableTimestamp, now)}
		if m := updateLogNameRe.FindStringSubmatch(l.File); m != nil {
			run.Version, run.What = m[1], updateLogWhat[m[2]]
			if run.What == "" {
				run.What = m[2]
			}
		}
		tail := logTail(filepath.Join(l.LogDir, l.File), 4096)
		switch m := updateLogErrsRe.FindStringSubmatch(tail); {
		case strings.Contains(tail, "Update failed!"):
			run.State, run.StateText = "error", "Failed"
		case m != nil:
			run.State, run.StateText, run.Problem = "warning", oneOrMany(m[1]+" error(s)"), strings.TrimSpace(m[2])
		case imageFailedRe.MatchString(tail[max(strings.LastIndex(tail, "=== Update run started ==="), 0):]):
			run.State, run.StateText = "warning", "Completed with problems"
		case strings.Contains(tail, "completed successfully"), strings.Contains(tail, "update finished"), strings.Contains(tail, "Update run finished"):
			run.State, run.StateText = "ok", "Completed"
		case now.Sub(at) < 2*time.Minute:
			run.State, run.StateText = "running", "Running"
		}
		out = append(out, run)
	}
	return out
}

func logTail(path string, n int64) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	if st, err := f.Stat(); err == nil && st.Size() > n {
		_, _ = f.Seek(-n, io.SeekEnd)
	}
	b, _ := io.ReadAll(io.LimitReader(f, n))
	return string(b)
}
