package handlers

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestUpdateHistory(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 25, 18, 0, 0, 0, time.Local)
	files := map[string]string{
		"2.0.43.log":                 "---- Update to version 2.0.43 completed with 1 error(s): ----\n  - No OpenAdmin release found\n",
		"2.0.42.log":                 "---- Update failed! ----\n",
		"2.0.40_20261222_113249.log": "---- Update completed successfully! ----\n",
		"2.0.38-php.log":             "PHP update finished.\n",
		"2.0.29.log":                 "something old\n",
	}
	want := map[string]updateRun{
		"2.0.43.log":                 {Version: "2.0.43", What: "OpenPanel", State: "warning", StateText: "1 error", Problem: "No OpenAdmin release found"},
		"2.0.42.log":                 {Version: "2.0.42", What: "OpenPanel", State: "error", StateText: "Failed"},
		"2.0.40_20261222_113249.log": {Version: "2.0.40", What: "OpenPanel", State: "ok", StateText: "Completed"},
		"2.0.38-php.log":             {Version: "2.0.38", What: "PHP and service images", State: "ok", StateText: "Completed"},
		"2.0.29.log":                 {Version: "2.0.29", What: "OpenPanel"},
	}
	at := now.Add(-time.Hour)
	var logs []updateLogEntry
	for name, text := range files {
		os.WriteFile(filepath.Join(dir, name), []byte(text), 0600)
		logs = append(logs, updateLogEntry{File: name, LogDir: dir, Timestamp: at.Unix(), HumanReadableTimestamp: at.Format("2006-01-02 15:04:05")})
	}
	for _, got := range updateHistory(logs, now) {
		w := want[got.File]
		w.File, w.Time, w.When = got.File, "2026-12-25 17:00:00", "Today 17:00"
		if got != w {
			t.Errorf("got %+v, want %+v", got, w)
		}
	}
}
