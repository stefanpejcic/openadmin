package handlers

import "testing"

const backupRunsLog = `2026-12-30 10:00:01 : Backup completed for user: cutoff (context: cutoff) | Time taken: 2s
2026-12-30 11:00:00 : === Backup started at 2026-12-30 11:00:00 ===
2026-12-30 11:00:00 : Found 3 active users to process
2026-12-30 11:00:00 : Processing user: anna
2026-12-30 11:00:01 : --- backup container output for user: anna ---
time=2026-12-30T11:00:01Z level=INFO msg="Created backup of ` + "`/backup` at `/tmp/anna-1.tar.gz`" + `."
2026-12-30 11:00:02 : --- end of backup container output for user: anna ---
2026-12-30 11:00:03 : Backup completed for user: anna (context: anna) | Time taken: 3s
2026-12-30 11:00:03 : Processing user: ben
time=2026-12-30T11:00:04Z level=ERROR msg="Fatal error running command: wrong key" error="x"
2026-12-30 11:01:05 : ERROR: Backup FAILED for user: ben (context: ben) | exit code: 1 | Time taken: 62s
2026-12-30 11:01:05 : Skipping user: cara (a backup of this account is already running)
2026-12-30 11:01:05 : === Backup finished at 2026-12-30 11:01:05 | Total time: 65s ===
2026-12-30 12:00:00 : === Backup of user anna started at 2026-12-30 12:00:00 ===
2026-12-30 12:00:00 : Processing user: anna
2026-12-30 12:00:02 : Backup completed for user: anna (context: anna) | Time taken: 2s
2026-12-30 12:00:02 : WARNING: backups reindex failed for user: anna | reindex failed: 404
2026-12-30 12:00:02 : === Backup of user anna finished at 2026-12-30 12:00:02 ===
2026-12-30 13:00:00 : === Backup of user ben started at 2026-12-30 13:00:00 ===
2026-12-30 13:00:00 : Processing user: ben`

func TestParseBackupRuns(t *testing.T) {
	runs := parseBackupRuns(backupRunsLog, true)
	if len(runs) != 3 {
		t.Fatalf("%d runs, want 3", len(runs))
	}
	if r := runs[0]; r.Account != "ben" || r.State != "running" || r.Accounts[0].State != "running" {
		t.Errorf("newest run: %+v", r)
	}
	if r := runs[1]; r.State != "warning" || r.Done != 1 || len(r.Accounts[0].Warnings) != 1 {
		t.Errorf("run with a warning: %+v", r)
	}
	r := runs[2]
	if r.Account != "" || r.State != "failed" || r.Done != 1 || r.Failed != 1 || r.Skipped != 1 || len(r.Accounts) != 3 {
		t.Fatalf("run of all accounts: %+v", r)
	}
	if a := r.Accounts[0]; a.Archive != "anna-1.tar.gz" || a.Duration == "" {
		t.Errorf("anna: %+v", a)
	}
	if a := r.Accounts[1]; a.Error != "Fatal error running command: wrong key" {
		t.Errorf("ben: %+v", a)
	}
	if s := parseBackupRuns(backupRunsLog, false)[0].State; s != "unfinished" {
		t.Errorf("interrupted run is %s", s)
	}
	if parseBackupRuns("", false) != nil {
		t.Error("runs out of an empty log")
	}
}
