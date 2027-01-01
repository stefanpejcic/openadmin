package handlers

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
)

func TestDiskSpace(t *testing.T) {
	dir := t.TempDir()
	quota, folders, backups, run, size := QuotaReportPath, DiskFoldersPath, BackupsConfigPath, diskPodmanRun, diskFolderSizeRun
	t.Cleanup(func() {
		QuotaReportPath, DiskFoldersPath, BackupsConfigPath, diskPodmanRun, diskFolderSizeRun = quota, folders, backups, run, size
	})
	QuotaReportPath, DiskFoldersPath, BackupsConfigPath = filepath.Join(dir, "quota.json"), filepath.Join(dir, "disk.json"), filepath.Join(dir, "backups.ini")
	os.WriteFile(QuotaReportPath, []byte(`{"users":[{"username":"one","disk_used":1048576},{"username":"two","disk_used":3145728},{"username":"nobody","disk_used":9999999}]}`), 0o600)
	os.WriteFile(BackupsConfigPath, []byte("[BACKUP]\ndestination = "+filepath.Join(dir, "none")+"\n"), 0o600)
	diskFolderSizeRun = func(_ context.Context, path string) (int64, error) { return 5 << 30, nil }
	broken := false
	diskPodmanRun = func(_ context.Context, account string, args ...string) (string, error) {
		if args[0] == "images" {
			return `[{"Id":"a","Size":1073741824},{"Id":"b","Size":2147483648},{"Id":"b","Size":2147483648},{"Id":"c","Size":1073741824}]`, nil
		}
		if account == "two" && broken {
			return "", errors.New("no answer")
		}
		return map[string]string{"default": `[{"ImageID":"a"}]`, "one": `[]`, "two": `[{"ImageID":"c"}]`}[account], nil
	}
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mock.MatchExpectationsInOrder(false)
	for range 3 {
		mock.ExpectQuery("SELECT username, server FROM users").WillReturnRows(sqlmock.NewRows([]string{"u", "s"}).AddRow("alice", "one").AddRow("SUSPENDED_20270101_bob", "two"))
		mock.ExpectQuery("SELECT DISTINCT server").WillReturnRows(sqlmock.NewRows([]string{"s"}).AddRow("one").AddRow("two"))
	}
	d := &Dashboard{MySQL: db}
	row := func(key string) diskSpaceRow {
		for _, r := range d.diskSpace().Rows {
			if r.Key == key {
				return r
			}
		}
		return diskSpaceRow{}
	}

	// the page alone measures nothing
	if r := row("images"); r.Size != "" || r.Note != "Not known yet, it needs a measurement." || diskFoldersRunning.Load() {
		t.Errorf("before measuring: %+v", r)
	}
	d.measureDiskFolders()
	// an image of an account counts as used
	if r := row("images"); r.Size != "up to 2.0 GB" || !strings.HasPrefix(r.Note, "1 image ") {
		t.Errorf("images: %+v", r)
	}
	// the report can have accounts that aren't hosted, the largest is first
	r := row("accounts")
	if r.Size != "4.0 GB" || len(r.Links) != 2 || r.Links[0] != (diskSpaceLink{"bob", "3.0 GB", "/users/SUSPENDED_20270101_bob"}) {
		t.Errorf("accounts: %+v", r)
	}

	// an account that doesn't answer could be using any of them
	broken = true
	if u := d.measureUnusedImages(context.Background()); u != nil {
		t.Errorf("should not guess: %+v", u)
	}
}

func TestDiskMeasureOneAtATime(t *testing.T) {
	folders, run, size := DiskFoldersPath, diskPodmanRun, diskFolderSizeRun
	DiskFoldersPath = filepath.Join(t.TempDir(), "disk.json")
	wait := make(chan struct{})
	diskFolderSizeRun = func(context.Context, string) (int64, error) { <-wait; return 1, nil }
	diskPodmanRun = func(context.Context, string, ...string) (string, error) { return "[]", nil }
	d := &Dashboard{}
	if !d.startDiskMeasure() || d.startDiskMeasure() {
		t.Error("only the first one should start")
	}
	close(wait)
	for range 200 {
		if !diskFoldersRunning.Load() {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if readDiskFolders().MeasuredAt.IsZero() {
		t.Error("nothing was saved")
	}
	DiskFoldersPath, diskPodmanRun, diskFolderSizeRun = folders, run, size
}
