package handlers

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestApplyBackupEnvToAccounts(t *testing.T) {
	root := t.TempDir()
	origHome, origCore, origEnv, origRestart := BackupsHomeRoot, BackupsCoreUsersRoot, BackupEnvPath, backupsRestartUserBackup
	BackupsHomeRoot = filepath.Join(root, "home")
	BackupsCoreUsersRoot = filepath.Join(root, "core", "users")
	BackupEnvPath = filepath.Join(root, "backup.env")
	var mu sync.Mutex
	var restarted []string
	done := make(chan struct{}, 4)
	backupsRestartUserBackup = func(c string) {
		mu.Lock()
		restarted = append(restarted, c)
		mu.Unlock()
		done <- struct{}{}
	}
	t.Cleanup(func() {
		BackupsHomeRoot, BackupsCoreUsersRoot, BackupEnvPath, backupsRestartUserBackup = origHome, origCore, origEnv, origRestart
	})
	os.WriteFile(BackupEnvPath, []byte("BACKUP_CRON_EXPRESSION=@daily\n"), 0644)
	os.MkdirAll(filepath.Join(BackupsHomeRoot, "alice"), 0755)
	os.MkdirAll(filepath.Join(BackupsHomeRoot, "bob"), 0755)
	os.WriteFile(filepath.Join(BackupsHomeRoot, "alice", "backup.env"), []byte("old own settings"), 0644)

	applied, failed := applyBackupEnvToAccounts([]string{"alice", "bob", "ghost", "../etc"})
	if applied != 2 || len(failed) != 0 {
		t.Fatalf("applied=%d failed=%v", applied, failed)
	}
	if fi, err := os.Stat(BackupEnvPath); err != nil || fi.Mode().Perm() != 0600 {
		t.Errorf("default backup.env should be 0600, got %v %v", fi.Mode().Perm(), err)
	}
	for _, u := range []string{"alice", "bob"} {
		path := filepath.Join(BackupsHomeRoot, u, "backup.env")
		if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0640 {
			t.Errorf("%s backup.env should be a 0640 file, got %v %v", u, fi, err)
		}
		if got, _ := os.ReadFile(path); string(got) != "BACKUP_CRON_EXPRESSION=@daily\n" {
			t.Errorf("%s backup.env should be a copy of the default, got %q", u, got)
		}
		if _, err := os.Stat(filepath.Join(BackupsCoreUsersRoot, u, "admin.backups")); err != nil {
			t.Errorf("%s missing admin.backups marker", u)
		}
	}
	if _, err := os.Stat(filepath.Join(BackupsCoreUsersRoot, "ghost")); err == nil {
		t.Error("an account without a home dir should be skipped")
	}
	for i := 0; i < 2; i++ {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("backup containers were not restarted")
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(restarted) != 2 {
		t.Errorf("restarted %v", restarted)
	}
}

func TestWriteBackupEnvUpdatesFollowers(t *testing.T) {
	root := t.TempDir()
	origHome, origCore, origEnv := BackupsHomeRoot, BackupsCoreUsersRoot, BackupEnvPath
	BackupsHomeRoot, BackupsCoreUsersRoot, BackupEnvPath = filepath.Join(root, "home"), filepath.Join(root, "core"), filepath.Join(root, "backup.env")
	t.Cleanup(func() { BackupsHomeRoot, BackupsCoreUsersRoot, BackupEnvPath = origHome, origCore, origEnv })
	os.WriteFile(BackupEnvPath, []byte("old\n"), 0600)
	env := func(u string) string { return filepath.Join(BackupsHomeRoot, u, "backup.env") }
	for _, u := range []string{"link", "copy", "own", "unmanaged", "elsewhere"} {
		os.MkdirAll(filepath.Join(BackupsHomeRoot, u), 0755)
		os.MkdirAll(filepath.Join(BackupsCoreUsersRoot, u), 0755)
		if u != "unmanaged" {
			os.WriteFile(filepath.Join(BackupsCoreUsersRoot, u, "admin.backups"), nil, 0644)
		}
	}
	other := filepath.Join(root, "other")
	os.WriteFile(other, []byte("old\n"), 0644)
	os.Symlink(BackupEnvPath, env("link"))
	os.Symlink(other, env("elsewhere"))
	os.WriteFile(env("copy"), []byte("old\n"), 0640)
	os.WriteFile(env("own"), []byte("own\n"), 0640)
	os.WriteFile(env("unmanaged"), []byte("old\n"), 0640)

	updated, err := writeBackupEnv([]byte("new\n"))
	if err != nil || updated != 2 {
		t.Fatalf("updated=%d err=%v", updated, err)
	}
	for u, want := range map[string]string{"link": "new\n", "copy": "new\n", "own": "own\n", "unmanaged": "old\n", "elsewhere": "old\n"} {
		if got, _ := os.ReadFile(env(u)); string(got) != want {
			t.Errorf("%s has %q, want %q", u, got, want)
		}
	}
	if fi, err := os.Lstat(env("link")); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("the link should be replaced with a file, got %v %v", fi, err)
	}
	if got, _ := os.ReadFile(BackupEnvPath); string(got) != "new\n" {
		t.Errorf("default has %q", got)
	}
	if left, _ := filepath.Glob(filepath.Join(BackupsHomeRoot, "*", ".backup.env-*")); len(left) != 0 {
		t.Errorf("temp files left: %v", left)
	}
}
