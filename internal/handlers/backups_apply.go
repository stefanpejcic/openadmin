package handlers

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"openadmin/internal/podman"
	"openadmin/internal/safefile"
)

// where applying the default backup.env to existing accounts writes, vars so tests use temp dirs
var (
	BackupsHomeRoot      = "/home"
	BackupsCoreUsersRoot = "/etc/openpanel/openpanel/core/users"
)

// backupsRestartUserBackup restarts one account's backup container so it picks up the new backup.env, a var so tests don't need podman
var backupsRestartUserBackup = func(userContext string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd, err := podman.Command(userContext, "restart", "-t", "3", "backup")
	if err != nil {
		return
	}
	// same argv and socket env as podman.Command, with a deadline so one stuck account can't hang the rest
	timed := exec.CommandContext(ctx, cmd.Path, cmd.Args[1:]...)
	timed.Env = cmd.Env
	_ = timed.Run()
}

// secureBackupEnv makes the default backup.env root only, it holds the backup credentials and accounts get their own copy
func secureBackupEnv() error {
	if err := os.Chmod(BackupEnvPath, 0600); err != nil {
		return err
	}
	if os.Geteuid() == 0 {
		return os.Chown(BackupEnvPath, 0, 0)
	}
	return nil
}

// writeBackupEnv saves the default backup.env and updates the accounts that follow it, WriteFile keeps an existing file's mode so it's secured after
func writeBackupEnv(data []byte) (updated int, err error) {
	old, oldErr := os.ReadFile(BackupEnvPath)
	if err := safefile.Write(BackupEnvPath, data, 0600); err != nil {
		return 0, err
	}
	if err := secureBackupEnv(); err != nil {
		return 0, err
	}
	markers, _ := filepath.Glob(filepath.Join(BackupsCoreUsersRoot, "*", "admin.backups"))
	for _, m := range markers {
		home := filepath.Join(BackupsHomeRoot, filepath.Base(filepath.Dir(m)))
		if !followsBackupEnv(filepath.Join(home, "backup.env"), old, oldErr == nil) {
			continue
		}
		if e := copyBackupEnv(home, data); e != nil {
			err = errors.Join(err, e)
			continue
		}
		updated++
	}
	return updated, err
}

// followsBackupEnv is true for a link to the default or an unchanged copy of it, an admin-managed account can also have its own settings
func followsBackupEnv(path string, old []byte, haveOld bool) bool {
	if target, err := os.Readlink(path); err == nil {
		return target == BackupEnvPath
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() || !haveOld || fi.Size() != int64(len(old)) {
		return false
	}
	have, err := io.ReadAll(io.LimitReader(f, int64(len(old))+1))
	return err == nil && bytes.Equal(have, old)
}

// copyBackupEnv puts data in the account's backup.env, root's and readable by the account's group since compose runs as the account
func copyBackupEnv(home string, data []byte) error {
	st, err := os.Stat(home)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(home, ".backup.env-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	_, err = tmp.Write(data)
	if err == nil && os.Geteuid() == 0 {
		err = tmp.Chown(0, int(st.Sys().(*syscall.Stat_t).Gid))
	}
	if err == nil {
		err = tmp.Chmod(0640)
	}
	if e := tmp.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	// the rename replaces a link itself, not the file it points to
	return os.Rename(tmp.Name(), filepath.Join(home, "backup.env"))
}

// backupAccountContexts lists every account's context, the folder under /home that holds its backup.env
func backupAccountContexts(db *sql.DB) ([]string, error) {
	if db == nil {
		return nil, errors.New("database unavailable")
	}
	rows, err := db.Query(`SELECT DISTINCT server FROM users WHERE server IS NOT NULL AND server <> ''`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var c string
		if rows.Scan(&c) == nil {
			out = append(out, c)
		}
	}
	return out, rows.Err()
}

// applyBackupEnvToAccounts copies the default backup.env to every account and marks backups as admin-managed (discussion #1146)
func applyBackupEnvToAccounts(contexts []string) (applied int, failed []string) {
	if err := secureBackupEnv(); err != nil {
		return 0, []string{BackupEnvPath + ": " + err.Error()}
	}
	data, err := os.ReadFile(BackupEnvPath)
	if err != nil {
		return 0, []string{err.Error()}
	}
	var restart []string
	for _, c := range contexts {
		if c == "" || c == "." || c == ".." || strings.ContainsAny(c, "/\\") {
			continue
		}
		home := filepath.Join(BackupsHomeRoot, c)
		if fi, err := os.Stat(home); err != nil || !fi.IsDir() {
			continue
		}
		if err := copyBackupEnv(home, data); err != nil {
			failed = append(failed, c+": "+err.Error())
			continue
		}
		markerDir := filepath.Join(BackupsCoreUsersRoot, c)
		if err := os.MkdirAll(markerDir, 0755); err == nil {
			_ = os.WriteFile(filepath.Join(markerDir, "admin.backups"), nil, 0644)
		}
		applied++
		restart = append(restart, c)
	}
	go func() {
		for _, c := range restart {
			backupsRestartUserBackup(c)
		}
	}()
	return applied, failed
}
