package handlers

import (
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"openadmin/internal/auth"
	"openadmin/internal/paneldb"
)

// userExportHomeRoot is injectable so tests don't touch the real /home.
var userExportHomeRoot = "/home"

func userExportDataDir(context string) string {
	return userExportHomeRoot + "/" + context + "/docker-data/volumes/" + context + "_html_data/_data"
}

// openUserExportDir opens the _backups folder, it's in the user's web files so a symlink there must not lead anywhere else
func openUserExportDir(context string) (*os.Root, error) {
	data, err := os.OpenRoot(userExportDataDir(context))
	if err != nil {
		return nil, err
	}
	defer func() { _ = data.Close() }()
	return data.OpenRoot("_backups")
}

func createUserExportDir(context string) error {
	if err := os.MkdirAll(userExportDataDir(context), 0755); err != nil {
		return err
	}
	data, err := os.OpenRoot(userExportDataDir(context))
	if err != nil {
		return err
	}
	defer func() { _ = data.Close() }()
	return data.MkdirAll("_backups", 0755)
}

type userExportTar struct {
	name    string
	modTime time.Time
	size    int64
}

// userExportTars lists the finished and running backups, newest first
func userExportTars(context string) []userExportTar {
	root, err := openUserExportDir(context)
	if err != nil {
		return nil
	}
	defer func() { _ = root.Close() }()
	entries, err := fs.ReadDir(root.FS(), ".")
	if err != nil {
		return nil
	}
	var tars []userExportTar
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".tar.gz") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		tars = append(tars, userExportTar{name: e.Name(), modTime: info.ModTime(), size: info.Size()})
	}
	sort.Slice(tars, func(i, j int) bool { return tars[i].modTime.After(tars[j].modTime) })
	return tars
}

// userExportIsBackupInProgressRun is injectable for tests.
var userExportIsBackupInProgressRun = func(username string) bool {
	return exec.Command("pgrep", "-f", "user-backup.*--account.*"+username).Run() == nil
}

func userExportFormatSize(numBytes float64) string {
	for _, unit := range []string{"B", "KB", "MB", "GB"} {
		if numBytes < 1024.0 {
			return fmt.Sprintf("%.1f %s", numBytes, unit)
		}
		numBytes /= 1024.0
	}
	return fmt.Sprintf("%.1f TB", numBytes)
}

var userExportInProgressLogNameRE = regexp.MustCompile(`_backup_(\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2})\.log$`)

// started, current size and file of the running backup like OpenPanel's backupwizard.inProgressInfo, guessed from the newest log and .tar.gz
func userExportInProgressInfo(username, context string) (started, currentSize, inProgressFile string) {
	logDir := "/var/log/openpanel/admin/backups"
	if entries, err := os.ReadDir(logDir); err == nil {
		type logEntry struct {
			name    string
			modTime time.Time
		}
		var logs []logEntry
		prefix := username + "_backup_"
		for _, e := range entries {
			if e.IsDir() || !strings.HasPrefix(e.Name(), prefix) || !strings.HasSuffix(e.Name(), ".log") {
				continue
			}
			info, err := e.Info()
			if err != nil {
				continue
			}
			logs = append(logs, logEntry{name: e.Name(), modTime: info.ModTime()})
		}
		sort.Slice(logs, func(i, j int) bool { return logs[i].modTime.After(logs[j].modTime) })
		if len(logs) > 0 {
			if m := userExportInProgressLogNameRE.FindStringSubmatch(logs[0].name); m != nil {
				datePart, timePart, _ := strings.Cut(m[1], "_")
				started = datePart + " " + strings.ReplaceAll(timePart, "-", ":")
			}
		}
	}

	if tars := userExportTars(context); len(tars) > 0 {
		inProgressFile = tars[0].name
		currentSize = userExportFormatSize(float64(tars[0].size))
	}
	return started, currentSize, inProgressFile
}

// userExportBackupFile is one entry of the Export tab's backup list.
type userExportBackupFile struct {
	Name       string `json:"name"`
	SizeRaw    int64  `json:"size_raw"`
	Size       string `json:"size"`
	Mtime      string `json:"mtime"`
	InProgress bool   `json:"in_progress"`
}

func userExportListBackups(context, inProgressFile string) []userExportBackupFile {
	tars := userExportTars(context)
	result := make([]userExportBackupFile, 0, len(tars))
	for _, t := range tars {
		result = append(result, userExportBackupFile{
			Name: t.name, SizeRaw: t.size, Size: userExportFormatSize(float64(t.size)),
			Mtime: t.modTime.Format("2006-01-02 15:04:05"), InProgress: t.name == inProgressFile,
		})
	}
	return result
}

type userExportStatusPayload struct {
	InProgress        bool                   `json:"in_progress"`
	InProgressStarted string                 `json:"in_progress_started,omitempty"`
	InProgressSize    string                 `json:"in_progress_size,omitempty"`
	Backups           []userExportBackupFile `json:"backups"`
}

func userExportStatus(username, context string) userExportStatusPayload {
	inProgress := userExportIsBackupInProgressRun(username)
	var started, size, inProgressFile string
	if inProgress {
		started, size, inProgressFile = userExportInProgressInfo(username, context)
	}
	return userExportStatusPayload{
		InProgress: inProgress, InProgressStarted: started, InProgressSize: size,
		Backups: userExportListBackups(context, inProgressFile),
	}
}

// ServeUserExportStatus handles GET /user/export/status/{username}.
func (u *Users) ServeUserExportStatus(w http.ResponseWriter, r *http.Request) {
	username := stripSuspendedPrefix(r.PathValue("username"))
	currentUser := auth.CurrentUser(r)
	if !paneldb.CheckIfOwnerForUser(u.MySQL, username, currentUser.Username, currentUser.Role) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	userData, err := paneldb.GetUserDataByUsername(u.MySQL, username)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "User not found.")
		return
	}
	writeJSON(w, userExportStatus(username, userData.Context))
}

// userExportBackupCmdRun is injectable so tests never actually shell out.
var userExportBackupCmdRun = func(username string) error {
	// own systemd unit so an admin restart doesn't kill a big backup halfway
	_, err := startDetached("openpanel-user-backup", "", []string{"opencli", "user-backup", "--account", username})
	return err
}

// runs opencli user-backup --account <username> in the background like OpenPanel's Backup Wizard
func (u *Users) ServeUserExportCreate(w http.ResponseWriter, r *http.Request) {
	username := stripSuspendedPrefix(r.PathValue("username"))
	currentUser := auth.CurrentUser(r)
	if !paneldb.CheckIfOwnerForUser(u.MySQL, username, currentUser.Username, currentUser.Role) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	userData, err := paneldb.GetUserDataByUsername(u.MySQL, username)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "User not found.")
		return
	}

	if userExportIsBackupInProgressRun(username) {
		writeJSONError(w, http.StatusConflict, "A backup is already in progress for this account. Please wait for it to finish.")
		return
	}

	if err := createUserExportDir(userData.Context); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Failed to start backup.")
		return
	}

	if err := userExportBackupCmdRun(username); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Failed to start backup.")
		return
	}

	logUserAction(username, clientIP(r), "Administrator "+currentUser.Username+" started a full account backup for user "+username)
	writeJSON(w, map[string]interface{}{"scheduled": true})
}

// ServeUserExportDownload handles GET /user/export/download/{username}/{filename...}.
func (u *Users) ServeUserExportDownload(w http.ResponseWriter, r *http.Request) {
	username := stripSuspendedPrefix(r.PathValue("username"))
	currentUser := auth.CurrentUser(r)
	if !paneldb.CheckIfOwnerForUser(u.MySQL, username, currentUser.Username, currentUser.Role) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	userData, err := paneldb.GetUserDataByUsername(u.MySQL, username)
	if err != nil {
		http.Error(w, "User not found", http.StatusNotFound)
		return
	}

	filename := r.PathValue("filename")
	safeName := filepath.Base(filename)
	if safeName != filename || safeName == "." || safeName == "/" {
		http.Error(w, "Invalid filename", http.StatusBadRequest)
		return
	}
	if safeName == ".." {
		http.Error(w, "Invalid file path", http.StatusBadRequest)
		return
	}

	root, rootErr := openUserExportDir(userData.Context)
	if rootErr != nil {
		http.Error(w, "Backup file not found", http.StatusNotFound)
		return
	}
	defer func() { _ = root.Close() }()
	f, info, openErr := openRootFile(root, safeName)
	if openErr != nil {
		http.Error(w, "Backup file not found", http.StatusNotFound)
		return
	}
	defer func() { _ = f.Close() }()

	if userExportIsBackupInProgressRun(username) {
		_, _, inProgressFile := userExportInProgressInfo(username, userData.Context)
		if inProgressFile == safeName {
			http.Error(w, "This backup is still being created. Please wait until it completes before downloading.", http.StatusConflict)
			return
		}
	}

	logUserAction(username, clientIP(r), "Administrator "+currentUser.Username+" downloaded backup "+safeName+" for user "+username)

	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", "attachment; filename=\""+safeName+"\"")
	http.ServeContent(w, r, safeName, info.ModTime(), f)
}

// filename is a form value, OpenPanel's wizard can't delete so this is admin-only cleanup
func (u *Users) ServeUserExportDelete(w http.ResponseWriter, r *http.Request) {
	username := stripSuspendedPrefix(r.PathValue("username"))
	currentUser := auth.CurrentUser(r)
	if !paneldb.CheckIfOwnerForUser(u.MySQL, username, currentUser.Username, currentUser.Role) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	userData, err := paneldb.GetUserDataByUsername(u.MySQL, username)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "User not found.")
		return
	}

	r.ParseForm()
	filename := r.PostFormValue("filename")
	safeName := filepath.Base(filename)
	if safeName != filename || safeName == "." || safeName == "/" {
		writeJSONError(w, http.StatusBadRequest, "Invalid filename.")
		return
	}
	if safeName == ".." {
		writeJSONError(w, http.StatusBadRequest, "Invalid file path.")
		return
	}

	if userExportIsBackupInProgressRun(username) {
		_, _, inProgressFile := userExportInProgressInfo(username, userData.Context)
		if inProgressFile == safeName {
			writeJSONError(w, http.StatusConflict, "This backup is still being created and cannot be deleted yet.")
			return
		}
	}

	root, err := openUserExportDir(userData.Context)
	if err == nil {
		defer func() { _ = root.Close() }()
		err = root.Remove(safeName)
	}
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			writeJSONError(w, http.StatusNotFound, "Backup file not found.")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "Failed to delete backup file.")
		return
	}

	logUserAction(username, clientIP(r), "Administrator "+currentUser.Username+" deleted backup "+safeName+" for user "+username)
	writeJSON(w, map[string]bool{"success": true})
}
