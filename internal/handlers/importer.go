// This file implements cPanel/CyberPanel/DirectAdmin/OpenPanel backup import and
// OpenPanel-to-OpenPanel account transfer tooling. This is an
// Enterprise-only feature, but no Enterprise gate is added here since no
// other module's routes are gated that way either -- see the license
// package's RequireEnterprise if that needs wiring in later.
package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/paneldb"
	"openadmin/internal/webtemplates"
)

// Importer bundles the /user/import, /import/*, and /json/{backup-files,transfers}
// handlers.
type Importer struct {
	Sessions *auth.Manager
	MySQL    *sql.DB
}

// ImporterOpenPanelImportLogDir / ImporterTransferLogDir / ImporterRestoreTempDir
// are the hardcoded paths used by the import/transfer tooling.
var (
	ImporterOpenPanelImportLogDir = "/var/log/openpanel/admin/imports/"
	ImporterTransferLogDir        = "/var/log/openpanel/admin/transfers/"
	ImporterRestoreTempDir        = "/home/temprestoreditforopbackup"
	// the cPanel/CyberPanel/DirectAdmin import scripts are cloned here, only root can write to its parent
	ImporterScriptsDir = "/var/lib/openpanel/import-scripts"
)

// isPidRunning is true only if `ps -p PID` exits zero. Any failure
// (including ps itself being unavailable) is treated as "not running".
func isPidRunning(pid int) bool {
	return exec.Command("ps", "-p", strconv.Itoa(pid)).Run() == nil
}

type importLogStatus struct {
	Filename string `json:"filename"`
	Status   string `json:"status"`
}

// determineLogStatus is the log-status logic shared by
// ServeImportFromBackup and ServeImportTransfer's GET branches.
func determineLogStatus(path string) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "unknown"
	}
	lines := strings.Split(string(raw), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) == 0 {
		return "unknown"
	}

	pidLine := ""
	if len(lines) > 1 {
		pidLine = strings.TrimSpace(lines[1])
	}
	pid, havePID := 0, false
	if idx := strings.Index(pidLine, "PID:"); idx != -1 {
		if n, err := strconv.Atoi(strings.TrimSpace(pidLine[idx+len("PID:"):])); err == nil {
			pid, havePID = n, true
		}
	}

	if havePID && isPidRunning(pid) {
		return "running"
	}

	lastLine := strings.TrimSpace(lines[len(lines)-1])
	switch {
	case strings.Contains(lastLine, "SUCCESS:"):
		return "completed"
	case strings.Contains(lastLine, "FATAL ERROR:"):
		return "failed"
	default:
		return "unknown"
	}
}

// importerNewLogWaitTimeout / importerNewLogWaitInterval bound how long
// ServeImportFromBackup polls for the openpanel restore's log file to show
// up in ImporterOpenPanelImportLogDir before redirecting back to the log
// list. opencli user-restore is started fire-and-forget, so without this
// wait the admin lands on the list before their run's log file exists and
// has to refresh the page to see it (github.com/stefanpejcic/openpanel#1030).
var (
	importerNewLogWaitTimeout  = 3 * time.Second
	importerNewLogWaitInterval = 100 * time.Millisecond
)

// snapshotLogFilenames returns the set of (non-directory) filenames
// currently in dir, used as the "before" set for waitForNewImportLog.
func snapshotLogFilenames(dir string) map[string]bool {
	entries, err := os.ReadDir(dir)
	seen := map[string]bool{}
	if err != nil {
		return seen
	}
	for _, e := range entries {
		if !e.IsDir() {
			seen[e.Name()] = true
		}
	}
	return seen
}

// waitForNewImportLog polls dir until a filename absent from before
// appears, or importerNewLogWaitTimeout elapses -- whichever comes first.
func waitForNewImportLog(dir string, before map[string]bool) {
	deadline := time.Now().Add(importerNewLogWaitTimeout)
	for {
		entries, err := os.ReadDir(dir)
		if err == nil {
			for _, e := range entries {
				if !e.IsDir() && !before[e.Name()] {
					return
				}
			}
		}
		if time.Now().After(deadline) {
			return
		}
		time.Sleep(importerNewLogWaitInterval)
	}
}

func listLogFilesWithStatus(logDir string) []importLogStatus {
	entries, err := os.ReadDir(logDir)
	if err != nil {
		return []importLogStatus{}
	}
	result := []importLogStatus{}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".log") {
			continue
		}
		result = append(result, importLogStatus{Filename: name, Status: determineLogStatus(filepath.Join(logDir, name))})
	}
	return result
}

// ServeImportUser handles GET /user/import.
func (im *Importer) ServeImportUser(w http.ResponseWriter, r *http.Request) {
	reseller := actingReseller(r)
	plans, _ := paneldb.GetAllPlans(im.MySQL, resellerPlanScope(reseller))
	webtemplates.Render(w, "users_import_import.html", mergeChrome(map[string]interface{}{
		"Plans":     plans,
		"CSRFToken": csrf.Token(r),
		"Flashes":   auth.PopFlashes(w, r, im.Sessions),
	}, r, "Import account"))
}

var importerBackupPanelDisplayNames = map[string]string{
	"cpanel":      "cPanel",
	"cyberpanel":  "CyberPanel",
	"directadmin": "DirectAdmin",
	"openpanel":   "OpenPanel",
}

var (
	importerUsernameRe    = regexp.MustCompile(`^[a-z0-9_-]{3,20}$`)
	importerPHPVersionsRe = regexp.MustCompile(`^[0-9]+\.[0-9]+(,[0-9]+\.[0-9]+)*$`)
)

// sentenceFromErr turns a lowercase Go error into a sentence for a flash or JSON error
func sentenceFromErr(err error) string {
	msg := err.Error()
	if msg == "" {
		return msg
	}
	return strings.ToUpper(msg[:1]) + msg[1:] + "."
}

// importerDirectAdminArgs checks the DirectAdmin-only options and turns them into cp-import.sh flags, both are optional
func importerDirectAdminArgs(username, phpVersions string) ([]string, error) {
	username = strings.TrimSpace(username)
	phpVersions = strings.ReplaceAll(strings.TrimSpace(phpVersions), " ", "")
	var args []string
	if username != "" {
		if !importerUsernameRe.MatchString(username) {
			return nil, errors.New("the new username can only use 3 to 20 lowercase letters, numbers, dashes and underscores")
		}
		args = append(args, fmt.Sprintf("--username='%s'", username))
	}
	if phpVersions != "" {
		if !importerPHPVersionsRe.MatchString(phpVersions) {
			return nil, errors.New("PHP versions have to look like 8.3,7.4")
		}
		args = append(args, fmt.Sprintf("--php-versions='%s'", phpVersions))
	}
	return args, nil
}

// importerRestoreOpenPanelBackupRun starts a fire-and-forget background
// restore for the openpanel backup type, in its own systemd unit so an
// admin restart doesn't kill it halfway.
var importerRestoreOpenPanelBackupRun = func(backupPath, reseller string) error {
	args := []string{"opencli", "user-restore", "--file", backupPath, "--temp-dir=" + ImporterRestoreTempDir}
	// opencli checks the reseller's limits and makes the restored account theirs
	if reseller != "" {
		args = append(args, "--reseller="+reseller)
	}
	_, err := startDetached("openpanel-user-restore", "", args)
	return err
}

// importerCloneAndRunImportScriptRun handles the cpanel/cyberpanel/directadmin case:
// removes any stale clone dir, clones the panel-specific import repo (a
// clone failure is reported distinctly, under a "warning" category with
// the git stderr), then fires off the import script in the background.
var importerCloneAndRunImportScriptRun = func(displayName, backupPath, planName string, extraArgs []string) (cloneFailed bool, err error) {
	// not /tmp, where any local account could plant the folder or a symlink before root deletes and runs it
	if err := os.MkdirAll(ImporterScriptsDir, 0700); err != nil {
		return true, err
	}
	if err := os.Chmod(ImporterScriptsDir, 0700); err != nil {
		return true, err
	}
	tempDir := filepath.Join(ImporterScriptsDir, displayName+"-to-OpenPanel")
	repoURL := "https://github.com/stefanpejcic/" + displayName + "-to-OpenPanel"
	importScript := filepath.Join(tempDir, "cp-import.sh")

	// RemoveAll unlinks a symlink instead of following it
	if err := os.RemoveAll(tempDir); err != nil {
		return true, err
	}

	var stderr strings.Builder
	cloneCmd := exec.Command("git", "clone", "--branch", "podman", repoURL, tempDir)
	cloneCmd.Stderr = &stderr
	if err := cloneCmd.Run(); err != nil {
		msg := stderr.String()
		if msg == "" {
			// git itself never ran (e.g. not installed) so nothing landed
			// on stderr -- fall back to the exec error rather than an
			// empty message.
			msg = err.Error()
		}
		return true, errors.New(msg)
	}

	args := []string{"bash", importScript,
		fmt.Sprintf("--backup-location='%s'", backupPath),
		fmt.Sprintf("--plan-name='%s'", planName)}
	if _, err := startDetached("openpanel-"+strings.ToLower(displayName)+"-import", "", append(args, extraArgs...)); err != nil {
		return false, err
	}
	return false, nil
}

// ServeImportFromBackup handles GET/POST /import/{panel_type}.
func (im *Importer) ServeImportFromBackup(w http.ResponseWriter, r *http.Request) {
	panelType := strings.ToLower(r.PathValue("panel_type"))
	displayName, ok := importerBackupPanelDisplayNames[panelType]
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "Unsupported panel type: "+panelType)
		return
	}

	if r.Method == http.MethodPost {
		r.ParseForm()
		backupPath := r.PostFormValue("path")
		planName := r.PostFormValue("plan_name")
		reseller := actingReseller(r)

		// the cPanel, CyberPanel and DirectAdmin import scripts can't enforce reseller limits or ownership
		if reseller != "" && panelType != "openpanel" {
			auth.AddFlash(w, r, im.Sessions, "Resellers can only import OpenPanel backups.", "danger")
			http.Redirect(w, r, "/user/import", http.StatusSeeOther)
			return
		}

		if panelType == "openpanel" {
			if backupPath == "" {
				auth.AddFlash(w, r, im.Sessions, "Backup file is required.", "danger")
				http.Redirect(w, r, "/user/import", http.StatusSeeOther)
				return
			}
			if reseller != "" {
				resolved, err := resolveResellerBackup(reseller, backupPath)
				if err != nil {
					auth.AddFlash(w, r, im.Sessions, err.Error(), "danger")
					http.Redirect(w, r, "/user/import", http.StatusSeeOther)
					return
				}
				backupPath = resolved
			}
			before := snapshotLogFilenames(ImporterOpenPanelImportLogDir)
			if err := importerRestoreOpenPanelBackupRun(backupPath, reseller); err != nil {
				auth.AddFlash(w, r, im.Sessions, err.Error(), "danger")
				http.Redirect(w, r, "/user/import", http.StatusSeeOther)
				return
			}
			waitForNewImportLog(ImporterOpenPanelImportLogDir, before)
			auth.AddFlash(w, r, im.Sessions, fmt.Sprintf("Import process from %s (OpenPanel backup) has started.", backupPath), "success")
			http.Redirect(w, r, "/import/"+panelType, http.StatusSeeOther)
			return
		}

		if backupPath == "" || planName == "" {
			auth.AddFlash(w, r, im.Sessions, "Backup path and plan name are required.", "danger")
			http.Redirect(w, r, "/user/import", http.StatusSeeOther)
			return
		}

		var extraArgs []string
		if panelType == "directadmin" {
			var err error
			if extraArgs, err = importerDirectAdminArgs(r.PostFormValue("username"), r.PostFormValue("php_versions")); err != nil {
				_ = auth.AddFlash(w, r, im.Sessions, sentenceFromErr(err), "danger")
				http.Redirect(w, r, "/user/import", http.StatusSeeOther)
				return
			}
		}

		cloneFailed, err := importerCloneAndRunImportScriptRun(displayName, backupPath, planName, extraArgs)
		if err != nil {
			if cloneFailed {
				auth.AddFlash(w, r, im.Sessions, "Error during execution: "+err.Error(), "warning")
			} else {
				auth.AddFlash(w, r, im.Sessions, err.Error(), "danger")
			}
			http.Redirect(w, r, "/user/import", http.StatusSeeOther)
			return
		}
		auth.AddFlash(w, r, im.Sessions, fmt.Sprintf("Import process from %s (%s backup) has started.", backupPath, displayName), "success")
		http.Redirect(w, r, "/import/"+panelType, http.StatusSeeOther)
		return
	}

	webtemplates.Render(w, "users_import_list_import_logs.html", mergeChrome(map[string]interface{}{
		"LogFiles": importLogsFor(r),
		"Flashes":  auth.PopFlashes(w, r, im.Sessions),
	}, r, "Account imports"))
}

// serveImportLog is shared by ServeViewTransferImportLog and
// ServeViewAccountImportLog, which are otherwise identical aside from
// which log directory they read from.
func serveImportLog(w http.ResponseWriter, r *http.Request, logDir string) {
	logFilename := r.PathValue("log_filename")
	wantJSON := r.URL.Query().Get("output") == "json"

	logPath, ok := safeJoinOr400(logDir, logFilename)
	if !ok {
		if wantJSON {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(map[string]string{"status": "error", "message": "Invalid log filename."})
			return
		}
		http.Error(w, "Invalid log filename.", http.StatusBadRequest)
		return
	}

	info, err := os.Stat(logPath)
	if err != nil || info.IsDir() {
		if wantJSON {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]string{"status": "error", "message": "Log file does not exist."})
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusNotFound)
		w.Write([]byte("Log file does not exist."))
		return
	}

	content, err := os.ReadFile(logPath)
	if err != nil {
		if wantJSON {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			json.NewEncoder(w).Encode(map[string]string{"status": "error", "message": "Error accessing log file: " + err.Error()})
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("Error accessing log file: " + err.Error()))
		return
	}

	if wantJSON {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]string{"status": "success", "log": string(content)})
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Write(content)
}

// ServeViewTransferImportLog handles GET /import/user/log/{log_filename}.
func (im *Importer) ServeViewTransferImportLog(w http.ResponseWriter, r *http.Request) {
	serveImportLog(w, r, ImporterTransferLogDir)
}

// ServeViewAccountImportLog handles GET /import/account/log/{log_filename}.
func (im *Importer) ServeViewAccountImportLog(w http.ResponseWriter, r *http.Request) {
	if !importLogAllowed(r, r.PathValue("log_filename")) {
		http.Error(w, "Log file does not exist.", http.StatusNotFound)
		return
	}
	serveImportLog(w, r, ImporterOpenPanelImportLogDir)
}

// ServeImportUpload handles POST /import/upload, the backup lands in the acting account's own upload folder
func (im *Importer) ServeImportUpload(w http.ResponseWriter, r *http.Request) {
	u := actingUsername(r)
	if u == "" {
		writeJSONError(w, http.StatusForbidden, "Forbidden")
		return
	}
	// the server's 30s timeouts would cut off a multi GB backup
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
	path, err := saveImportUpload(r, u)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, map[string]interface{}{"success": true, "path": path})
}

var importerBackupSearchDirs = []string{"/", "/home", "/root"}
var importerBackupPatterns = []string{`^backup-.*\.tar(\.gz|\.zst)?$`, `^cpmove-.*\.tar\.gz$`, `^.*_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}\.tar\.gz$`, `^(user|reseller|admin)\.[A-Za-z0-9_-]+\.[a-z0-9_-]+\.tar(\.gz|\.zst)?$`}

// ServeListBackupFiles handles GET /json/backup-files: a shallow
// (non-recursive) scan of /, /home, and /root for cPanel/CyberPanel
// (backup-*.tar.gz, or cpmove-*.tar.gz from WHM transfers and pkgacct),
// DirectAdmin (<user|reseller|admin>.<creator>.<user>.tar[.gz|.zst], or
// backup-*.tar[.gz|.zst] from its user-level Create Backup page) or
// OpenPanel (<user>_<date>_<time>.tar.gz) backups.
func (im *Importer) ServeListBackupFiles(w http.ResponseWriter, r *http.Request) {
	if reseller := actingReseller(r); reseller != "" {
		writeJSON(w, listUploadedBackups(reseller, false))
		return
	}
	var backupRes []*regexp.Regexp
	for _, p := range importerBackupPatterns {
		backupRes = append(backupRes, regexp.MustCompile(p))
	}

	seen := map[string]bool{}
	backups := []string{}
	for _, dir := range importerBackupSearchDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			name := e.Name()
			matched := false
			for _, re := range backupRes {
				if re.MatchString(name) {
					matched = true
					break
				}
			}
			if !matched {
				continue
			}
			full := filepath.Join(dir, name)
			if !seen[full] {
				seen[full] = true
				backups = append(backups, full)
			}
		}
	}
	if u := actingUsername(r); u != "" {
		backups = append(backups, listUploadedBackups(u, true)...)
	}
	writeJSON(w, backups)
}

// ServeListTransfers handles GET /json/transfers: every *.log file
// directly under the transfers dir.
func (im *Importer) ServeListTransfers(w http.ResponseWriter, r *http.Request) {
	matches, _ := filepath.Glob(filepath.Join(ImporterTransferLogDir, "*.log"))
	if matches == nil {
		matches = []string{}
	}
	writeJSON(w, matches)
}

type transferStatus struct {
	Filename string `json:"filename"`
	File     string `json:"file"`
	Status   string `json:"status"`
	PID      *int   `json:"pid"`
	Error    string `json:"error,omitempty"`
}

// importerPidAlive has a 3-way outcome: nil (alive, signalable), ESRCH
// ("no such process"), or any other error (e.g. EPERM: the process exists
// but belongs to another user). Only ESRCH is treated as "not running"
// below; any other error falls through to t.Status = "error" instead.
// Injectable for tests.
var importerPidAlive = func(pid int) error {
	return syscall.Kill(pid, 0)
}

// scanTransfersForUsername scans the transfer log directory for logs
// belonging to username and reports each one's current status. Shared by
// the HTML transfers-for-user route and its JSON API counterpart -- the
// two differ only in how they authorize the caller, not in how they read
// the logs.
func scanTransfersForUsername(username string) []transferStatus {
	matches, _ := filepath.Glob(filepath.Join(ImporterTransferLogDir, username+"_*.log"))
	transfers := make([]transferStatus, 0, len(matches))
	for _, path := range matches {
		t := transferStatus{Filename: filepath.Base(path), File: path, Status: "unknown"}

		raw, err := os.ReadFile(path)
		if err != nil {
			t.Status = "error"
			t.Error = err.Error()
			transfers = append(transfers, t)
			continue
		}
		lines := strings.Split(string(raw), "\n")
		if len(lines) > 0 && lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}

		var pidLine string
		for _, l := range lines {
			if strings.Contains(l, "PID:") {
				pidLine = l
				break
			}
		}

		if pidLine == "" {
			t.Status = "failed"
			transfers = append(transfers, t)
			continue
		}

		idx := strings.Index(pidLine, "PID:")
		pid, perr := strconv.Atoi(strings.TrimSpace(pidLine[idx+len("PID:"):]))
		if perr != nil {
			t.Status = "error"
			t.Error = perr.Error()
			transfers = append(transfers, t)
			continue
		}
		t.PID = &pid

		switch err := importerPidAlive(pid); {
		case err == nil:
			t.Status = "in progress"
		case errors.Is(err, syscall.ESRCH):
			if len(lines) > 0 && strings.Contains(lines[len(lines)-1], "SUCCESS:") {
				t.Status = "success"
			} else {
				t.Status = "failed"
			}
		default:
			t.Status = "error"
			t.Error = err.Error()
		}
		transfers = append(transfers, t)
	}
	return transfers
}

// ServeListTransfersFor handles GET /json/transfers/{username}.
func (im *Importer) ServeListTransfersFor(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	if strings.Contains(username, "SUSPENDED_") {
		if idx := strings.LastIndex(username, "_"); idx != -1 {
			username = username[idx+1:]
		}
	}

	cu := auth.CurrentUser(r)
	actingUsername, actingRole := "", ""
	if cu != nil {
		actingUsername, actingRole = cu.Username, cu.Role
	}
	if !paneldb.CheckIfOwnerForUser(im.MySQL, username, actingUsername, actingRole) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	writeJSON(w, scanTransfersForUsername(username))
}

var importerDomainRe = regexp.MustCompile(`^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$`)

func isDomain(server string) bool {
	return importerDomainRe.MatchString(server)
}

// configureIptablesRun sets a temporary ConfigServer Firewall allow rule
// for an IP-addressed (non-domain) transfer target.
var configureIptablesRun = func(server string) bool {
	return exec.Command("csf", "-ta", server, "3600").Run() == nil
}

// importerStartTransferRun fires off `opencli user-transfer` in the
// background without waiting for it to complete, in its own systemd unit so
// an admin restart doesn't kill it (the script writes its own log file).
var importerStartTransferRun = func(args []string) error {
	_, err := startDetached("openpanel-user-transfer", "", args)
	return err
}

var transferAccountNameRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]+$`)

// importerTestConnectionRun is injectable so tests never ssh anywhere, it checks the login, that OpenPanel is installed and that the account isn't taken there
var importerTestConnectionRun = func(server, port, username, password string, accounts []string) (bool, string) {
	if port == "" {
		port = "22"
	}
	remote := "command -v opencli >/dev/null 2>&1 || { echo NO_OPENPANEL; exit 0; }; echo OPENPANEL_OK"
	var quoted []string
	for _, account := range accounts {
		if transferAccountNameRe.MatchString(account) {
			quoted = append(quoted, "'"+account+"'")
		}
	}
	if len(quoted) > 0 {
		remote += "; mariadb --defaults-extra-file=/etc/my.cnf -D panel -sN -e \"SELECT username FROM users WHERE username IN (" + strings.Join(quoted, ",") + ")\" 2>/dev/null"
	}
	sshArgs := []string{"-p", port, "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
		"-o", "ConnectTimeout=10", "-o", "LogLevel=ERROR", "-o", "NumberOfPasswordPrompts=1"}
	if password == "" {
		sshArgs = append(sshArgs, "-o", "BatchMode=yes")
	}
	sshArgs = append(sshArgs, username+"@"+server, remote)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	if password != "" {
		cmd = exec.CommandContext(ctx, "sshpass", append([]string{"-e", "ssh"}, sshArgs...)...)
		cmd.Env = append(os.Environ(), "SSHPASS="+password)
	} else {
		cmd = exec.CommandContext(ctx, "ssh", sshArgs...)
	}
	var stdout, stderr strings.Builder
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	target := fmt.Sprintf("%s@%s:%s", username, server, port)
	out := stdout.String()

	if err != nil && !strings.Contains(out, "OPENPANEL_OK") && !strings.Contains(out, "NO_OPENPANEL") {
		errText := strings.TrimSpace(stderr.String())
		switch {
		case ctx.Err() == context.DeadlineExceeded:
			return false, "Connection to " + target + " timed out."
		case strings.Contains(errText, "Permission denied"), exitCode(err) == 5:
			return false, "SSH login to " + target + " failed: wrong username or password."
		case strings.Contains(errText, "Connection refused"):
			return false, "Connection refused by " + server + " on port " + port + ", check the SSH port."
		case strings.Contains(errText, "timed out"), strings.Contains(errText, "No route to host"):
			return false, "Could not reach " + server + " on port " + port + ", check the IP address and the firewall."
		case strings.Contains(errText, "Could not resolve hostname"):
			return false, "Could not resolve " + server + "."
		case errors.Is(err, exec.ErrNotFound):
			return false, "sshpass is not installed on this server."
		case errText != "":
			return false, "Connection to " + target + " failed: " + errText
		default:
			return false, "Connection to " + target + " failed: " + err.Error()
		}
	}
	if strings.Contains(out, "NO_OPENPANEL") {
		return false, "Connected to " + target + ", but OpenPanel is not installed on that server."
	}
	var existing []string
	afterMarker := false
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "OPENPANEL_OK" {
			afterMarker = true
		} else if afterMarker && line != "" {
			existing = append(existing, line)
		}
	}
	if len(existing) == 1 {
		return false, "Connected to " + target + ", but account " + existing[0] + " already exists on that server."
	} else if len(existing) > 1 {
		return false, "Connected to " + target + ", but these accounts already exist on that server: " + strings.Join(existing, ", ") + "."
	}
	return true, "Connected to " + target + " and OpenPanel is installed. You can start the transfer."
}

// exitCode is the process exit status, -1 if it didn't exit normally
func exitCode(err error) int {
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode()
	}
	return -1
}

// ServeImportTransferTest handles POST /import/transfer/test: the "Test Connection" step before a transfer can be started.
func (im *Importer) ServeImportTransferTest(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	server := strings.TrimSpace(r.PostFormValue("server"))
	username := strings.TrimSpace(r.PostFormValue("username"))
	if username == "" {
		username = "root"
	}
	if server == "" {
		writeJSON(w, map[string]interface{}{"success": false, "message": "Server IP address is required."})
		return
	}
	if !isDomain(server) {
		configureIptablesRun(server)
	}
	accounts := r.PostForm["openpanel_username"]
	accounts = append(accounts, r.PostForm["accounts"]...)
	ok, msg := importerTestConnectionRun(server, strings.TrimSpace(r.PostFormValue("port")), username, r.PostFormValue("password"), accounts)
	writeJSON(w, map[string]interface{}{"success": ok, "message": msg})
}

// importerStartBulkTransferRun is injectable so tests never spawn opencli, it runs the accounts through user-transfer two at a time
var importerStartBulkTransferRun = func(server, port, username, password string, live bool, accounts []string) error {
	liveFlag := ""
	if live {
		liveFlag = "--live-transfer"
	}
	script := `host=$1 user=$2 port=$3 pass=$4 live=$5; shift 5; printf '%s\n' "$@" | xargs -P 2 -I{} opencli user-transfer --account {} --host "$host" --username "$user" --port "$port" --password "$pass" $live`
	args := append([]string{"bash", "-c", script, "_", server, username, port, password, liveFlag}, accounts...)
	_, err := startDetached("openpanel-user-transfer-bulk", "", args)
	return err
}

// ServeImportTransferBulk handles POST /import/transfer/bulk: the Transfer bulk action on the users list.
func (im *Importer) ServeImportTransferBulk(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	server := strings.TrimSpace(r.PostFormValue("server"))
	username := strings.TrimSpace(r.PostFormValue("username"))
	if username == "" {
		username = "root"
	}
	port := strings.TrimSpace(r.PostFormValue("port"))
	if port == "" {
		port = "22"
	}
	if server == "" {
		writeJSON(w, map[string]interface{}{"success": false, "message": "Server IP address is required."})
		return
	}
	var accounts []string
	seen := map[string]bool{}
	for _, account := range r.PostForm["accounts"] {
		account = stripSuspendedPrefix(strings.TrimSpace(account))
		if account == "" || seen[account] {
			continue
		}
		if !transferAccountNameRe.MatchString(account) {
			writeJSON(w, map[string]interface{}{"success": false, "message": "Invalid account name: " + account})
			return
		}
		seen[account] = true
		accounts = append(accounts, account)
	}
	if len(accounts) == 0 {
		writeJSON(w, map[string]interface{}{"success": false, "message": "Select at least one account to transfer."})
		return
	}
	if !isDomain(server) {
		configureIptablesRun(server)
	}
	if err := importerStartBulkTransferRun(server, port, username, r.PostFormValue("password"), r.PostFormValue("live_transfer") != "", accounts); err != nil {
		writeJSON(w, map[string]interface{}{"success": false, "message": "Error starting transfer: " + err.Error()})
		return
	}
	writeJSON(w, map[string]interface{}{"success": true, "message": fmt.Sprintf("Transfer of %d account(s) to %s started, two at a time.", len(accounts), server)})
}

// ServeImportTransfer handles GET/POST /import/transfer/.
func (im *Importer) ServeImportTransfer(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		r.ParseForm()
		openpanelUsername := r.PostFormValue("openpanel_username")
		server := r.PostFormValue("server")
		username := r.PostFormValue("username")
		if username == "" {
			username = "root"
		}
		password := r.PostFormValue("password")
		port := r.PostFormValue("port")
		liveTransfer := r.PostFormValue("live_transfer")

		if openpanelUsername == "" || server == "" {
			auth.AddFlash(w, r, im.Sessions, "Error: Server IP and OpenPanel username are required.", "danger")
			http.Redirect(w, r, "/users/"+openpanelUsername+"#transfer", http.StatusSeeOther)
			return
		}

		args := []string{"opencli", "user-transfer", "--account", openpanelUsername, "--host", server, "--username", username}
		if password != "" {
			args = append(args, "--password", password)
		}
		if port != "" {
			args = append(args, "--port", port)
		}
		if liveTransfer != "" {
			args = append(args, "--live-transfer")
		}

		if !isDomain(server) {
			configureIptablesRun(server)
		}

		if err := importerStartTransferRun(args); err != nil {
			auth.AddFlash(w, r, im.Sessions, "Error starting transfer: "+err.Error(), "danger")
		} else {
			auth.AddFlash(w, r, im.Sessions, fmt.Sprintf("Transfer process for account %s started in the background.", openpanelUsername), "success")
		}
		http.Redirect(w, r, "/users/"+openpanelUsername+"#transfer", http.StatusSeeOther)
		return
	}

	webtemplates.Render(w, "users_import_import_users.html", mergeChrome(map[string]interface{}{
		"LogFiles": listLogFilesWithStatus(ImporterTransferLogDir),
		"Flashes":  auth.PopFlashes(w, r, im.Sessions),
	}, r, "Account Transfer Logs"))
}
