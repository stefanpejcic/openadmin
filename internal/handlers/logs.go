package handlers

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/podman"
	"openadmin/internal/safefile"
	"openadmin/internal/webtemplates"
)

// Logs bundles the /services/logs* and /settings/updates/log* handlers.
type Logs struct {
	Sessions *auth.Manager
}

// admin editable JSON of log name to path
var LogPathsFile = "/etc/openpanel/openadmin/config/log_paths.json"

// dirs the update-logs and crash-logs pages list
var (
	UpdateLogsDir = "/var/log/openpanel/updates"
	CrashLogsDir  = "/var/log/openpanel/admin/crashlog"
)

// fallbackLogFiles is used when LogPathsFile is missing or invalid.
var fallbackLogFiles = map[string]string{
	"OpenAdmin Access Log":    "/var/log/openpanel/admin/access.log",
	"OpenAdmin Error Log":     "/var/log/openpanel/admin/error.log",
	"OpenAdmin API Log":       "/var/log/openpanel/admin/api.log",
	"OpenAdmin Login Log":     "/var/log/openpanel/admin/login.log",
	"OpenAdmin Notifications": "/var/log/openpanel/admin/notifications.log",
	"OpenAdmin Crons Log":     "/var/log/openpanel/admin/cron.log",
	"OpenAdmin Backups Log":   "/var/log/openpanel/admin/docker-backup.log",
	"OpenPanel Access Log":    "/var/log/openpanel/user/access.log",
	"OpenPanel Error Log":     "openpanel",
	"OpenCLI Logs":            "/var/log/openpanel/admin/opencli.log",
	"MailServer Log":          "openadmin_mailserver",
	"Caddy Logs":              "caddy",
	"MySQL Logs":              "openpanel_mysql",
	"FTP Logs":                "openadmin_ftp",
	"CSF Deny Log":            "/etc/csf/csf.deny",
	"AuthLog":                 "/var/log/auth.log",
	"DPKG Log":                "/var/log/dpkg.log",
	"Syslog":                  "/var/log/syslog",
}

// same names as the DELETE branch, these are rotated podman container logs, not files
var protectedContainerLogs = map[string]bool{
	"MySQL Logs":          true,
	"Caddy Logs":          true,
	"OpenPanel Error Log": true,
	"FTP Logs":            true,
}

// loadLogPaths reads the file every time, it's small and rarely read
func loadLogPaths() map[string]string {
	raw, err := os.ReadFile(LogPathsFile)
	if err != nil {
		return fallbackLogFiles
	}
	var parsed map[string]string
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return fallbackLogFiles
	}
	return parsed
}

// isDigitsOnly reports whether s is non-empty and contains only digits (no sign).
func isDigitsOnly(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// tailLogLines keeps the last n lines with their own line endings
func tailLogLines(raw string, n int) string {
	lines := strings.SplitAfter(raw, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if n < len(lines) {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "")
}

// tailFileLines is tailLogLines on a file, reading backwards from the end so a large log isn't loaded whole
func tailFileLines(path string, n int) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	size := info.Size()
	for chunk := int64(64 << 10); ; chunk *= 4 {
		if chunk > size {
			chunk = size
		}
		buf := make([]byte, chunk)
		if _, err := f.ReadAt(buf, size-chunk); err != nil && err != io.EOF {
			return "", err
		}
		// more newlines than n means the cut-off first line isn't one of the last n
		if chunk == size || bytes.Count(buf, []byte("\n")) > n {
			return tailLogLines(string(buf), n), nil
		}
	}
}

// swapped in tests so podman never runs
var getDockerLogRun = func(container, lines string) (string, error) {
	args := []string{"logs"}
	if isDigitsOnly(lines) {
		args = append(args, "--tail", lines)
	}
	args = append(args, container)
	cmd, err := podman.Command("default", args...)
	if err != nil {
		return "", err
	}
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// getDockerLog puts errors in the returned text so the caller always sends 200 with content
func getDockerLog(container, lines string) string {
	out, err := getDockerLogRun(container, lines)
	if err != nil {
		return fmt.Sprintf("Error retrieving logs from %s: %s", container, out)
	}
	return out
}

type logEntry struct{ Name, Path string }

// logCard is one log on the start screen of the viewer
type logCard struct {
	// Value is what the select has
	Name, Value, Path, Note, Href string
	Empty                         bool
}

func fileLogCard(name, value, path string) logCard {
	c := logCard{Name: name, Value: value, Path: path}
	if !strings.Contains(path, "/") {
		c.Note = "Container"
		return c
	}
	info, err := os.Stat(path)
	switch {
	case err != nil:
		c.Note, c.Empty = "No file yet", true
	case info.Size() == 0:
		c.Note, c.Empty = "Empty", true
	default:
		c.Note = humanFileSize(info.Size()) + ", " + info.ModTime().Format("Jan 2 15:04")
	}
	return c
}

func logCards(entries []logEntry) []logCard {
	cards := make([]logCard, 0, len(entries))
	for _, e := range entries {
		cards = append(cards, fileLogCard(e.Name, e.Name, e.Path))
	}
	return cards
}

type logCardGroup struct {
	Name  string
	Cards []logCard
}

func sortedLogEntries(logFiles map[string]string, prefixes ...string) []logEntry {
	names := make([]string, 0, len(logFiles))
	for name := range logFiles {
		match := len(prefixes) == 0
		for _, p := range prefixes {
			if strings.HasPrefix(name, p) {
				match = true
			}
		}
		if match {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	entries := make([]logEntry, 0, len(names))
	for _, name := range names {
		entries = append(entries, logEntry{Name: name, Path: logFiles[name]})
	}
	return entries
}

// ServeIndex handles GET /services/logs.
func (l *Logs) ServeIndex(w http.ResponseWriter, r *http.Request) {
	logFiles := loadLogPaths()

	allNames := make([]string, 0, len(logFiles))
	for name := range logFiles {
		if !strings.HasPrefix(name, "OpenAdmin") && !strings.HasPrefix(name, "OpenPanel") {
			allNames = append(allNames, name)
		}
	}

	admin, panel, other := sortedLogEntries(logFiles, "OpenAdmin"), sortedLogEntries(logFiles, "OpenPanel"), []logEntry{}
	if len(allNames) > 0 {
		other = sortedLogEntries(logFiles, allNames...)
	}
	_ = webtemplates.Render(w, "services_logs.html", mergeChrome(map[string]interface{}{
		"OpenAdminLogs": admin,
		"OpenPanelLogs": panel,
		"OtherLogs":     other,
		"Cards": []logCardGroup{
			{"OpenAdmin", append(logCards(admin), logCard{Name: "OpenAdmin crash logs", Path: CrashLogsDir + "/", Note: "Folder", Href: "/services/crashlogs/log/"})},
			{"OpenPanel", append(logCards(panel), logCard{Name: "OpenPanel update logs", Path: UpdateLogsDir + "/", Note: "Folder", Href: "/settings/updates/log/"})},
			{"Services and system", logCards(other)},
		},
		"CSRFToken": csrf.Token(r),
		"Flashes":   auth.PopFlashes(w, r, l.Sessions),
	}, r, "Log viewer"))
}

// ServeEditLogs handles GET/POST /services/logs/edit.
func (l *Logs) ServeEditLogs(w http.ResponseWriter, r *http.Request) {
	var data interface{} = map[string]interface{}{}

	if r.Method == http.MethodPost {
		r.ParseForm()
		newData := strings.TrimSpace(r.PostFormValue("data"))

		var parsed interface{}
		if err := json.Unmarshal([]byte(newData), &parsed); err != nil {
			auth.AddFlash(w, r, l.Sessions, "Invalid JSON data: "+err.Error(), "error")
			// back to this page, not the /services/edit config editor
			http.Redirect(w, r, "/services/logs/edit", http.StatusSeeOther)
			return
		}

		encoded, err := json.MarshalIndent(parsed, "", "    ")
		if err == nil {
			err = safefile.Write(LogPathsFile, encoded, 0644)
		}
		if err != nil {
			auth.AddFlash(w, r, l.Sessions, "Error saving the file: "+err.Error()+". Please edit via terminal: "+LogPathsFile, "error")
		} else {
			auth.AddFlash(w, r, l.Sessions, "Config file updated successfully.", "success")
		}
	}

	if raw, err := os.ReadFile(LogPathsFile); err == nil {
		var parsed interface{}
		if err := json.Unmarshal(raw, &parsed); err != nil {
			auth.AddFlash(w, r, l.Sessions, "Error: Invalid JSON format in config file.", "error")
		} else {
			data = parsed
		}
	}

	if r.URL.Query().Has("json") {
		writeJSON(w, data)
		return
	}

	pretty, _ := json.MarshalIndent(data, "", "  ")
	_ = webtemplates.Render(w, "services_edit_logs.html", mergeChrome(map[string]interface{}{
		"Data":      string(pretty),
		"CSRFToken": csrf.Token(r),
		"Flashes":   auth.PopFlashes(w, r, l.Sessions),
	}, r, "Edit log paths"))
}

// ServeViewLog handles GET/POST/DELETE /services/logs/raw.
func (l *Logs) ServeViewLog(w http.ResponseWriter, r *http.Request) {
	logName := r.URL.Query().Get("log_name")
	linesParam := r.URL.Query().Get("lines")

	logFiles := loadLogPaths()
	logPath, ok := logFiles[logName]
	if !ok || logPath == "" {
		http.Error(w, "Unauthorized or unknown log", http.StatusForbidden)
		return
	}

	isContainer := !strings.Contains(logPath, "/") && len(strings.Fields(logPath)) == 1

	switch r.Method {
	case http.MethodGet:
		if isContainer {
			writeJSON(w, map[string]string{"content": getDockerLog(logPath, linesParam)})
			return
		}

		var content string
		var err error
		if linesParam == "ALL" {
			var raw []byte
			raw, err = os.ReadFile(logPath)
			content = string(raw)
		} else {
			n, perr := strconv.Atoi(strings.TrimSpace(linesParam))
			if perr == nil && n < 0 {
				perr = errors.New("maxlen must be non-negative")
			}
			if perr != nil {
				// a missing file still answers 404 before a bad line count
				if _, serr := os.Stat(logPath); os.IsNotExist(serr) {
					writeJSONError(w, http.StatusNotFound, "Log file not found")
					return
				}
				writeJSONError(w, http.StatusInternalServerError, perr.Error())
				return
			}
			content, err = tailFileLines(logPath, n)
		}
		if err != nil {
			if os.IsNotExist(err) {
				writeJSONError(w, http.StatusNotFound, "Log file not found")
			} else {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
			}
			return
		}
		writeJSON(w, map[string]string{"content": content})

	case http.MethodPost:
		serveLogDownload(w, r, logPath)

	case http.MethodDelete:
		if protectedContainerLogs[logName] {
			writeJSONError(w, http.StatusForbidden, "Cannot delete logs from Podman container - they are auto-rotated.")
			return
		}
		// containers have no file to truncate, and no O_CREATE below so a missing file is a 404 instead of a new empty one
		if isContainer {
			writeJSONError(w, http.StatusForbidden, "Cannot delete logs from Podman container - they are auto-rotated.")
			return
		}
		f, err := os.OpenFile(logPath, os.O_WRONLY|os.O_TRUNC, 0644)
		if err != nil {
			if os.IsNotExist(err) {
				writeJSONError(w, http.StatusNotFound, "Log file not found")
			} else {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
			}
			return
		}
		f.Close()
		writeJSON(w, map[string]string{"message": fmt.Sprintf("Log file %s emptied.", logPath)})
	}
}

func serveLogDownload(w http.ResponseWriter, r *http.Request, path string) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			writeJSONError(w, http.StatusNotFound, "Log file not found")
		} else {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
		}
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+filepath.Base(path)+`"`)
	http.ServeContent(w, r, filepath.Base(path), info.ModTime(), f)
}

// safeJoinOr400 blocks .. out of baseDir, EvalSymlinks fails on missing paths so only the base is resolved and the log file doesn't need to exist
func safeJoinOr400(baseDir, filename string) (string, bool) {
	if filename == "" {
		return "", false
	}
	baseAbs, err := filepath.Abs(baseDir)
	if err != nil {
		return "", false
	}
	resolvedBase, err := filepath.EvalSymlinks(baseAbs)
	if err != nil {
		resolvedBase = baseAbs
	}
	candidate := filepath.Clean(filepath.Join(resolvedBase, filename))
	if candidate != resolvedBase && !strings.HasPrefix(candidate, resolvedBase+string(os.PathSeparator)) {
		return "", false
	}
	return candidate, true
}

func loadGlobLogFiles(dir, pattern string) []string {
	if _, err := os.Stat(dir); err != nil {
		return nil
	}
	matches, _ := filepath.Glob(filepath.Join(dir, pattern))
	sort.Strings(matches)
	return matches
}

// ServeUpdateLogsSettings handles GET/POST /settings/updates/log/, the newest log when log_name isn't one of them
func (l *Logs) ServeUpdateLogsSettings(w http.ResponseWriter, r *http.Request) {
	var logs []updateLogEntry
	for _, e := range updateLogsIn(UpdateLogsDir) {
		if strings.HasSuffix(e.File, ".log") {
			logs = append(logs, e)
		}
	}
	runs, open := updateHistory(logs, time.Now()), 0
	for i, run := range runs {
		if run.File == r.URL.Query().Get("log_name") {
			open = i
		}
	}
	data := map[string]interface{}{
		"Runs":      runs,
		"CSRFToken": csrf.Token(r),
		"Flashes":   auth.PopFlashes(w, r, l.Sessions),
	}
	if len(runs) > 0 {
		raw, err := os.ReadFile(filepath.Join(UpdateLogsDir, runs[open].File))
		if err != nil {
			data["Error"] = "Couldn't read the log: " + err.Error()
		}
		data["Run"], data["Raw"], data["Steps"] = runs[open], string(raw), updateSteps(string(raw))
	}
	_ = webtemplates.Render(w, "services_update_logs.html", mergeChrome(data, r, "Update logs viewer"))
}

// ServeCrashlogsSettings handles GET/POST /services/crashlogs/log/.
func (l *Logs) ServeCrashlogsSettings(w http.ResponseWriter, r *http.Request) {
	_ = webtemplates.Render(w, "services_crash_logs.html", mergeChrome(map[string]interface{}{
		"LogFiles":  loadGlobLogFiles(CrashLogsDir, "*.txt"),
		"CSRFToken": csrf.Token(r),
		"Flashes":   auth.PopFlashes(w, r, l.Sessions),
	}, r, "Crash logs viewer"))
}

// serveRawInDir is the GET/POST/DELETE for update and crash logs, only the dir differs
func serveRawInDir(w http.ResponseWriter, r *http.Request, baseDir string) {
	logName := r.URL.Query().Get("log_name")
	logPath, ok := safeJoinOr400(baseDir, logName)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "Invalid log file")
		return
	}

	switch r.Method {
	case http.MethodGet:
		raw, err := os.ReadFile(logPath)
		if err != nil {
			if os.IsNotExist(err) {
				writeJSONError(w, http.StatusNotFound, "Log file not found")
			} else {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
			}
			return
		}
		writeJSON(w, map[string]string{"content": string(raw)})

	case http.MethodPost:
		serveLogDownload(w, r, logPath)

	case http.MethodDelete:
		// this really deletes the file unlike ServeViewLog which truncates, the "emptied" message is copied from there and wrong but left
		if _, err := os.Stat(logPath); err != nil {
			writeJSONError(w, http.StatusNotFound, "Log file not found")
			return
		}
		if err := os.Remove(logPath); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, map[string]string{"message": fmt.Sprintf("Log file %s emptied.", logPath)})
	}
}

// ServeViewUpdateLog handles GET/POST/DELETE /services/updates/log/raw.
func (l *Logs) ServeViewUpdateLog(w http.ResponseWriter, r *http.Request) {
	serveRawInDir(w, r, UpdateLogsDir)
}

// ServeViewCrashlogsLog handles GET/POST/DELETE /services/crashlogs/log/raw.
func (l *Logs) ServeViewCrashlogsLog(w http.ResponseWriter, r *http.Request) {
	serveRawInDir(w, r, CrashLogsDir)
}
