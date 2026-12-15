// This file implements the JSON REST API's notifications surface (mirrors
// the log-file-line model behind the HTML /notifications page in
// notifications.go, but as its own independent read/write path so this
// endpoint's line-numbering -- which must count every raw line, blank ones
// included -- isn't affected by that page's blank-line-filtering behavior)
// plus the per-user disk/inode quota listing.
package handlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"openadmin/internal/paneldb"
)

// APINotifications holds the /api/notifications and /api/usage/disk handlers
type APINotifications struct {
	MySQL *sql.DB
}

// apiNotification is a stored entry plus the line_number to pass to the read/delete endpoints
type apiNotification struct {
	Notification
	LineNumber int `json:"line_number"`
}

// ServeNotifications handles GET /api/notifications, newest first.
func (n *APINotifications) ServeNotifications(w http.ResponseWriter, r *http.Request) {
	lines, err := readRawNotificationLines()
	if err != nil && !os.IsNotExist(err) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Error loading notifications from " + NotificationsLogPath,
			"details": err.Error(),
		})
		return
	}
	if os.IsNotExist(err) {
		os.WriteFile(NotificationsLogPath, nil, 0644)
	}

	notifications := []apiNotification{}
	for i := len(lines) - 1; i >= 0; i-- {
		if strings.TrimSpace(lines[i]) == "" {
			continue
		}
		notifications = append(notifications, apiNotification{Notification: parseNotification(lines[i]), LineNumber: len(lines) - i})
	}
	writeJSON(w, map[string]interface{}{"success": true, "notifications": notifications})
}

// readRawNotificationLines keeps blank lines but not the empty one after the last newline
func readRawNotificationLines() ([]string, error) {
	raw, err := os.ReadFile(NotificationsLogPath)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, nil
	}
	lines := strings.Split(string(raw), "\n")
	if lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	return lines, nil
}

func writeRawNotificationLines(lines []string) error {
	content := strings.Join(lines, "\n")
	if len(lines) > 0 {
		content += "\n"
	}
	return os.WriteFile(NotificationsLogPath, []byte(content), 0644)
}

// notificationCommandParam is the command query param, else a command field in the JSON body, bad JSON ignored
func notificationCommandParam(r *http.Request) string {
	if c := r.URL.Query().Get("command"); c != "" {
		return c
	}
	var body struct {
		Command string `json:"command"`
	}
	if r.Body != nil {
		json.NewDecoder(r.Body).Decode(&body)
	}
	return body.Command
}

// line_number counts from 1 at the newest entry at the bottom, same as HandleMarkAsRead
func (n *APINotifications) HandleMarkRead(w http.ResponseWriter, r *http.Request) {
	// a non-numeric segment wouldn't match a typed route, so 404
	lineNumber, convErr := strconv.Atoi(r.PathValue("line_number"))
	if convErr != nil {
		writeJSONError(w, http.StatusNotFound, "Not Found")
		return
	}
	command := notificationCommandParam(r)

	unlock := lockNotifications()
	defer unlock()
	lines, err := readRawNotificationLines()
	if err != nil {
		if os.IsNotExist(err) {
			writeJSONError(w, http.StatusNotFound, "Log file not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "Error marking notification as read: "+err.Error())
		return
	}

	switch {
	case command == "mark_all_as_read":
		for i, l := range lines {
			lines[i] = markNotificationLineRead(l)
		}
	case lineNumber >= 1 && lineNumber <= len(lines):
		idx := len(lines) - lineNumber
		lines[idx] = markNotificationLineRead(lines[idx])
	default:
		writeJSONError(w, http.StatusBadRequest, "Invalid line number")
		return
	}

	if err := writeRawNotificationLines(lines); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Error marking notification as read: "+err.Error())
		return
	}
	writeJSON(w, map[string]bool{"success": true})
}

// HandleDelete handles DELETE /api/notifications/{line_number}.
func (n *APINotifications) HandleDelete(w http.ResponseWriter, r *http.Request) {
	lineNumber, convErr := strconv.Atoi(r.PathValue("line_number"))
	if convErr != nil {
		writeJSONError(w, http.StatusNotFound, "Not Found")
		return
	}
	command := notificationCommandParam(r)

	unlock := lockNotifications()
	defer unlock()
	lines, err := readRawNotificationLines()
	if err != nil {
		if os.IsNotExist(err) {
			writeJSONError(w, http.StatusNotFound, "Log file not found")
			return
		}
		writeJSONError(w, http.StatusInternalServerError, "Error deleting notification: "+err.Error())
		return
	}

	switch {
	case command == "delete_all":
		lines = nil
	case lineNumber >= 1 && lineNumber <= len(lines):
		idx := len(lines) - lineNumber
		lines = append(lines[:idx], lines[idx+1:]...)
	default:
		writeJSONError(w, http.StatusBadRequest, "Invalid line number")
		return
	}

	if err := writeRawNotificationLines(lines); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Error deleting notification: "+err.Error())
		return
	}
	writeJSON(w, map[string]bool{"success": true})
}

// whether notifications are paused and until when
func (n *APINotifications) ServePauseStatus(w http.ResponseWriter, r *http.Request) {
	until, paused := currentNotificationsPause()
	resp := map[string]interface{}{"paused": paused}
	if paused {
		resp["until"] = until.Unix()
	}
	writeJSON(w, resp)
}

// writes the flag sentinel.sh checks before sending alerts, duration is 10m, 30m, 1h, 6h or 1d
func (n *APINotifications) HandlePause(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Duration string `json:"duration"`
	}
	if !apiDecodeJSONBody(r, &body) {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
		return
	}
	duration, ok := notificationsPauseDurations[body.Duration]
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "Invalid pause duration")
		return
	}
	until := time.Now().Add(duration)
	if err := os.WriteFile(NotificationsPauseFlagPath, []byte(strconv.FormatInt(until.Unix(), 10)), 0644); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Error pausing notifications")
		return
	}
	writeJSON(w, map[string]interface{}{"success": true, "paused": true, "until": until.Unix()})
}

// removes the pause flag so sentinel.sh sends alerts again right away
func (n *APINotifications) HandleResume(w http.ResponseWriter, r *http.Request) {
	os.Remove(NotificationsPauseFlagPath)
	writeJSON(w, map[string]bool{"success": true})
}

// generates QuotaReportPath with opencli user-quota when it's missing, swapped in tests
var apiQuotaGenerateRun = func() error {
	return exec.Command("opencli", "user-quota").Run()
}

// quotaFieldOrZero gives 0 for a missing key but keeps an explicit null
func quotaFieldOrZero(m map[string]interface{}, key string) interface{} {
	if v, ok := m[key]; ok {
		return v
	}
	return 0
}

// per user disk and inode usage from QuotaReportPath, generated on demand, resellers see only their users
func (n *APINotifications) ServeDiskUsage(w http.ResponseWriter, r *http.Request) {
	if _, err := os.Stat(QuotaReportPath); err != nil {
		if genErr := apiQuotaGenerateRun(); genErr != nil {
			writeJSONError(w, http.StatusInternalServerError, "Failed to generate quota report.")
			return
		}
		if _, err := os.Stat(QuotaReportPath); err != nil {
			writeJSONError(w, http.StatusNotFound, "Quota file not found after generation.")
			return
		}
	}

	raw, err := os.ReadFile(QuotaReportPath)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Unable to read quota file.")
		return
	}
	var parsed struct {
		Users []map[string]interface{} `json:"users"`
	}
	if json.Unmarshal(raw, &parsed) != nil {
		writeJSONError(w, http.StatusInternalServerError, "Unable to read quota file.")
		return
	}

	scope := scopeFor(r, n.MySQL)
	// report rows are system users (contexts), map them back so renamed users show under their panel username
	panelName := map[string]string{}
	for uname, ctx := range paneldb.UserContexts(n.MySQL) {
		if ctx != "" {
			panelName[ctx] = uname
		}
	}
	results := map[string]interface{}{}
	for _, u := range parsed.Users {
		username, _ := u["username"].(string)
		if p, ok := panelName[username]; ok {
			username = p
		}
		if username == "" || !scope.AllowsUser(username) {
			continue
		}
		results[username] = map[string]interface{}{
			"diskusage":   quotaFieldOrZero(u, "disk_used"),
			"disklimit":   quotaFieldOrZero(u, "disk_hard"),
			"inodesusage": quotaFieldOrZero(u, "inodes_used"),
			"inodeslimit": quotaFieldOrZero(u, "inodes_hard"),
			"bwusage":     0,
			"bwlimit":     0,
		}
	}
	writeJSON(w, results)
}
