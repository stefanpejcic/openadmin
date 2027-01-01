// opencli backup does the archiving and restore, this only edits its config and shows what it wrote

package handlers

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/activity"
	"openadmin/internal/auth"
	"openadmin/internal/config"
	"openadmin/internal/safefile"
	"openadmin/internal/webtemplates"
)

// Backups bundles the /backups/* handlers.
type Backups struct {
	Sessions *auth.Manager
	MySQL    *sql.DB
}

var (
	BackupsConfigPath = "/etc/openpanel/openadmin/config/backups.ini"
	BackupsRunsPath   = "/var/log/openpanel/admin/system-backup-runs.jsonl"
)

// same as the placeholder in backups_system.html, used when no destination was ever set
const defaultBackupDestination = "/etc/openpanel/backups/system"

type backupRun struct {
	Timestamp string `json:"timestamp"`
	Action    string `json:"action"`
	Status    string `json:"status"`
	Archive   string `json:"archive"`
	SizeBytes int64  `json:"size_bytes"`
	Duration  int    `json:"duration_seconds"`
	Detail    string `json:"detail"`
}

type backupArchiveRow struct {
	Name    string
	Size    string
	ModTime string
	When    string // what the page calls it

	sizeBytes int64
}

// backupsListRuns reads the JSON lines from BackupsRunsPath newest first, no file just means no runs yet
func backupsListRuns() []backupRun {
	f, err := os.Open(BackupsRunsPath)
	if err != nil {
		return []backupRun{}
	}
	defer f.Close()

	runs := []backupRun{}
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var run backupRun
		if err := json.Unmarshal([]byte(line), &run); err != nil {
			continue
		}
		runs = append(runs, run)
	}

	for i, j := 0, len(runs)-1; i < j; i, j = i+1, j-1 {
		runs[i], runs[j] = runs[j], runs[i]
	}
	return runs
}

var backupNameTimeRe = regexp.MustCompile(`_(\d{4}-\d{2}-\d{2})[_-](\d{2})-?(\d{2})`)

// backupWhen goes by the file name, a copied archive has the date of the copy
func backupWhen(name string, modTime time.Time) string {
	if m := backupNameTimeRe.FindStringSubmatch(name); m != nil {
		if t, err := time.Parse("2006-01-02 15:04", m[1]+" "+m[2]+":"+m[3]); err == nil {
			modTime = t
		}
	}
	return modTime.Format("2 Jan 2006, 15:04")
}

// backupsListArchives lists *.tar.gz in destination newest first, empty if the dir isn't there yet
func backupsListArchives(destination string) []backupArchiveRow {
	if destination == "" {
		return []backupArchiveRow{}
	}
	entries, err := os.ReadDir(destination)
	if err != nil {
		return []backupArchiveRow{}
	}

	type withTime struct {
		row backupArchiveRow
		t   int64
	}
	rows := make([]withTime, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".tar.gz") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		rows = append(rows, withTime{
			row: backupArchiveRow{
				Name:      e.Name(),
				Size:      podmanFormatSize(float64(info.Size())),
				ModTime:   info.ModTime().Format("2006-01-02 15:04:05"),
				When:      backupWhen(e.Name(), info.ModTime()),
				sizeBytes: info.Size(),
			},
			t: info.ModTime().Unix(),
		})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].t > rows[j].t })

	out := make([]backupArchiveRow, len(rows))
	for i, r := range rows {
		out[i] = r.row
	}
	return out
}

var (
	BackupEnvPath       = "/etc/openpanel/backups/backup.env"
	DockerBackupLogPath = "/var/log/openpanel/admin/docker-backup.log"
)

// opencli user-add copies the skeleton into each new account, so this file makes new accounts admin-managed while the schedule is Admin Configured, existing ones keep their state
var adminBackupsSkeletonMarker = "/etc/openpanel/skeleton/admin.backups"

// setAdminBackupsSkeletonMarker creates or removes adminBackupsSkeletonMarker to match adminConfigured, so accounts created after this settings save inherit the right mode
func setAdminBackupsSkeletonMarker(adminConfigured bool) error {
	if adminConfigured {
		if _, err := os.Stat(adminBackupsSkeletonMarker); err == nil {
			return nil
		}
		if err := os.MkdirAll(filepath.Dir(adminBackupsSkeletonMarker), 0755); err != nil {
			return err
		}
		return os.WriteFile(adminBackupsSkeletonMarker, nil, 0644)
	}
	if err := os.Remove(adminBackupsSkeletonMarker); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// dropdown choice to cron schedule for opencli docker-backup, disabled is Feb 31st like install.sh ships, then per user backup.env settings apply instead of the central run
var backupScheduleChoices = map[string]string{
	"disabled": "59 23 31 2 *",
	"daily":    "0 3 * * *",
	"weekly":   "0 3 * * 0",
	"monthly":  "0 3 1 * *",
}

var backupScheduleLabels = map[string]string{
	"disabled": "Disabled",
	"daily":    "Daily",
	"weekly":   "Weekly",
	"monthly":  "Monthly",
}

// backupScheduleChoiceKey maps a crontab schedule back to a preset key, "" if hand edited
func backupScheduleChoiceKey(schedule string) string {
	for key, val := range backupScheduleChoices {
		if val == schedule {
			return key
		}
	}
	return ""
}

// a schedule that's no preset, like 0 22 * * * from /server/crons, saving keeps it instead of switching to Disabled
const backupScheduleCustom = "custom"

// backupsUserScheduleChoice is the preset key or backupScheduleCustom
func backupsUserScheduleChoice(schedule string) string {
	if key := backupScheduleChoiceKey(schedule); key != "" {
		return key
	}
	return backupScheduleCustom
}

// backupScheduleLabel is the preset name, or the raw cron fields if it was set some other way
func backupScheduleLabel(schedule string) string {
	if key := backupScheduleChoiceKey(schedule); key != "" {
		return backupScheduleLabels[key]
	}
	return "Custom (" + schedule + ")"
}

// backupsUserCronJob is the crontab entry that runs docker-backup, if any
func backupsUserCronJob() (job CronJob, found bool) {
	jobs, fileMissing := readCronJobs()
	if fileMissing {
		return CronJob{}, false
	}
	for _, j := range jobs {
		if strings.Contains(j.Command, "docker-backup") {
			return j, true
		}
	}
	return CronJob{}, false
}

// backupsUserSchedule is the docker-backup schedule, the disabled one if there's no entry
func backupsUserSchedule() string {
	if job, found := backupsUserCronJob(); found {
		return job.Schedule
	}
	return backupScheduleChoices["disabled"]
}

// backupsReadLastLines keeps the last n lines of path for the Runs log, "" if the file isn't there yet
func backupsReadLastLines(path string, n int) string {
	raw, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// mergeChromeViews is mergeChrome for a page with views at its side, ?tab= says which one is open
func mergeChromeViews(data map[string]interface{}, r *http.Request, title, page string) map[string]interface{} {
	data = mergeChrome(data, r, title)
	views, tab := webtemplates.PageViews(page, r.URL.Query().Get("tab"))
	data["Views"], data["Tab"] = views, tab
	return data
}

// ServeUserBackups handles GET /backups/user.
func (b *Backups) ServeUserBackups(w http.ResponseWriter, r *http.Request) {
	schedule := backupsUserSchedule()
	scheduleChoice := backupsUserScheduleChoice(schedule)
	backupEnv, err := os.ReadFile(BackupEnvPath)
	if err != nil {
		backupEnv = []byte{}
	}
	exclusions, exclusionsErr := backupsListExclusions(b.MySQL)
	exclusionsError := ""
	if exclusionsErr != nil {
		exclusionsError = exclusionsErr.Error()
	}

	runsLog := backupsReadLastLines(DockerBackupLogPath, 2000)
	_ = webtemplates.Render(w, "backups_user.html", mergeChromeViews(map[string]interface{}{
		"ScheduleChoice":  scheduleChoice,
		"ScheduleLabel":   backupScheduleLabel(schedule),
		"ScheduleRaw":     schedule,
		"BackupEnv":       string(backupEnv),
		"BackupEnvForm":   parseBackupEnvForm(string(backupEnv)),
		"Exclusions":      exclusions,
		"ExclusionsError": exclusionsError,
		"RunsLog":         runsLog,
		"Runs":            parseBackupRuns(runsLog, backupsUserRunning()),
		"CSRFToken":       csrf.Token(r),
		"Flashes":         auth.PopFlashes(w, r, b.Sessions),
	}, r, "User backups (old)", "/backups/user"))
}

// only the schedule dropdown, it updates the opencli docker-backup cron entry with addOrUpdateCron like /server/crons does
func (b *Backups) ServeUserBackupsSettings(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	choice := r.PostFormValue("schedule_choice")
	if choice == backupScheduleCustom {
		current := backupsUserSchedule()
		if backupsUserScheduleChoice(current) != backupScheduleCustom {
			auth.AddFlash(w, r, b.Sessions, "Invalid schedule choice.", "error")
		} else {
			auth.AddFlash(w, r, b.Sessions, "Saved. The custom schedule ("+current+") is kept, change it from scheduled actions.", "success")
		}
		http.Redirect(w, r, "/backups/user", http.StatusSeeOther)
		return
	}
	schedule, ok := backupScheduleChoices[choice]
	if !ok {
		auth.AddFlash(w, r, b.Sessions, "Invalid schedule choice.", "error")
		http.Redirect(w, r, "/backups/user", http.StatusSeeOther)
		return
	}

	job, found := backupsUserCronJob()
	if !found {
		auth.AddFlash(w, r, b.Sessions, "Could not find the docker-backup cron entry to update.", "error")
		http.Redirect(w, r, "/backups/user", http.StatusSeeOther)
		return
	}
	if err := addOrUpdateCron(job.LineNumber, schedule, true); err != nil {
		auth.AddFlash(w, r, b.Sessions, "Failed to update the cron schedule: "+err.Error(), "error")
		http.Redirect(w, r, "/backups/user", http.StatusSeeOther)
		return
	}

	if err := setAdminBackupsSkeletonMarker(choice != "disabled"); err != nil {
		auth.AddFlash(w, r, b.Sessions, "Schedule saved, but failed to update the new-account template: "+err.Error(), "error")
		http.Redirect(w, r, "/backups/user", http.StatusSeeOther)
		return
	}

	if choice == "disabled" {
		auth.AddFlash(w, r, b.Sessions, "Saved. Central backups disabled -- each user's own backup.env settings apply.", "success")
	} else {
		auth.AddFlash(w, r, b.Sessions, "Saved. Backups now run "+backupScheduleLabels[choice]+" for every user.", "success")
	}
	http.Redirect(w, r, "/backups/user", http.StatusSeeOther)
}

// ServeUserBackupsConfiguration handles POST /backups/user/configuration: the backup.env textarea alone.
func (b *Backups) ServeUserBackupsConfiguration(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	backupEnv := r.PostFormValue("backup_env")
	current, readErr := os.ReadFile(BackupEnvPath)

	if r.PostFormValue("mode") == "form" {
		if readErr != nil {
			_ = auth.AddFlash(w, r, b.Sessions, "Failed to read backup.env: "+readErr.Error(), "error")
			http.Redirect(w, r, "/backups/user?tab=configuration", http.StatusSeeOther)
			return
		}
		destination := r.PostFormValue("destination")
		if _, ok := backupEnvSectionKeys[destination]; !ok {
			auth.AddFlash(w, r, b.Sessions, "Select a backup destination.", "error")
			http.Redirect(w, r, "/backups/user?tab=configuration", http.StatusSeeOther)
			return
		}
		// one line per value, a newline would inject extra keys into the file
		clean := func(v string) string { return strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "").Replace(v)) }
		destValues := map[string]string{}
		for _, k := range backupEnvSectionKeys[destination] {
			if vs, ok := r.PostForm["values["+k+"]"]; ok && len(vs) > 0 {
				destValues[k] = clean(vs[0])
			}
		}
		settings := map[string]string{}
		for _, f := range parseBackupEnvForm(string(current)).Settings {
			if vs, ok := r.PostForm["settings["+f.Key+"]"]; ok && len(vs) > 0 {
				settings[f.Key] = clean(vs[0])
			}
		}
		backupEnv = renderBackupEnvForm(string(current), destination, destValues, settings)
	}

	backupEnv, pinErr := pinBackupSSHHostKey(string(current), backupEnv)
	updated, writeErr := writeBackupEnv([]byte(backupEnv))
	if writeErr == nil && pinErr != nil {
		_ = auth.AddFlash(w, r, b.Sessions, "Saved, but "+pinErr.Error()+".", "warning")
	}
	if writeErr != nil {
		_ = auth.AddFlash(w, r, b.Sessions, "Failed to save backup.env: "+writeErr.Error(), "error")
	} else if r.PostFormValue("apply_existing") == "1" {
		contexts, err := backupAccountContexts(b.MySQL)
		if err != nil {
			activity.Fail(r.Context())
			auth.AddFlash(w, r, b.Sessions, "Saved, but existing accounts could not be listed: "+err.Error(), "error")
			http.Redirect(w, r, "/backups/user?tab=configuration", http.StatusSeeOther)
			return
		}
		applied, failed := applyBackupEnvToAccounts(contexts)
		activity.Describe(r.Context(), "Saved the default backup.env and applied it to "+strconv.Itoa(applied)+" existing accounts")
		if len(failed) > 0 {
			auth.AddFlash(w, r, b.Sessions, "Saved and applied to "+strconv.Itoa(applied)+" accounts, failed for: "+strings.Join(failed, "; "), "warning")
		} else {
			auth.AddFlash(w, r, b.Sessions, "Saved and applied to all "+strconv.Itoa(applied)+" existing accounts. Their backup.env now follows this configuration, backups are admin-managed, and their backup containers are restarting.", "success")
		}
	} else if updated > 0 {
		_ = auth.AddFlash(w, r, b.Sessions, "Saved. New accounts get this backup.env, "+strconv.Itoa(updated)+" existing accounts that use it are updated, the others keep their own.", "success")
	} else {
		auth.AddFlash(w, r, b.Sessions, "Saved. New accounts get this backup.env, existing accounts keep their own.", "success")
	}
	http.Redirect(w, r, "/backups/user?tab=configuration", http.StatusSeeOther)
}

// backupExcludeFile is the marker `opencli docker-backup` checks to skip a user
const backupExcludeFile = "backup.off"

// context names end up in a path, so only plain names are allowed
var backupContextRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)

type backupExcludeRow struct {
	Username string
	Context  string
	Excluded bool
}

// backupsListExclusions lists active users with their context and whether backup.off exists
func backupsListExclusions(db *sql.DB) ([]backupExcludeRow, error) {
	if db == nil {
		return nil, fmt.Errorf("database unavailable")
	}
	rows, err := db.Query(`SELECT username, server FROM users ORDER BY username`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []backupExcludeRow
	for rows.Next() {
		var username string
		var server sql.NullString
		if err := rows.Scan(&username, &server); err != nil {
			return nil, err
		}
		// suspended users are never backed up anyway
		if strings.HasPrefix(username, "SUSPENDED_") {
			continue
		}
		ctx := server.String
		if ctx == "" {
			ctx = username
		}
		if !backupContextRe.MatchString(ctx) {
			continue
		}
		_, statErr := os.Stat(filepath.Join(UserHomeBase, ctx, backupExcludeFile))
		out = append(out, backupExcludeRow{Username: username, Context: ctx, Excluded: statErr == nil})
	}
	return out, rows.Err()
}

// backupsApplyExclusions creates/removes backup.off so exactly the given users are excluded, returns how many changed
func backupsApplyExclusions(db *sql.DB, exclude map[string]bool) (int, error) {
	rows, err := backupsListExclusions(db)
	if err != nil {
		return 0, err
	}
	changed := 0
	for _, row := range rows {
		want := exclude[row.Username]
		if want == row.Excluded {
			continue
		}
		home := filepath.Join(UserHomeBase, row.Context)
		if fi, err := os.Stat(home); err != nil || !fi.IsDir() {
			return changed, fmt.Errorf("home directory %s not found", home)
		}
		marker := filepath.Join(home, backupExcludeFile)
		if want {
			err = safefile.Write(marker, []byte("excluded from opencli docker-backup via OpenAdmin\n"), 0644)
		} else {
			err = os.Remove(marker)
		}
		if err != nil {
			return changed, err
		}
		changed++
	}
	return changed, nil
}

// ServeUserBackupsExclusions handles POST /backups/user/exclusions: checked users get backup.off, unchecked lose it.
func (b *Backups) ServeUserBackupsExclusions(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	exclude := map[string]bool{}
	for _, u := range r.PostForm["exclude"] {
		exclude[u] = true
	}

	changed, err := backupsApplyExclusions(b.MySQL, exclude)
	if err != nil {
		auth.AddFlash(w, r, b.Sessions, "Failed to update excluded accounts: "+err.Error(), "error")
	} else {
		auth.AddFlash(w, r, b.Sessions, fmt.Sprintf("Saved. %d account(s) updated.", changed), "success")
	}
	http.Redirect(w, r, "/backups/user?tab=exclusions", http.StatusSeeOther)
}

// separate from pendingBackupAction so a user backup Run Now and a system run/restore don't overwrite each other's status
var (
	pendingUserBackupActionMu sync.Mutex
	pendingUserBackupAction   *backupActionResult
)

// runs opencli docker-backup in the background for every active user, poll ServeUserBackupsActionStatus, refused in User Configured mode since there's no central config to use
func (b *Backups) ServeUserBackupsRun(w http.ResponseWriter, r *http.Request) {
	if backupsUserSchedule() == backupScheduleChoices["disabled"] {
		writeJSONError(w, http.StatusBadRequest, "Backups are Disabled (User Configured mode) -- switch to Daily/Weekly/Monthly under Settings to run a central backup.")
		return
	}

	result := &backupActionResult{}
	pendingUserBackupActionMu.Lock()
	pendingUserBackupAction = result
	pendingUserBackupActionMu.Unlock()

	go func() {
		cmd := exec.Command("opencli", "docker-backup")
		out, err := cmd.CombinedOutput()

		pendingUserBackupActionMu.Lock()
		result.Done = true
		if err != nil {
			result.Success = false
			result.Message = "Backup failed: " + backupsLastLogLine(string(out))
		} else {
			result.Success = true
			result.Message = "User backups completed."
		}
		pendingUserBackupActionMu.Unlock()
	}()

	writeJSON(w, map[string]bool{"scheduled": true})
}

// backupsUserRunning also sees runs started by cron or in a terminal
func backupsUserRunning() bool {
	return exec.Command("pgrep", "-f", "opencli docker-backup").Run() == nil
}

// ServeUserBackupsActionStatus handles GET /backups/user/action-status.
func (b *Backups) ServeUserBackupsActionStatus(w http.ResponseWriter, r *http.Request) {
	pendingUserBackupActionMu.Lock()
	defer pendingUserBackupActionMu.Unlock()
	if pendingUserBackupAction == nil {
		writeJSON(w, backupActionResult{Done: true, Success: false, Message: "No run has happened yet."})
		return
	}
	writeJSON(w, *pendingUserBackupAction)
}

// POST here is only the settings form, run/restore are separate async endpoints since they take a while
func (b *Backups) ServeSystemBackups(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		r.ParseForm()
		destination := strings.TrimSpace(r.PostFormValue("destination"))
		if destination == "" {
			destination = defaultBackupDestination
		}
		retentionDays := strings.TrimSpace(r.PostFormValue("retention_days"))
		if retentionDays == "" {
			retentionDays = "-1"
		}

		data := config.Load(BackupsConfigPath)
		data.Set("BACKUP", "destination", destination)
		data.Set("BACKUP", "retention_days", retentionDays)
		if err := config.Save(BackupsConfigPath, data); err != nil {
			auth.AddFlash(w, r, b.Sessions, "Failed to save backup settings: "+err.Error(), "error")
		} else {
			auth.AddFlash(w, r, b.Sessions, "Backup settings saved.", "success")
		}
		http.Redirect(w, r, "/backups/system?tab=settings", http.StatusSeeOther)
		return
	}

	data := config.Load(BackupsConfigPath)
	destination := data.Get("BACKUP", "destination", defaultBackupDestination)
	retentionDays := data.Get("BACKUP", "retention_days", "-1")

	archives := backupsListArchives(destination)
	sortCol, sortDirection := readSort(r, backupArchiveSortKeys)
	sortBackupArchives(archives, sortCol, sortDirection)
	runs := backupsListRuns()
	runsSortCol, runsSortDirection := readSortParam(r, "runs_sort", "runs_direction", backupRunSortKeys)
	sortBackupRuns(runs, runsSortCol, runsSortDirection)

	_ = webtemplates.Render(w, "backups_system.html", mergeChromeViews(map[string]interface{}{
		"Destination":       destination,
		"RetentionDays":     retentionDays,
		"Runs":              runs,
		"Archives":          archives,
		"SortCol":           sortCol,
		"SortDirection":     sortDirection,
		"RunsTab":           url.Values{"tab": {"runs"}},
		"RunsSortCol":       runsSortCol,
		"RunsSortDirection": runsSortDirection,
		"CSRFToken":         csrf.Token(r),
		"Flashes":           auth.PopFlashes(w, r, b.Sessions),
		"BulkActions":       SystemBackupsBulkActions(),
	}, r, "System backups", "/backups/system"))
}

// one shared pointer instead of a map like podman.go uses, only one backup or restore runs at a time
type backupActionResult struct {
	Done    bool   `json:"done"`
	Success bool   `json:"success"`
	Message string `json:"message"`
}

var (
	pendingBackupActionMu sync.Mutex
	pendingBackupAction   *backupActionResult
)

// swapped in tests so opencli never runs
var backupRunOpencli = func(args ...string) (string, error) {
	cmd := exec.Command("opencli", append([]string{"backup"}, args...)...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// runs opencli backup in the background, usually seconds, poll ServeSystemBackupsActionStatus like the image pull/delete
func (b *Backups) ServeSystemBackupsRun(w http.ResponseWriter, r *http.Request) {
	data := config.Load(BackupsConfigPath)
	if data.Get("BACKUP", "destination", "") == "" {
		data.Set("BACKUP", "destination", defaultBackupDestination)
		if err := config.Save(BackupsConfigPath, data); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "Failed to set default backup destination: "+err.Error())
			return
		}
	}

	result := &backupActionResult{}
	pendingBackupActionMu.Lock()
	pendingBackupAction = result
	pendingBackupActionMu.Unlock()

	go func() {
		out, err := backupRunOpencli()

		pendingBackupActionMu.Lock()
		result.Done = true
		if err != nil {
			result.Success = false
			result.Message = "Backup failed: " + backupsLastLogLine(out)
		} else {
			result.Success = true
			result.Message = "Backup completed successfully."
		}
		pendingBackupActionMu.Unlock()
	}()

	writeJSON(w, map[string]bool{"scheduled": true})
}

// ServeSystemBackupsRestore handles POST /backups/system/restore/{filename...}.
func (b *Backups) ServeSystemBackupsRestore(w http.ResponseWriter, r *http.Request) {
	filename := r.PathValue("filename")
	if filename == "" {
		writeJSONError(w, http.StatusBadRequest, "filename is required")
		return
	}

	result := &backupActionResult{}
	pendingBackupActionMu.Lock()
	pendingBackupAction = result
	pendingBackupActionMu.Unlock()

	go func() {
		out, err := backupRunOpencli("--restore", filename)

		pendingBackupActionMu.Lock()
		result.Done = true
		if err != nil {
			result.Success = false
			result.Message = "Restore failed: " + backupsLastLogLine(out)
		} else {
			result.Success = true
			result.Message = "Restored " + filename + ". Affected services may need a restart to pick up the restored config."
		}
		pendingBackupActionMu.Unlock()
	}()

	writeJSON(w, map[string]bool{"scheduled": true})
}

// delete is a plain file remove, no opencli, so it answers right away
func (b *Backups) ServeSystemBackupsDelete(w http.ResponseWriter, r *http.Request) {
	filename := filepath.Base(r.PathValue("filename"))
	if filename == "" || filename == "." || filename == "/" {
		writeJSONError(w, http.StatusBadRequest, "filename is required")
		return
	}
	if !strings.HasSuffix(filename, ".tar.gz") {
		writeJSONError(w, http.StatusBadRequest, "Refusing to delete a file that isn't a backup archive.")
		return
	}

	destination := config.Load(BackupsConfigPath).Get("BACKUP", "destination", defaultBackupDestination)

	path := filepath.Join(destination, filename)
	var sizeBytes int64
	if info, err := os.Stat(path); err == nil {
		sizeBytes = info.Size()
	}

	if err := os.Remove(path); err != nil {
		backupsRecordRun("delete", "failed", filename, sizeBytes, err.Error())
		writeJSON(w, map[string]interface{}{"success": false, "message": "Failed to delete " + filename + ": " + err.Error()})
		return
	}
	backupsRecordRun("delete", "success", filename, sizeBytes, "deleted")
	writeJSON(w, map[string]interface{}{"success": true, "message": "Deleted " + filename + "."})
}

// backupsRecordRun writes a run line like opencli backup's record_run, so deletes from here show up in the Runs tab too
func backupsRecordRun(action, status, archive string, sizeBytes int64, detail string) {
	run := backupRun{
		Timestamp: time.Now().Format("2006-01-02T15:04:05-0700"),
		Action:    action,
		Status:    status,
		Archive:   archive,
		SizeBytes: sizeBytes,
		Duration:  0,
		Detail:    detail,
	}
	line, err := json.Marshal(run)
	if err != nil {
		return
	}

	if dir := filepath.Dir(BackupsRunsPath); dir != "" {
		_ = os.MkdirAll(dir, 0755)
	}
	f, err := os.OpenFile(BackupsRunsPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	f.Write(append(line, '\n'))
}

// ServeSystemBackupsActionStatus handles GET /backups/system/action-status.
func (b *Backups) ServeSystemBackupsActionStatus(w http.ResponseWriter, r *http.Request) {
	pendingBackupActionMu.Lock()
	defer pendingBackupActionMu.Unlock()
	if pendingBackupAction == nil {
		writeJSON(w, backupActionResult{Done: true, Success: false, Message: "No backup/restore action has run yet."})
		return
	}
	writeJSON(w, *pendingBackupAction)
}

// backupsLastLogLine is the last non-empty line of the output, usually the [✘] error, the whole output if it's short
func backupsLastLogLine(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if line != "" {
			return line
		}
	}
	if len(out) > 0 && len(out) < 200 {
		return out
	}
	return "see /var/log/openpanel/admin/system-backup.log for details"
}
