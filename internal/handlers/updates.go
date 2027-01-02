package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/config"
	"openadmin/internal/podman"
	"openadmin/internal/safefile"
	"openadmin/internal/webtemplates"
)

// Updates bundles the /settings/updates*, /api/docker-tags handlers.
type Updates struct {
	Sessions *auth.Manager
	// computed once at startup in main.go
	PanelVersion string
}

// updates settings paths
var (
	UpdatesConfigFilePath = "/etc/openpanel/openpanel/conf/openpanel.config"
	UpdatesEnvPath        = "/root/.env"
	UpdatesLogDir         = "/var/log/openpanel/updates/"
	// live output of the last "update now" run, tailed by the settings page
	UpdateNowLogPath = "/tmp/openpanel_update_now.log"
	UpdateNowPIDFile = "/tmp/openpanel_update_now.pid"
)

var updatesPreferenceMap = map[string]map[string]string{
	"minor_and_major": {"autoupdate": "on", "autopatch": "on"},
	"minor_only":      {"autoupdate": "off", "autopatch": "on"},
	"major_only":      {"autoupdate": "on", "autopatch": "off"},
	"none":            {"autoupdate": "off", "autopatch": "off"},
}

var dockerTagVersionRe = regexp.MustCompile(`^(\d{1,3}|\d{1,2}(\.\d{1,2}){1,2})$`)

// swapped in tests so there's no network or real binaries
var updatesFetchTagsRun = func() ([]string, error) {
	return fetchTagNames("https://hub.docker.com/v2/repositories/openpanel/openpanel/tags?page_size=100")
}

// releases don't come every minute, so the updates page and security center share one Docker Hub lookup for 10 minutes
var dockerHubTagsCache = ttlCache[tagNamesResult]{ttl: 10 * time.Minute}

type tagNamesResult struct {
	tags []string
	err  error
}

var updatesDockerHubTagsRun = func() ([]string, error) {
	res := dockerHubTagsCache.get(func() tagNamesResult {
		tags, err := fetchTagNames("https://hub.docker.com/v2/repositories/openpanel/openpanel/tags")
		return tagNamesResult{tags, err}
	})
	return res.tags, res.err
}

// plain http.Get never gives up, so a hung GitHub or Docker Hub kept the page loading until the write timeout
var outboundHTTP = &http.Client{Timeout: 15 * time.Second}

func fetchTagNames(url string) ([]string, error) {
	resp, err := outboundHTTP.Get(url)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	var parsed struct {
		Results []struct {
			Name string `json:"name"`
		} `json:"results"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, err
	}
	names := make([]string, 0, len(parsed.Results))
	for _, t := range parsed.Results {
		names = append(names, t.Name)
	}
	return names, nil
}

var updatesFallbackVersionRun = func() (string, error) {
	// usage-api.openpanel.org is gone, it 404s
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get("https://api.openpanel.com/v2/statistics/?field=latest_version")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("unexpected status %d", resp.StatusCode)
	}
	var parsed struct {
		LatestVersion string `json:"latest_version"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return "", err
	}
	return parsed.LatestVersion, nil
}

var updatesPullImageRun = func(version string) error {
	cmd, err := podman.Command("default", "pull", "openpanel/openpanel:"+version)
	if err != nil {
		return err
	}
	cmd.Dir = "/root"
	return cmd.Run()
}

var updatesComposeUpRun = func() error {
	cmd, err := podman.ComposeCommand("default", "up", "-d", "openpanel")
	if err != nil {
		return err
	}
	cmd.Dir = "/root"
	return cmd.Run()
}

var updatesUpdateNowRun = func() error {
	// --no-restart keeps the OpenPanel container up, the time limit is only for when opencli itself hangs
	pid, err := startDetached("openpanel-update", UpdateNowLogPath, []string{"timeout", "6h", "opencli", "update", "--force", "--no-restart"})
	if err != nil {
		return err
	}
	return os.WriteFile(UpdateNowPIDFile, []byte(strconv.Itoa(pid)), 0644)
}

// updateNowRunning is true while the last started update process is still alive
func updateNowRunning() bool {
	raw, err := os.ReadFile(UpdateNowPIDFile)
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	return err == nil && processAlive(pid)
}

// plain string sort descending, only for the dropdown, getLatestVersion sorts numerically on purpose
func fetchDockerTags() ([]string, error) {
	names, err := updatesFetchTagsRun()
	if err != nil {
		return nil, err
	}
	filtered := make([]string, 0, len(names))
	for _, n := range names {
		if n != "latest" {
			filtered = append(filtered, n)
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(filtered)))
	return filtered, nil
}

func isVersionLikeTag(name string) bool {
	if name == "latest" || name == "" {
		return false
	}
	stripped := strings.ReplaceAll(name, ".", "")
	if stripped == "" {
		return false
	}
	for _, r := range stripped {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func compareVersionTags(a, b string) int {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x - y
		}
	}
	return 0
}

// minSafeVersion is the oldest release with the security fixes, anything below it is flagged as an error
const minSafeVersion = "2.0.22"

// versionNotice is the box on /settings/updates, Level "error" or "warning", empty when nothing needs saying
type versionNotice struct {
	Level, Title, Text, Changelog string
}

func updateVersionNotice(installed, latest string) versionNotice {
	if installed == "" || installed == "0.0.0" {
		return versionNotice{}
	}
	if compareVersionTags(installed, minSafeVersion) < 0 {
		return versionNotice{Level: "error", Changelog: minSafeVersion,
			Title: "OpenPanel " + installed + " is older than " + minSafeVersion + ", the minimum supported version",
			Text:  minSafeVersion + " brings a lot of security improvements, update as soon as you can."}
	}
	if latest == "" || latest == "0.0.0" || compareVersionTags(latest, installed) <= 0 {
		return versionNotice{}
	}
	part := func(v string, i int) int {
		p := strings.Split(v, ".")
		if i >= len(p) {
			return 0
		}
		n, _ := strconv.Atoi(p[i])
		return n
	}
	switch {
	case part(latest, 0) != part(installed, 0):
		return versionNotice{Level: "error", Changelog: latest,
			Title: "OpenPanel " + installed + " is a major version behind " + latest,
			Text:  "Older major versions stop getting fixes, plan the update."}
	case part(latest, 1) != part(installed, 1):
		return versionNotice{Level: "warning", Changelog: latest,
			Title: "OpenPanel " + installed + " is behind " + latest,
			Text:  "A newer minor version is out with fixes and new features."}
	}
	return versionNotice{}
}

// ClusterLatestVersion lets the servers table offer an update when one exists
func ClusterLatestVersion() string { return getLatestVersion() }

// Docker Hub first with numeric tag sort, then the usage API, then 0.0.0
func getLatestVersion() string {
	if tags, err := updatesDockerHubTagsRun(); err == nil {
		versions := make([]string, 0, len(tags))
		for _, t := range tags {
			if isVersionLikeTag(t) {
				versions = append(versions, t)
			}
		}
		if len(versions) > 0 {
			sort.Slice(versions, func(i, j int) bool { return compareVersionTags(versions[i], versions[j]) < 0 })
			return versions[len(versions)-1]
		}
	}

	if v, err := updatesFallbackVersionRun(); err == nil {
		return v
	}
	return "0.0.0"
}

type updateLogEntry struct {
	File                   string `json:"file"`
	LogDir                 string `json:"log_dir"`
	Timestamp              int64  `json:"timestamp"`
	HumanReadableTimestamp string `json:"human_readable_timestamp"`
}

// update log files, times cut to whole seconds which is fine for sorting and display
func getOpUpdateLogs() []updateLogEntry { return updateLogsIn(UpdatesLogDir) }

func updateLogsIn(dir string) []updateLogEntry {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	logs := make([]updateLogEntry, 0, len(entries))
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		logs = append(logs, updateLogEntry{
			File:                   e.Name(),
			LogDir:                 dir,
			Timestamp:              info.ModTime().Unix(),
			HumanReadableTimestamp: info.ModTime().Format("2006-01-02 15:04:05"),
		})
	}
	sort.Slice(logs, func(i, j int) bool {
		if logs[i].Timestamp != logs[j].Timestamp {
			return logs[i].Timestamp > logs[j].Timestamp
		}
		return compareVersionTags(strings.TrimSuffix(logs[i].File, ".log"), strings.TrimSuffix(logs[j].File, ".log")) > 0
	})
	return logs
}

// updatePreferenceFor maps the two config flags back to the select's value, falling back to its first option like the browser does
func updatePreferenceFor(autoupdate, autopatch string) string {
	for pref, flags := range updatesPreferenceMap {
		if flags["autoupdate"] == autoupdate && flags["autopatch"] == autopatch {
			return pref
		}
	}
	return "minor_only"
}

// daysSinceLastUpdate is -1 when there are no update logs to go by
func daysSinceLastUpdate(logs []updateLogEntry, now time.Time) int {
	if len(logs) == 0 {
		return -1
	}
	return int(now.Sub(time.Unix(logs[0].Timestamp, 0)).Hours() / 24)
}

// ServeDockerTags handles GET/POST /api/docker-tags.
func (u *Updates) ServeDockerTags(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		tags, err := fetchDockerTags()
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, tags)

	case http.MethodPost:
		u.handleDockerTagsPost(w, r)
	}
}

func (u *Updates) handleDockerTagsPost(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	var version string
	if len(r.PostForm) > 0 {
		version = r.PostFormValue("version")
	} else {
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		version = body["version"]
	}

	fail := func(message string) {
		auth.AddFlash(w, r, u.Sessions, message, "error")
		http.Redirect(w, r, "/settings/updates", http.StatusSeeOther)
	}

	if version == "" {
		fail("Version not provided")
		return
	}
	if !dockerTagVersionRe.MatchString(version) {
		fail("Invalid version format provided. Use NNN or N.N or N.N.N")
		return
	}

	if msg := rollbackPanel(version); msg != "" {
		fail(msg)
		return
	}

	_ = auth.AddFlash(w, r, u.Sessions, fmt.Sprintf("Downgraded to version %s successfully.", version), "success")
	http.Redirect(w, r, "/settings/updates", http.StatusSeeOther)
}

// rollbackPanel returns the message for the admin, empty when it worked, and pulls first so a failed download leaves .env on the version that runs
func rollbackPanel(version string) string {
	if err := updatesPullImageRun(version); err != nil {
		return "Command failed: " + err.Error()
	}
	oldEnv, readErr := os.ReadFile(UpdatesEnvPath)
	if readErr != nil && !os.IsNotExist(readErr) {
		return readErr.Error()
	}
	if err := writeEnvVersion(version); err != nil {
		return err.Error()
	}
	if err := updatesComposeUpRun(); err != nil {
		if readErr != nil {
			_ = os.Remove(UpdatesEnvPath)
		} else if restoreErr := safefile.Write(UpdatesEnvPath, oldEnv, 0644); restoreErr != nil {
			return fmt.Sprintf("Command failed: %v, and the previous version could not be restored in %s: %v", err, UpdatesEnvPath, restoreErr)
		} else {
			// compose may have already removed the old container
			_ = updatesComposeUpRun()
		}
		return "Command failed: " + err.Error()
	}
	// otherwise the nightly opencli update installs the newer version again, no config file already counts as off
	if err := saveUpdatePreference("none"); err != nil && !os.IsNotExist(err) {
		return fmt.Sprintf("Downgraded to version %s, but automatic updates could not be turned off: %v", version, err)
	}
	return ""
}

// saveUpdatePreference writes the two flags of a preference from updatesPreferenceMap
func saveUpdatePreference(preference string) error {
	raw, err := os.ReadFile(UpdatesConfigFilePath)
	if err != nil {
		return err
	}
	content := string(raw)
	for key, value := range updatesPreferenceMap[preference] {
		content = strings.ReplaceAll(content, key+"=on", key+"="+value)
		content = strings.ReplaceAll(content, key+"=off", key+"="+value)
	}
	return safefile.Write(UpdatesConfigFilePath, []byte(content), 0644)
}

// currentPanelVersion re-reads .env since updates run with --no-restart and the startup value goes stale
func (u *Updates) currentPanelVersion() string {
	raw, err := os.ReadFile(UpdatesEnvPath)
	if err != nil {
		return u.PanelVersion
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "VERSION="); ok {
			if v = strings.Trim(v, `"' `); v != "" {
				return v
			}
		}
	}
	return u.PanelVersion
}

// writeEnvVersion replaces VERSION=, appends it, or creates the file
func writeEnvVersion(version string) error {
	raw, err := os.ReadFile(UpdatesEnvPath)
	if err != nil {
		if os.IsNotExist(err) {
			return safefile.Write(UpdatesEnvPath, []byte(`VERSION="`+version+"\"\n"), 0644)
		}
		return err
	}

	lines := strings.SplitAfter(string(raw), "\n")
	if n := len(lines); n > 0 && lines[n-1] == "" {
		lines = lines[:n-1]
	}
	updated := false
	for i, line := range lines {
		if strings.HasPrefix(line, "VERSION=") {
			lines[i] = `VERSION="` + version + "\"\n"
			updated = true
		}
	}
	if !updated {
		lines = append(lines, `VERSION="`+version+"\"\n")
	}
	return safefile.Write(UpdatesEnvPath, []byte(strings.Join(lines, "")), 0644)
}

// ServeUpdateNow handles POST /settings/updates/update_now.
func (u *Updates) ServeUpdateNow(w http.ResponseWriter, r *http.Request) {
	// the settings page calls this via fetch and tails the output instead of reloading
	if strings.Contains(r.Header.Get("Accept"), "application/json") {
		if updateNowRunning() {
			writeJSONStatus(w, http.StatusConflict, map[string]interface{}{"success": false, "error": "An update is already running."})
			return
		}
		if err := updatesUpdateNowRun(); err != nil {
			writeJSONStatus(w, http.StatusInternalServerError, map[string]interface{}{"success": false, "error": "Failed to start the update process. Details: " + err.Error()})
			return
		}
		writeJSON(w, map[string]interface{}{"success": true})
		return
	}
	if err := updatesUpdateNowRun(); err != nil {
		auth.AddFlash(w, r, u.Sessions, "Error: Failed to start the update process. Details: "+err.Error(), "error")
	} else {
		auth.AddFlash(w, r, u.Sessions, "Update process started successfully. You can keep working in OpenAdmin. OpenPanel users can keep working too.", "info")
	}
	http.Redirect(w, r, "/settings/updates", http.StatusSeeOther)
}

// ServeUpdateNowStatus handles GET /settings/updates/update_now/status.
func (u *Updates) ServeUpdateNowStatus(w http.ResponseWriter, r *http.Request) {
	output := ""
	if raw, err := os.ReadFile(UpdateNowLogPath); err == nil {
		output = string(raw)
	}
	status := "idle"
	if updateNowRunning() {
		status = "running"
	} else if _, err := os.Stat(UpdateNowPIDFile); err == nil {
		status = "finished"
	}
	writeJSON(w, map[string]string{"status": status, "output": output})
}

// ServeUpdates handles GET/POST /settings/updates.
func (u *Updates) ServeUpdates(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		r.ParseForm()
		preference := r.PostFormValue("preference")

		// unknown or missing preference isn't in the map, report it instead of panicking later
		_, ok := updatesPreferenceMap[preference]
		if !ok {
			auth.AddFlash(w, r, u.Sessions, "Invalid update preference selected.", "error")
		} else {
			if err := saveUpdatePreference(preference); err != nil {
				http.Error(w, "Internal Server Error", http.StatusInternalServerError)
				return
			}

			auth.AddFlash(w, r, u.Sessions, "Update preferences saved successfully.", "success")
		}
	}

	// read fresh so a just saved preference shows right away
	configData := config.Load(UpdatesConfigFilePath)
	latestVersion := getLatestVersion()
	panelVersion := u.currentPanelVersion()
	updateLogs := getOpUpdateLogs()
	autoupdate := configData.Get("PANEL", "autoupdate", "")
	autopatch := configData.Get("PANEL", "autopatch", "")

	webtemplates.Render(w, "settings_updates.html", mergeChrome(map[string]interface{}{
		"PanelVersion": panelVersion,
		// separate key since mergeChrome overwrites PanelVersion with the startup value
		"InstalledVersion": panelVersion,
		"LatestVersion":    latestVersion,
		"Autoupdate":       autoupdate,
		"Autopatch":        autopatch,
		"UpdatePreference": updatePreferenceFor(autoupdate, autopatch),
		"LastUpdateDays":   daysSinceLastUpdate(updateLogs, time.Now()),
		"History":          updateHistory(updateLogs, time.Now()),
		// numeric compare like getLatestVersion, as strings 9.0 > 10.0 and the Update Now button would be wrong
		"ShowUpdateNow": compareVersionTags(latestVersion, panelVersion) > 0,
		"Fleet":         fleetUpdateFor(r),
		"VersionNotice": updateVersionNotice(panelVersion, latestVersion),
		"CSRFToken":     csrf.Token(r),
		"Flashes":       auth.PopFlashes(w, r, u.Sessions),
	}, r, "Update settings"))
}
