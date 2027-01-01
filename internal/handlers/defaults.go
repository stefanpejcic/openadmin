package handlers

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	htmltemplate "html/template"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/extdata"
	"openadmin/internal/podman"
	"openadmin/internal/safefile"
	"openadmin/internal/webtemplates"
)

// Defaults bundles the /settings/defaults* handlers.
type Defaults struct {
	MySQL    *sql.DB
	Sessions *auth.Manager
}

// paths for the defaults editor, env and compose are also used by getAvailableServices
var (
	DefaultsEnvPath               = "/etc/openpanel/docker/compose/2.0/.env"
	DefaultsComposeFilePath       = "/etc/openpanel/docker/compose/2.0/docker-compose.yml"
	DefaultsAutostartServicesPath = "/etc/openpanel/docker/compose/2.0/autostart.services"
	DefaultsRemoteComposeURL      = "https://raw.githubusercontent.com/stefanpejcic/openpanel-configuration/refs/heads/main/docker/compose/2.0/docker-compose.yml"
	DefaultsRemoteEnvURL          = "https://raw.githubusercontent.com/stefanpejcic/openpanel-configuration/refs/heads/main/docker/compose/2.0/.env"
	DefaultsRemoteAutostartURL    = "https://raw.githubusercontent.com/stefanpejcic/openpanel-configuration/refs/heads/main/docker/compose/2.0/autostart.services"
	DefaultsTmpDir                = "/tmp/user_defaults"
)

var defaultsExcludeKeys = map[string]bool{
	"USERNAME": true, "USER_ID": true, "CONTEXT": true, "TOTAL_CPU": true, "TOTAL_RAM": true,
	"PIDS": true, "PGADMIN_MAIL": true, "OS": true, "HOSTNAME": true, "OS_CPU": true,
	"OS_RAM": true, "OS_PIDS": true, "BUSYBOX_RAM": true, "BUSYBOX_CPU": true,
}

func defaultsEnvKeyExcluded(key string) bool {
	if defaultsExcludeKeys[key] {
		return true
	}
	if strings.HasSuffix(key, "_PORT") && key != "PROXY_HTTP_PORT" {
		return true
	}
	// MYSQL_PUBLISH and POSTGRES_PUBLISH are empty until a user turns remote access on, as required fields they blocked saving
	if strings.HasSuffix(key, "_PUBLISH") {
		return true
	}
	return strings.HasSuffix(key, "_PW") || strings.HasSuffix(key, "_PASSWORD") || strings.HasSuffix(key, "_USER")
}

var phpFPMKeyRe = regexp.MustCompile(`^PHP_FPM_(\d+)_(\d+)_(.+)$`)

// readDefaultsEnvGroups parses the env into groups, DEFAULTS mixes strings and the VARNISH bool so it's interface{}, nil if there's no file
func readDefaultsEnvGroups() map[string]map[string]interface{} {
	raw, err := os.ReadFile(DefaultsEnvPath)
	if err != nil {
		return nil
	}

	grouped := map[string]map[string]interface{}{"DEFAULTS": {}}

	for _, rawLine := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || !strings.Contains(trimmed, "=") {
			continue
		}

		key, value, _ := strings.Cut(trimmed, "=")
		key = strings.TrimSpace(key)
		value = strings.Trim(strings.TrimSpace(value), `"`)
		value = strings.Trim(value, `'`)

		if defaultsEnvKeyExcluded(key) {
			continue
		}

		if strings.Contains(rawLine, "PROXY_HTTP_PORT") && strings.HasPrefix(strings.TrimSpace(rawLine), "#") {
			grouped["DEFAULTS"]["VARNISH"] = false
			continue
		} else if key == "PROXY_HTTP_PORT" {
			grouped["DEFAULTS"]["VARNISH"] = true
			continue
		}

		switch key {
		case "WEB_SERVER":
			grouped["DEFAULTS"]["WEB_SERVER"] = value
			continue
		case "DEFAULT_PHP_VERSION":
			grouped["DEFAULTS"]["PHP_VERSION"] = value
			continue
		case "MYSQL_TYPE":
			grouped["DEFAULTS"]["MYSQL_TYPE"] = value
			continue
		}

		if m := phpFPMKeyRe.FindStringSubmatch(key); m != nil {
			version := m[1] + "." + m[2]
			subkey := m[3]
			if grouped["PHP_FPM"] == nil {
				grouped["PHP_FPM"] = map[string]interface{}{}
			}
			sub, _ := grouped["PHP_FPM"][version].(map[string]interface{})
			if sub == nil {
				sub = map[string]interface{}{}
			}
			sub[subkey] = value
			grouped["PHP_FPM"][version] = sub
			continue
		}

		prefix, suffix := key, ""
		if idx := strings.Index(key, "_"); idx != -1 {
			prefix, suffix = key[:idx], key[idx+1:]
		}
		if grouped[prefix] == nil {
			grouped[prefix] = map[string]interface{}{}
		}
		grouped[prefix][suffix] = value
	}

	return grouped
}

// --- PHP version watch (api.openpanel.com) ---

type phpVersionStatus struct {
	StatusLabel          string `json:"statusLabel"`
	IsEOLVersion         bool   `json:"isEOLVersion"`
	IsSecureVersion      bool   `json:"isSecureVersion"`
	IsLatestVersion      bool   `json:"isLatestVersion"`
	IsFutureVersion      bool   `json:"isFutureVersion"`
	IsNextVersion        bool   `json:"isNextVersion"`
	ReleaseDate          string `json:"releaseDate"`
	ActiveSupportEndDate string `json:"activeSupportEndDate"`
	EOLDate              string `json:"eolDate"`
}

// swapped in tests, only a timeout falls back to an empty map, other errors go up and become a 500 on purpose
var defaultsPHPWatchRun = func() (map[string]phpVersionStatus, error) {
	body, err := extdata.Get(context.Background(), "https://api.openpanel.com/php-versions/", 3*time.Second)
	if err != nil {
		if netErr, ok := err.(interface{ Timeout() bool }); ok && !netErr.Timeout() {
			return nil, err
		}
		return map[string]phpVersionStatus{}, nil
	}

	var parsed struct {
		Data map[string]struct {
			Name                 string `json:"name"`
			StatusLabel          string `json:"statusLabel"`
			IsEOLVersion         bool   `json:"isEOLVersion"`
			IsSecureVersion      bool   `json:"isSecureVersion"`
			IsLatestVersion      bool   `json:"isLatestVersion"`
			IsFutureVersion      bool   `json:"isFutureVersion"`
			IsNextVersion        bool   `json:"isNextVersion"`
			ReleaseDate          string `json:"releaseDate"`
			ActiveSupportEndDate string `json:"activeSupportEndDate"`
			EOLDate              string `json:"eolDate"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		return nil, err
	}

	out := make(map[string]phpVersionStatus, len(parsed.Data))
	for _, v := range parsed.Data {
		out[v.Name] = phpVersionStatus{
			StatusLabel: v.StatusLabel, IsEOLVersion: v.IsEOLVersion, IsSecureVersion: v.IsSecureVersion,
			IsLatestVersion: v.IsLatestVersion, IsFutureVersion: v.IsFutureVersion, IsNextVersion: v.IsNextVersion,
			ReleaseDate: v.ReleaseDate, ActiveSupportEndDate: v.ActiveSupportEndDate, EOLDate: v.EOLDate,
		}
	}
	return out, nil
}

var (
	phpWatchMu       sync.Mutex
	phpWatchData     map[string]phpVersionStatus
	phpWatchErr      error
	phpWatchFetched  time.Time
	phpWatchFetching bool
)

const (
	phpWatchTTL      = 6 * time.Hour
	phpWatchRetryTTL = 5 * time.Minute
)

// phpWatchStatuses serves the cached php.watch list and refreshes it in the background once stale, only the very first call waits on the fetch
func phpWatchStatuses() (map[string]phpVersionStatus, error) {
	phpWatchMu.Lock()
	if phpWatchFetched.IsZero() {
		phpWatchMu.Unlock()
		return refreshPHPWatch()
	}
	ttl := phpWatchTTL
	if phpWatchErr != nil || len(phpWatchData) == 0 {
		ttl = phpWatchRetryTTL
	}
	if time.Since(phpWatchFetched) > ttl && !phpWatchFetching {
		phpWatchFetching = true
		go refreshPHPWatch()
	}
	data, err := phpWatchData, phpWatchErr
	phpWatchMu.Unlock()
	return data, err
}

// refreshPHPWatch keeps the last good list when a refetch fails
func refreshPHPWatch() (map[string]phpVersionStatus, error) {
	data, err := defaultsPHPWatchRun()
	phpWatchMu.Lock()
	defer phpWatchMu.Unlock()
	phpWatchFetching = false
	phpWatchFetched = time.Now()
	if (err != nil || len(data) == 0) && len(phpWatchData) > 0 {
		return phpWatchData, nil
	}
	phpWatchData, phpWatchErr = data, err
	return data, err
}

// resetPHPWatchCache is for tests that swap defaultsPHPWatchRun
func resetPHPWatchCache() {
	phpWatchMu.Lock()
	defer phpWatchMu.Unlock()
	phpWatchData, phpWatchErr, phpWatchFetched, phpWatchFetching = nil, nil, time.Time{}, false
}

// WarmPHPWatch fetches the php.watch list at startup so no page waits on it
func WarmPHPWatch() { go phpWatchStatuses() }

// --- normalize_ram ---

var (
	defaultsNumericRe     = regexp.MustCompile(`^\d+(\.\d+)?$`)
	defaultsRAMWithUnitRe = regexp.MustCompile(`(?i)^\d+(\.\d+)?[kmg]$`)
)

func normalizeRAM(value string) string {
	v := strings.TrimSpace(value)
	v = strings.Trim(v, `"`)
	v = strings.Trim(v, `'`)
	v = strings.ToUpper(v)

	if v == "" || v == "0" || v == "0.0" {
		return v
	}
	if defaultsRAMWithUnitRe.MatchString(v) {
		return v
	}
	if defaultsNumericRe.MatchString(v) {
		return v + "G"
	}
	return v
}

// --- available/active autostart services ---

var defaultsServiceLineRe = regexp.MustCompile(`^  ([a-zA-Z][a-zA-Z0-9_.-]*):`)

// empty slice not nil so JSON gives [] and not null
func getAvailableServices() []string {
	services := []string{}
	raw, err := os.ReadFile(DefaultsComposeFilePath)
	if err != nil {
		return services
	}
	inServices := false
	for _, line := range strings.Split(string(raw), "\n") {
		stripped := strings.TrimRight(line, " \t\r")
		if stripped == "services:" {
			inServices = true
			continue
		}
		if inServices {
			if stripped != "" && !strings.HasPrefix(stripped, " ") {
				break
			}
			if m := defaultsServiceLineRe.FindStringSubmatch(stripped); m != nil && m[1] != "docker-proxy" {
				services = append(services, m[1])
			}
		}
	}
	return services
}

// getActiveServices reads the currently configured autostart services list.
func getActiveServices() []string {
	active := []string{}
	raw, err := os.ReadFile(DefaultsAutostartServicesPath)
	if err != nil {
		return active
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
			active = append(active, trimmed)
		}
	}
	return active
}

// --- template view builders for settings_defaults.html ---

type defaultsFieldView struct {
	FieldName string
	Label     string
	Value     string
	Required  bool
	// smallest plan limit in use, the page warns below it, 0 means no recommendation
	MinRec     float64
	MinRecText string
}

// Whole is true for a plain whole number, only those get the plus and minus buttons
func (f defaultsFieldView) Whole() bool {
	_, err := strconv.ParseUint(f.Value, 10, 32)
	return err == nil
}

// perconaOption is only offered as a server default, new accounts then run it as their mysql service
var perconaOption = userCreateOption{Value: "percona", Label: "Percona", Description: "A drop-in MySQL replacement with extra diagnostics and tuning options.",
	Icon: `<svg aria-hidden="true" viewBox="0 0 300 300" xmlns="http://www.w3.org/2000/svg" class="size-8"><path fill="#003545" d="M108.9,139.5l63.5,110.1h-127L108.9,139.5z M178.8,82.2c10.3-4.9,21.8-6,33-3c12.3,3.3,22.6,11.2,29,22.3
        c12.6,21.8,6,49.4-14.4,63.3L178.8,82.2z M119.3,121.4l30.6-53l0,0l104.5,181.2h-61.2L119.3,121.4z M108.9,103.4L14.2,267.6h271.5
        l-50.3-87.2c29-18.9,38.4-57.6,20.9-88c-8.8-15.2-23-26.1-40-30.7c-15.7-4.2-32.2-2.5-46.6,4.8l-19.8-34.2L108.9,103.4z"></path></svg>`}

type defaultsGroupView struct {
	Name     string
	IsPHPFPM bool
	Version  string
	Status   *phpVersionStatus
	Support  phpSupport
	Rows     []defaultsFieldView
}

type phpVersionOption struct {
	Version  string
	Label    string
	Selected bool
}

// buildDefaultsFields builds rows for PHP_FPM and the other groups, keys sorted for stable output like buildLimitsView
func buildDefaultsFields(prefix string, items map[string]interface{}, isPHPFPM bool) []defaultsFieldView {
	keys := make([]string, 0, len(items))
	for k := range items {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	rows := make([]defaultsFieldView, 0, len(keys))
	for _, k := range keys {
		required := true
		if !isPHPFPM && prefix == "PGADMIN" && k == "MAIL" {
			required = false
		}
		rows = append(rows, defaultsFieldView{
			FieldName: prefix + "_" + k,
			Label:     k,
			Value:     fmt.Sprintf("%v", items[k]),
			Required:  required,
		})
	}
	return rows
}

// buildPHPFPMGroups groups PHP-FPM settings by version, newest first.
func buildPHPFPMGroups(phpFPM map[string]interface{}, phpVersionsData map[string]phpVersionStatus, ours map[string]bool) []defaultsGroupView {
	versions := make([]string, 0, len(phpFPM))
	for v := range phpFPM {
		versions = append(versions, v)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(versions)))

	groups := make([]defaultsGroupView, 0, len(versions))
	for _, v := range versions {
		items, _ := phpFPM[v].(map[string]interface{})
		prefix := "PHP_FPM_" + strings.ReplaceAll(v, ".", "_")
		var status *phpVersionStatus
		if s, ok := phpVersionsData[v]; ok {
			s := s
			status = &s
		}
		groups = append(groups, defaultsGroupView{
			Name: v, IsPHPFPM: true, Version: v, Status: status, Support: phpSupportOf(v, phpVersionsData, ours[v], time.Now()),
			Rows: buildDefaultsFields(prefix, items, true),
		})
	}
	return groups
}

// buildOtherDefaultsGroups is every group except DEFAULTS and PHP_FPM, sorted by name
func buildOtherDefaultsGroups(defaults map[string]map[string]interface{}) []defaultsGroupView {
	keys := make([]string, 0, len(defaults))
	for k := range defaults {
		if k == "DEFAULTS" || k == "PHP_FPM" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	groups := make([]defaultsGroupView, 0, len(keys))
	for _, k := range keys {
		groups = append(groups, defaultsGroupView{
			Name: k, Rows: buildDefaultsFields(k, defaults[k], false),
		})
	}
	return groups
}

// buildPHPVersionOptions builds the option labels up front, versions come from phpIniDir so a new PHP shows up once its ini exists, newest first
func buildPHPVersionOptions(current string, phpVersionsData map[string]phpVersionStatus, ours map[string]bool) []phpVersionOption {
	versionList, err := discoverPHPVersions(phpIniDir)
	if err != nil {
		versionList = nil
	}
	options := make([]phpVersionOption, 0, len(versionList))
	for i := len(versionList) - 1; i >= 0; i-- {
		v := versionList[i]
		label := v
		if s := phpSupportOf(v, phpVersionsData, ours[v], time.Now()); s.Label != "" {
			label += " (" + s.Label + ")"
		}
		selected := current == v
		if selected {
			label += " - Current Default"
		}
		options = append(options, phpVersionOption{Version: v, Label: label, Selected: selected})
	}
	return options
}

// phpSupportDates is the end of bug fixes and of security fixes per version, for the warning under the default version
func phpSupportDates(data map[string]phpVersionStatus) map[string]map[string]string {
	out := map[string]map[string]string{}
	for v, st := range data {
		if len(st.EOLDate) >= 10 {
			support := ""
			if len(st.ActiveSupportEndDate) >= 10 {
				support = st.ActiveSupportEndDate[:10]
			}
			out[v] = map[string]string{"eol": st.EOLDate[:10], "support": support}
		}
	}
	return out
}

// latestPHPOption is the installed version php.watch marks as latest, empty when that one isn't installed
func latestPHPOption(options []phpVersionOption, phpVersionsData map[string]phpVersionStatus) string {
	for _, o := range options {
		if phpVersionsData[o.Version].IsLatestVersion {
			return o.Version
		}
	}
	return ""
}

// the varnish port on a ports line, nested before an account exists and flat after since podman-compose can't do nested vars
var composePortLineRe = regexp.MustCompile(`\$\{PROXY_HTTP_PORT(:-\$\{HTTP_PORT\})?\}|\$\{HTTP_PORT\}`)

// all webservers that use the varnish port var, WEB_SERVER can change later without saving Varnish again so they all stay in sync
var defaultsComposeWebservers = []string{"openlitespeed", "litespeed", "openresty", "nginx", "apache"}

// same as OpenPanel's SwapWebserverComposePort, switches each webserver between PROXY_HTTP_PORT and HTTP_PORT
func rewriteDefaultsComposeVarnishPort(content string, varnishEnabled bool) string {
	replacement := "${HTTP_PORT}"
	if varnishEnabled {
		replacement = "${PROXY_HTTP_PORT}"
	}

	webservers := defaultsComposeWebservers
	if names, err := webserverServicesInComposeData([]byte(content)); err == nil && len(names) > 0 {
		webservers = names
	}

	lines := strings.SplitAfter(content, "\n")
	inBlock := false
	for i, line := range lines {
		trimmed := strings.TrimRight(line, " \t\r\n")
		for _, webserver := range webservers {
			if strings.HasSuffix(trimmed, "container_name: "+webserver) {
				inBlock = true
				break
			}
		}
		if inBlock && composePortLineRe.MatchString(line) {
			lines[i] = composePortLineRe.ReplaceAllLiteralString(line, replacement)
		}
		if inBlock && strings.Contains(line, "HTTPS_PORT") {
			inBlock = false
		}
	}
	return strings.Join(lines, "")
}

func dedupeSorted(items []string) []string {
	set := map[string]bool{}
	for _, i := range items {
		set[i] = true
	}
	out := make([]string, 0, len(set))
	for i := range set {
		out = append(out, i)
	}
	sort.Strings(out)
	return out
}

// --- /settings/defaults ---

// defaultsPerconaImage is the image OpenPanel switches an account's mysql service to
const defaultsPerconaImage = "percona/percona-server:8.0"

// setDefaultsComposePercona points the template's mysql service at percona (with the root user and socket paths its image needs) or back at mysql
func setDefaultsComposePercona(content string, percona bool) string {
	lines := strings.SplitAfter(content, "\n")
	// percona's image reads only /etc/my.cnf.d, templates older than 2.0.36 don't mount custom.cnf there
	const confMount, perconaConfMount = "      - ./custom.cnf:/etc/mysql/conf.d/custom.cnf", "      - ./custom.cnf:/etc/my.cnf.d/custom.cnf"
	addMount := percona && !strings.Contains(content, perconaConfMount)
	var out []string
	inMySQL := false
	for _, line := range lines {
		trimmed := strings.TrimRight(line, "\r\n")
		if len(trimmed) > 2 && trimmed[:2] == "  " && trimmed[2] != ' ' && trimmed[2] != '#' {
			inMySQL = trimmed == "  mysql:"
		} else if trimmed != "" && trimmed[0] != ' ' {
			inMySQL = false
		}
		if inMySQL {
			switch {
			case strings.HasPrefix(trimmed, "    image:"):
				if percona {
					out = append(out, "    image: "+defaultsPerconaImage+"\n", "    user: root\n",
						"    command: [\"--user=root\", \"--socket=/var/run/mysqld/mysqld.sock\", \"--pid-file=/var/run/mysqld/mysqld.pid\"]\n")
				} else {
					out = append(out, "    image: mysql:${MYSQL_VERSION:-latest}\n")
				}
				continue
			case strings.HasPrefix(trimmed, "    user:"), strings.HasPrefix(trimmed, "    command:"):
				continue
			case addMount && strings.TrimRight(trimmed, " ") == confMount:
				out = append(out, confMount+"\n", perconaConfMount+"\n")
				continue
			}
		}
		out = append(out, line)
	}
	return strings.Join(out, "")
}

// defaultsUsesPercona is true when the template's mysql service runs percona
func defaultsUsesPercona(content string) bool {
	return strings.Contains(content, "    image: "+defaultsPerconaImage)
}

func (d *Defaults) ServeDefaults(w http.ResponseWriter, r *http.Request) {
	availableServices := getAvailableServices()

	if r.Method == http.MethodPost {
		r.ParseForm()

		raw, err := os.ReadFile(DefaultsEnvPath)
		if err != nil {
			auth.AddFlash(w, r, d.Sessions, "Environment file not found.", "error")
			http.Redirect(w, r, r.URL.String(), http.StatusSeeOther)
			return
		}

		if ws := strings.TrimSpace(r.PostFormValue("WEB_SERVER")); ws != "" && !containsWebserver(availableWebservers(DefaultsComposeFilePath), ws) {
			auth.AddFlash(w, r, d.Sessions, "Webserver "+ws+" is not defined in the default docker-compose.yml template.", "error")
			http.Redirect(w, r, r.URL.String(), http.StatusSeeOther)
			return
		}

		varnishEnabled := strings.TrimSpace(r.PostFormValue("VARNISH")) == "1"

		// percona keeps MYSQL_TYPE=mysql and only swaps the mysql service image, same as OpenPanel does
		sqlChoice := strings.TrimSpace(r.PostFormValue("MYSQL_TYPE"))
		if sqlChoice == "percona" {
			r.PostForm["MYSQL_TYPE"] = []string{"mysql"}
		}

		lines := strings.SplitAfter(string(raw), "\n")
		if n := len(lines); n > 0 && lines[n-1] == "" {
			lines = lines[:n-1]
		}

		newLines := make([]string, 0, len(lines))
		for _, line := range lines {
			stripped := strings.TrimSpace(line)
			if stripped == "" || strings.HasPrefix(stripped, "#") || !strings.Contains(line, "=") {
				newLines = append(newLines, line)
				continue
			}

			key, _, _ := strings.Cut(line, "=")
			key = strings.TrimSpace(key)

			if vals, ok := r.PostForm[key]; ok {
				newValue := strings.TrimSpace(vals[0])
				if strings.HasSuffix(key, "_RAM") {
					newValue = normalizeRAM(newValue)
				}
				newValue = strings.Trim(newValue, `"`)
				newValue = strings.Trim(newValue, `'`)
				newLines = append(newLines, key+`="`+newValue+"\"\n")
			} else {
				newLines = append(newLines, line)
			}
		}

		finalLines := make([]string, 0, len(newLines))
		for _, line := range newLines {
			if strings.Contains(line, "PROXY_HTTP_PORT=") {
				uncommented := strings.TrimSpace(strings.TrimLeft(line, "#"))
				if strings.Contains(uncommented, "=") {
					if varnishEnabled {
						finalLines = append(finalLines, uncommented+"\n")
					} else {
						finalLines = append(finalLines, "#"+uncommented+"\n")
					}
				} else {
					finalLines = append(finalLines, line)
				}
			} else {
				finalLines = append(finalLines, line)
			}
		}

		if err := safefile.Write(DefaultsEnvPath, []byte(strings.Join(finalLines, "")), 0644); err != nil {
			auth.AddFlash(w, r, d.Sessions, "Failed to update defaults: "+err.Error(), "error")
		} else {
			auth.AddFlash(w, r, d.Sessions, "New defaults saved successfully!", "success")
		}

		if composeRaw, composeErr := os.ReadFile(DefaultsComposeFilePath); composeErr == nil {
			updated := rewriteDefaultsComposeVarnishPort(string(composeRaw), varnishEnabled)
			if sqlChoice != "" {
				updated = setDefaultsComposePercona(updated, sqlChoice == "percona")
			}
			safefile.Write(DefaultsComposeFilePath, []byte(updated), 0644)
		}

		// added in 1.7.58 to allow admin to set autostart services
		rawServices := r.PostFormValue("services")
		var selected []string
		for _, s := range strings.Split(rawServices, ",") {
			if s = strings.TrimSpace(s); s != "" {
				selected = append(selected, s)
			}
		}
		validSet := make(map[string]bool, len(availableServices))
		for _, s := range availableServices {
			validSet[s] = true
		}
		var valid []string
		for _, s := range selected {
			if validSet[s] {
				valid = append(valid, s)
			}
		}
		uniqueSorted := dedupeSorted(valid)
		content := strings.Join(uniqueSorted, "\n")
		if len(uniqueSorted) > 0 {
			content += "\n"
		}
		safefile.Write(DefaultsAutostartServicesPath, []byte(content), 0644)
	}

	defaults := readDefaultsEnvGroups()
	phpVersionsData, err := phpWatchStatuses()
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	activeServices := getActiveServices()

	if r.URL.Query().Get("output") == "json" {
		writeJSON(w, map[string]interface{}{
			"defaults":                     defaults,
			"php_versions_data":            phpVersionsData,
			"autostart_available_services": availableServices,
			"autostart_active_services":    activeServices,
		})
		return
	}

	var webServer, mysqlType, phpVersion string
	var varnishEnabled bool
	var phpFPM map[string]interface{}
	if defaults != nil {
		if defGroup := defaults["DEFAULTS"]; defGroup != nil {
			webServer, _ = defGroup["WEB_SERVER"].(string)
			mysqlType, _ = defGroup["MYSQL_TYPE"].(string)
			phpVersion, _ = defGroup["PHP_VERSION"].(string)
			varnishEnabled, _ = defGroup["VARNISH"].(bool)
		}
		phpFPM = defaults["PHP_FPM"]
	}

	if composeRaw, err := os.ReadFile(DefaultsComposeFilePath); err == nil && mysqlType == "mysql" && defaultsUsesPercona(string(composeRaw)) {
		mysqlType = "percona"
	}

	webservers := availableWebservers(DefaultsComposeFilePath)
	if !containsWebserver(webservers, webServer) {
		webServer = webservers[0]
	}
	activeJSON, _ := json.Marshal(activeServices)
	siteTypes := defaultsSiteTypesRun(d.MySQL)
	ourPHP := templatePHPImages(webServer)
	phpOptions := buildPHPVersionOptions(phpVersion, phpVersionsData, ourPHP)
	planMins := defaultsPlanMinimumsRun(d.MySQL)

	webtemplates.Render(w, "settings_defaults.html", mergeChrome(map[string]interface{}{
		"WebServer":         webServer,
		"Webservers":        userCreateWebserverOptions(),
		"SQLOptions":        append(slices.Clone(userCreateSQLOptions), perconaOption),
		"WebserverAdvice":   adviseWebserver(siteTypes),
		"WordPressSites":    countSitesOfType(siteTypes, "wordpress"),
		"MySQLType":         mysqlType,
		"VarnishEnabled":    varnishEnabled,
		"PHPVersionOptions": phpOptions,
		"LatestPHPVersion":  latestPHPOption(phpOptions, phpVersionsData),
		"PHPSupport":        phpSupportDates(phpVersionsData),
		"PHPPatched":        patchedPHPVersions(ourPHP),
		"AvailableServices": availableServices,
		// template.JS or the escaper quotes the array again, JSON.parse gives a string and new Set splits it into characters
		"ActiveServicesJSON": htmltemplate.JS(activeJSON),
		"PHPFPMGroups":       applyPlanMinimums(buildPHPFPMGroups(phpFPM, phpVersionsData, ourPHP), planMins),
		"OtherGroups":        applyPlanMinimums(buildOtherDefaultsGroups(defaults), planMins),
		"CSRFToken":          csrf.Token(r),
		"Flashes":            auth.PopFlashes(w, r, d.Sessions),
	}, r, "Edit defaults"))
}

// --- /settings/defaults/files ---

var defaultsSupportFiles = map[string]string{
	"/etc/openpanel/mysql/user.cnf":        "custom.cnf",
	"/etc/openpanel/nginx/user-nginx.conf": "nginx.conf",
	"/etc/openpanel/openresty/nginx.conf":  "openresty.conf",
	"/etc/openpanel/apache/httpd.conf":     "httpd.conf",
	"/etc/openpanel/varnish/default.vcl":   "default.vcl",
	"/etc/openpanel/ofelia/users.ini":      "crons.ini",
	"/etc/openpanel/backups/backup.env":    "backup.env",
	"/etc/openpanel/php/ini":               "php.ini",
}

// swapped in tests so podman-compose never runs
var defaultsComposeConfigRun = func(composePath, tmpDir string) (stdout, stderr string, exitCode int, err error) {
	cmd, cmdErr := podman.ComposeCommand("default", "-f", composePath, "config")
	if cmdErr != nil {
		return "", "", 0, cmdErr
	}
	cmd.Dir = tmpDir
	cmd.Env = append(cmd.Env, "COMPOSE_FILE="+composePath)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	runErr := cmd.Run()
	if runErr != nil {
		if exitErr, ok := runErr.(*exec.ExitError); ok {
			return outBuf.String(), errBuf.String(), exitErr.ExitCode(), nil
		}
		return outBuf.String(), errBuf.String(), 0, runErr
	}
	return outBuf.String(), errBuf.String(), 0, nil
}

// defaultsFetchRemoteRun is injectable so tests never make a real HTTP call.
var defaultsFetchRemoteRun = func(url string) (body string, status int, err error) {
	resp, err := outboundHTTP.Get(url)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", 0, err
	}
	return string(raw), resp.StatusCode, nil
}

// ServeDefaultsFiles handles GET/POST/PUT/DELETE /settings/defaults/files.
func (d *Defaults) ServeDefaultsFiles(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		r.ParseForm()
		if formHasKey(r, "env") {
			safefile.Write(DefaultsEnvPath, []byte(r.PostFormValue("env")), 0644)
		}
		if formHasKey(r, "compose") {
			safefile.Write(DefaultsComposeFilePath, []byte(strings.ReplaceAll(r.PostFormValue("compose"), "\r\n", "\n")), 0644)
		}
		if formHasKey(r, "autostart") {
			safefile.Write(DefaultsAutostartServicesPath, []byte(r.PostFormValue("autostart")), 0644)
		}
		auth.AddFlash(w, r, d.Sessions, "Files updated successfully!", "success")

	case http.MethodPut:
		d.handleDefaultsFilesPreview(w, r)
		return

	case http.MethodDelete:
		d.handleDefaultsFilesReset(w, r)
	}

	envContent, _ := readFileOrEmpty(DefaultsEnvPath)
	composeContent, _ := readFileOrEmpty(DefaultsComposeFilePath)
	autostartContent, _ := readFileOrEmpty(DefaultsAutostartServicesPath)
	fileContents := map[string]string{"env": envContent, "compose": composeContent, "autostart": autostartContent}

	if r.URL.Query().Get("output") == "json" {
		writeJSON(w, fileContents)
		return
	}

	webtemplates.Render(w, "settings_defaults_templates.html", mergeChrome(map[string]interface{}{
		"Env":       fileContents["env"],
		"Compose":   fileContents["compose"],
		"Autostart": fileContents["autostart"],
		"Flashes":   auth.PopFlashes(w, r, d.Sessions),
	}, r, "Edit defaults"))
}

func (d *Defaults) handleDefaultsFilesPreview(w http.ResponseWriter, r *http.Request) {
	// Validate sends multipart FormData which ParseForm doesn't read, ParseMultipartForm falls back to ParseForm for urlencoded test requests
	if err := r.ParseMultipartForm(32 << 20); err != nil && err != http.ErrNotMultipart {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}

	if err := os.MkdirAll(DefaultsTmpDir, 0755); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	envPath := filepath.Join(DefaultsTmpDir, ".env")
	composePath := filepath.Join(DefaultsTmpDir, "docker-compose.yml")

	if formHasKey(r, "env") {
		if err := safefile.Write(envPath, []byte(r.PostFormValue("env")), 0644); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	if formHasKey(r, "compose") {
		if err := safefile.Write(composePath, []byte(r.PostFormValue("compose")), 0644); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}

	for src, dst := range defaultsSupportFiles {
		info, statErr := os.Stat(src)
		if statErr != nil {
			continue // a missing source file is a silent no-op
		}
		dstPath := filepath.Join(DefaultsTmpDir, dst)
		if info.IsDir() {
			_ = exec.Command("cp", "-r", src, dstPath).Run()
		} else {
			_ = exec.Command("cp", src, dstPath).Run()
		}
	}

	for _, sub := range []string{"mysqld", "postgres", "redis", "memcached"} {
		os.MkdirAll(filepath.Join(DefaultsTmpDir, "sockets", sub), 0755)
	}

	stdout, stderr, exitCode, err := defaultsComposeConfigRun(composePath, DefaultsTmpDir)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	status := http.StatusOK
	if exitCode != 0 {
		status = http.StatusBadRequest
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]interface{}{
		"success":   exitCode == 0,
		"stdout":    stdout,
		"stderr":    stderr,
		"exit_code": exitCode,
	})
}

func (d *Defaults) handleDefaultsFilesReset(w http.ResponseWriter, r *http.Request) {
	allSuccess := true
	for _, item := range []struct{ key, url, path string }{
		{"compose", DefaultsRemoteComposeURL, DefaultsComposeFilePath},
		{"env", DefaultsRemoteEnvURL, DefaultsEnvPath},
		{"autostart", DefaultsRemoteAutostartURL, DefaultsAutostartServicesPath},
	} {
		body, status, err := defaultsFetchRemoteRun(item.url)
		if err != nil {
			auth.AddFlash(w, r, d.Sessions, "Failed to update defaults: "+err.Error(), "error")
			return
		}
		if status == http.StatusOK {
			safefile.Write(item.path, []byte(body), 0644)
		} else {
			allSuccess = false
			auth.AddFlash(w, r, d.Sessions, fmt.Sprintf("Failed to fetch %s file from Github. Status code: %d", item.key, status), "error")
		}
	}
	if allSuccess {
		auth.AddFlash(w, r, d.Sessions, "Defaults reset successfully from remote source!", "success")
	}
}

// --- /settings/defaults/files/{username} ---

func queryContextByUsername(db *sql.DB, username string) (string, error) {
	if db == nil {
		return "", fmt.Errorf("database unavailable")
	}
	var context string
	err := db.QueryRow("SELECT server FROM users WHERE username = ?", username).Scan(&context)
	return context, err
}

// ServeUserFiles handles GET/POST /settings/defaults/files/{username}.
func (d *Defaults) ServeUserFiles(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	// resellers can edit the files of their own users, cgroup plan limits still cap the containers
	if !scopeFor(r, d.MySQL).AllowsUser(username) {
		writeJSONError(w, http.StatusForbidden, "Forbidden: you do not own this account")
		return
	}
	context, _ := queryContextByUsername(d.MySQL, username)
	if context == "" || strings.ContainsAny(context, "/.") {
		writeJSONError(w, http.StatusNotFound, "User not found")
		return
	}

	envPath := "/home/" + context + "/.env"
	composePath := "/home/" + context + "/docker-compose.yml"

	if r.Method == http.MethodPost {
		// the browser sends multipart FormData which ParseForm alone doesn't read
		if err := r.ParseMultipartForm(32 << 20); err != nil && err != http.ErrNotMultipart {
			writeJSONError(w, http.StatusBadRequest, err.Error())
			return
		}
		if formHasKey(r, "env") {
			if err := writeHomeFile(envPath, []byte(r.PostFormValue("env"))); err != nil {
				writeJSONError(w, http.StatusInternalServerError, "Failed to save .env: "+err.Error())
				return
			}
		}
		if formHasKey(r, "compose") {
			if err := writeHomeFile(composePath, []byte(r.PostFormValue("compose"))); err != nil {
				writeJSONError(w, http.StatusInternalServerError, "Failed to save docker-compose.yml: "+err.Error())
				return
			}
		}
	}

	envContent, _ := readHomeFile(envPath)
	composeContent, _ := readHomeFile(composePath)
	writeJSON(w, map[string]string{"env": string(envContent), "compose": string(composeContent)})
}
