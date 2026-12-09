// This file implements service status (docker + systemd), start/stop/
// restart control, and the monitored-services config editor.
// Deliberately out of scope for this pass (see the migration backlog):
// per-service version-string CLI probes and per-service docker-compose
// port lookups -- both are display-only, non-actionable detail, and each
// service's unique parsing heuristic is its own dedicated, long-tail
// piece of work.
package handlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"sync"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/bootstrap"
	"openadmin/internal/paneldb"
	"openadmin/internal/podman"
	"openadmin/internal/webtemplates"
)

// Services bundles the /services and /service/{action}/{name} handlers.
type Services struct {
	MySQL    *sql.DB
	Sessions *auth.Manager
}

var ServicesConfigPath = "/etc/openpanel/openadmin/config/services.json"

// controlServiceRun/manageServiceComposeRun/manageServiceSystemRun are vars
// (not direct calls) so tests can stub out the actual service-mutating
// commands -- consistent with the pattern used for other real,
// system-mutating actions elsewhere in this package (dropCacheRun,
// timedatectlRun, ...). Read-only status checks (podman ps, systemctl
// is-active) are left as real calls since they're harmless even when they
// hit whatever podman/systemd state actually exists on the host running
// the tests.
var controlServiceRun = realControlService

// recreateRootServiceRun recreates a container of /root's compose file together with whatever depends on it, a plain
// restart kept the old container (rm fails while openpanel requires redis or mysql) and never read the .env again.
// handled is false for containers that file doesn't have, or whose dependents live in another compose file.
var recreateRootServiceRun = func(container string) (ok bool, msg string, handled bool) {
	raw, err := os.ReadFile(LimitsComposePath)
	if err != nil {
		return false, "", false
	}
	svc, found := composeContainers(string(raw))[container]
	if !found {
		return false, "", false
	}
	out, deps, err := limitsRecreateRun(limitTarget{svc, container, ""})
	if errors.Is(err, errOutsideDependent) {
		return false, "", false
	}
	if err != nil {
		if m := strings.TrimSpace(out); m != "" {
			return false, m, true
		}
		return false, err.Error(), true
	}
	msg = "Recreated " + container + "."
	if len(deps) > 0 {
		msg += " Also recreated " + strings.Join(deps, ", ") + " since they depend on it."
	}
	return true, msg, true
}

// podmanForceRemoveContainer kills and force-removes a container stuck in
// an improper/transitional state (e.g. wedged mid-"Stopping" after a
// crashed conmon/OCI process) that a plain `podman-compose down` can't get
// out of -- podman refuses to stop/restart a container from that state.
// kill is best-effort (the container may already be dead); rm -f's result
// is what actually tells the caller whether the container is gone.
func podmanForceRemoveContainer(name string) error {
	if cmd, err := podman.Command("default", "kill", name); err == nil {
		cmd.Dir = "/root"
		_ = cmd.Run()
	}
	cmd, err := podman.Command("default", "rm", "-f", name)
	if err != nil {
		return err
	}
	cmd.Dir = "/root"
	return cmd.Run()
}

func realControlService(serviceName, serviceType, action string) (bool, string) {
	if serviceName == "admin" && action == "restart" {
		_ = os.Remove(bootstrap.RestartFlagPath)
		_ = exec.Command("bash", "-c", "sleep 2 && systemctl restart admin").Start()
		return true, "OpenAdmin restart scheduled"
	}

	if serviceType != "docker" {
		cmd := exec.Command("systemctl", action, resolveUnitAlias(serviceName, systemdUnitExists))
		cmd.Dir = "/root"
		out, err := cmd.CombinedOutput()
		return err == nil, string(out)
	}

	if action == "restart" {
		if ok, msg, handled := recreateRootServiceRun(serviceName); handled {
			return ok, msg
		}
	}

	dockerServices := map[string]string{
		"openpanel_mysql": "openpanel_mysql", "caddy": "caddy", "openpanel": "openpanel",
		"openpanel_dns": "bind9", "openadmin_mailserver": "openadmin_mailserver",
		"openadmin_ftp": "openadmin_ftp", "clamav": "clamav",
		"openadmin_roundcube": "roundcube", "openadmin_golub": "golub", "phpmyadmin": "phpmyadmin", "gavran": "gavran",
	}

	svc, known := dockerServices[serviceName]
	if !known {
		cmd, err := podman.Command("default", action, serviceName)
		if err != nil {
			return false, err.Error()
		}
		cmd.Dir = "/root"
		out, runErr := cmd.CombinedOutput()
		return runErr == nil, string(out)
	}

	workingDir := "/root"
	if serviceName == "openadmin_mailserver" || serviceName == "openadmin_roundcube" || serviceName == "openadmin_golub" {
		workingDir = "/usr/local/mail/openmail"
		if _, err := os.Stat(workingDir); err != nil {
			return false, "Error: Mail server is not installed! Emails are only available on OpenPanel Enterprise version and can be enabled from Emails page."
		}
	}
	if serviceName == "openadmin_mailserver" {
		svc = "mailserver"
	}

	runCompose := func(args ...string) ([]byte, error) {
		cmd, err := podman.ComposeCommand("default", args...)
		if err != nil {
			return nil, err
		}
		cmd.Dir = workingDir
		return cmd.CombinedOutput()
	}

	switch action {
	case "start":
		// Force-remove any leftover container by this name first -- it
		// may be wedged in a transitional state (e.g. stuck "Stopping"
		// after a crashed conmon/OCI process) that `compose up -d` can't
		// recover from on its own. Best-effort: no-op if none exists.
		_ = podmanForceRemoveContainer(svc)
		out, err := runCompose("up", "-d", svc)
		return err == nil, string(out)
	case "stop":
		out, err := runCompose("down", svc)
		if err != nil {
			if rmErr := podmanForceRemoveContainer(svc); rmErr == nil {
				return true, "Container was stuck in an improper state; force-removed it."
			}
		}
		return err == nil, string(out)
	case "restart":
		// stop and recreate only this container, compose down would also take its dependencies (mysql, redis) down and up again
		if cmd, err := podman.Command("default", "stop", "-t", "10", svc); err == nil {
			cmd.Dir = workingDir
			_ = cmd.Run()
		}
		// force-remove even after a clean stop, a container wedged in "Stopping" blocks up -d
		_ = podmanForceRemoveContainer(svc)
		out, err := runCompose("up", "-d", "--no-deps", svc)
		if err != nil {
			// a dependency that wasn't running has to come up too
			out, err = runCompose("up", "-d", svc)
		}
		if err == nil && serviceName == "openpanel" {
			// Emptied, not removed: the chrome banner checks for
			// non-empty content (os.ReadFile), unlike the openadmin
			// flag which is checked with os.Stat for mere existence.
			os.WriteFile(OpenpanelRestartFlagPath, []byte(""), 0644)
		}
		return err == nil, string(out)
	default:
		return false, "No command defined for the service action."
	}
}

// --- monitored services config ---

func loadMonitoredServices() []map[string]interface{} {
	raw, err := os.ReadFile(ServicesConfigPath)
	if err != nil {
		return nil
	}
	var services []map[string]interface{}
	if json.Unmarshal(raw, &services) != nil {
		return nil
	}
	return services
}

// --- status fetching ---

func fetchAllDockerStatuses() map[string]bool {
	statuses := map[string]bool{}
	cmd, err := podman.Command("default", "ps", "-a", "--format", "{{.Names}}\t{{.Status}}")
	if err != nil {
		return statuses
	}
	out, err := cmd.Output()
	if err != nil {
		return statuses
	}
	for _, line := range strings.Split(string(out), "\n") {
		parts := strings.SplitN(line, "\t", 2)
		if len(parts) == 2 {
			name := strings.TrimSpace(parts[0])
			status := strings.ToLower(strings.TrimSpace(parts[1]))
			statuses[name] = strings.HasPrefix(status, "up")
		}
	}
	return statuses
}

// systemdUnitFor resolves the systemd unit to query for a monitored
// service's real_name. Podman's daemon is socket-activated (installer only
// ever runs `systemctl enable --now podman.socket`; see PODMAN_INSTALL.sh
// and sentinel.sh's identical podman.socket check) -- podman.service itself
// sits idle except while actively handling an API request, so checking it
// directly reports "inactive" almost continuously even though Podman is
// fully up. The socket unit is what's actually enabled/running and reflects
// real liveness.
// https://github.com/stefanpejcic/OpenPanel/issues/1055
func systemdUnitFor(realName string) string {
	if realName == "podman" {
		return "podman.socket"
	}
	return resolveUnitAlias(realName, systemdUnitExists)
}

// Debian and RHEL name these units differently
var systemdUnitAliases = map[string]string{"cron": "crond", "crond": "cron", "ssh": "sshd", "sshd": "ssh"}

// systemdUnitExists is a var so tests can fake the LoadState lookup
var systemdUnitExists = func(unit string) bool {
	out, err := exec.Command("systemctl", "show", "-p", "LoadState", "--value", unit).Output()
	if err != nil {
		return true
	}
	state := strings.TrimSpace(string(out))
	return state != "not-found" && state != ""
}

// resolveUnitAlias swaps in the other distro's unit name when the configured one isn't installed
func resolveUnitAlias(name string, exists func(string) bool) string {
	alias, ok := systemdUnitAliases[name]
	if !ok || exists(name) {
		return name
	}
	if exists(alias) {
		return alias
	}
	return name
}

func fetchAllSystemdStatuses(names []string) map[string]bool {
	if len(names) == 0 {
		return map[string]bool{}
	}
	args := append([]string{"is-active"}, names...)
	var out bytes.Buffer
	cmd := exec.Command("systemctl", args...)
	cmd.Stdout = &out
	_ = cmd.Run() // non-zero exit is expected whenever any service is inactive

	lines := strings.Split(strings.TrimRight(out.String(), "\n"), "\n")
	statuses := make(map[string]bool, len(names))
	for i, name := range names {
		statuses[name] = i < len(lines) && strings.TrimSpace(lines[i]) == "active"
	}
	return statuses
}

// getServiceStatusFromCache returns nil for "not yet initialized".
func getServiceStatusFromCache(service map[string]interface{}, dockerCache, systemdCache map[string]bool, userCount int) *bool {
	if service == nil {
		return nil
	}
	realName, _ := service["real_name"].(string)
	serviceType, _ := service["type"].(string)

	if serviceType == "docker" {
		coreDocker := map[string]bool{
			"openpanel_mysql": true, "caddy": true, "openpanel": true, "openpanel_dns": true,
			"openadmin_mailserver": true, "openadmin_ftp": true, "clamav": true, "openadmin_roundcube": true, "openadmin_golub": true,
		}
		up, exists := dockerCache[realName]
		if !exists {
			if userCount == 0 && coreDocker[realName] {
				return nil
			}
			f := false
			return &f
		}
		return &up
	}

	up := systemdCache[systemdUnitFor(realName)]
	return &up
}

type serviceStatusEntry struct {
	RealName string `json:"real_name"`
	Type     string `json:"type"`
	Status   *bool  `json:"status"`
}

// ServeStatus handles GET/POST /services -- scoped to status + control,
// without the version/port enrichment (see the package doc comment).
func (s *Services) ServeStatus(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		s.handleStatusPost(w, r)
		return
	}

	services := loadMonitoredServices()

	var systemdNames []string
	for _, svc := range services {
		if t, _ := svc["type"].(string); t != "docker" {
			if name, ok := svc["real_name"].(string); ok {
				systemdNames = append(systemdNames, systemdUnitFor(name))
			}
		}
	}

	dockerCache := fetchAllDockerStatuses()
	systemdCache := fetchAllSystemdStatuses(systemdNames)
	userCount, _, _ := paneldb.GetUserAndPlanCount(s.MySQL)

	statuses := map[string]serviceStatusEntry{}
	for _, svc := range services {
		displayName, _ := svc["name"].(string)
		realName, _ := svc["real_name"].(string)
		serviceType, _ := svc["type"].(string)
		status := getServiceStatusFromCache(svc, dockerCache, systemdCache, userCount)

		statuses[displayName] = serviceStatusEntry{RealName: realName, Type: serviceType, Status: status}
	}

	if r.URL.Query().Has("json") {
		writeJSON(w, statuses)
		return
	}

	// html/template can't cleanly branch on a *bool's pointed-to value (an
	// `if` on a non-nil pointer is always "truthy" regardless of what it
	// points to), so resolve the tri-state to a plain string label before
	// handing data to the template.
	views := make([]serviceStatusRow, 0, len(statuses))
	for name, entry := range statuses {
		label := "unknown"
		if entry.Status != nil {
			if *entry.Status {
				label = "up"
			} else {
				label = "down"
			}
		}
		views = append(views, serviceStatusRow{Name: name, RealName: entry.RealName, Type: entry.Type, Label: label})
	}
	// map order is random, name order is the default like before
	sortServiceStatuses(views, "name", "asc")
	sortCol, sortDirection := readSort(r, serviceSortKeys)
	sortServiceStatuses(views, sortCol, sortDirection)

	webtemplates.Render(w, "services_status.html", mergeChrome(map[string]interface{}{
		"Statuses":      views,
		"SortCol":       sortCol,
		"SortDirection": sortDirection,
		"CSRFToken":     csrf.Token(r),
		"Flashes":       auth.PopFlashes(w, r, s.Sessions),
		"BulkActions":   ServicesBulkActions(),
	}, r, "Service status"))
}

// serviceActionMessage builds the human-readable outcome of a start/stop/
// restart action, including the terminal fallback hint the UI has always
// shown on failure. Shared by the synchronous (form-post) and async
// (fetch-polled) paths through handleStatusPost so both report identical
// wording.
//
// The message is a short sentence for the toast, details is the raw command
// output (container IDs, IPAM errors) that the toast keeps under "Show
// details" with a Copy button.
func serviceActionMessage(realName, container, action string, success bool, rawMessage string) (message, details, category string) {
	if success {
		return "Successfully " + action + "ed service '" + realName + "'.", "", "success"
	}
	details = strings.TrimSpace(rawMessage)
	msg := "Failed to " + action + " service '" + realName + "'."
	switch {
	case realName == "openpanel":
		cmdMap := map[string]string{
			"start":   "cd /root && podman-compose up -d openpanel",
			"stop":    "cd /root && podman-compose down openpanel",
			"restart": "cd /root && podman-compose down openpanel && podman-compose up -d openpanel",
		}
		// a known podman failure brings its own fix, one terminal command is enough
		if hint := podmanFailureHint(realName, details); hint != "" {
			return msg + " " + hint, details, "error"
		}
		return msg + " Try from terminal: '" + cmdMap[action] + "'", details, "error"
	case container == "system":
		return msg + " Try from terminal: 'systemctl " + action + " " + realName + "'", details, "error"
	default:
		if hint := podmanFailureHint(realName, details); hint != "" {
			msg += " " + hint
		} else if details != "" {
			msg += " Podman returned an error, see the details."
		}
		return msg, details, "error"
	}
}

// podman's IPAM error names the address and the container holding it
var ipamHolderRe = regexp.MustCompile(`requested ip address (\S+) is already allocated to container ID ([0-9a-f]{12,64})`)

// containerNameByID is the name of a root container, "" when podman doesn't know the ID
var containerNameByID = func(id string) string {
	out, err := podmanRunRunStdout("inspect", "--format", "{{.Name}}", id)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

// podmanFailureHint turns the podman errors that come up most into a sentence that says what is wrong,
// or "" when the output isn't one of them
func podmanFailureHint(realName, out string) string {
	low := strings.ToLower(out)
	// the command on its own line, the toast keeps line breaks
	fix := "To fix it, remove it and the containers that use it and start them again from the terminal:\npodman rm -f --depend " + realName + " && cd " + composeDirFor(realName) + " && podman-compose up -d"
	switch {
	case strings.Contains(low, "has dependent containers"):
		return "An old " + realName + " container is still there and other containers depend on it, so podman can't replace it. " + fix
	case strings.Contains(low, "is already in use") && strings.Contains(low, "name"):
		return "An old " + realName + " container is still there, so podman can't create a new one with the same name. " + fix
	case strings.Contains(low, "ipam") && strings.Contains(low, "already"):
		// a different running container took the pinned address, removing this service's container won't free it
		if m := ipamHolderRe.FindStringSubmatch(out); m != nil {
			if holder := containerNameByID(m[2]); holder != "" && holder != realName {
				return "Its IP address " + m[1] + " is used by another container, " + holder + ". Stop that container (or remove it if you don't need it) and start this service again from the terminal:\npodman stop " + holder + " && cd " + composeDirFor(realName) + " && podman-compose up -d"
			}
		}
		return "Its IP address is still held by an old container. " + fix
	case strings.Contains(low, "no such container"):
		return "The container doesn't exist yet, start it instead."
	case strings.Contains(low, "address already in use") || strings.Contains(low, "port is already allocated"):
		return "A port it needs is already used by another program or container."
	case strings.Contains(low, "no space left on device"):
		return "The disk is full."
	case strings.Contains(low, "pull access denied") || strings.Contains(low, "manifest unknown") || strings.Contains(low, "initializing source"):
		return "Its image couldn't be downloaded."
	}
	return ""
}

// composeDirFor is the folder whose compose file defines the service, the same split realControlService makes
func composeDirFor(realName string) string {
	switch realName {
	case "openadmin_mailserver", "openadmin_roundcube", "openadmin_golub":
		return "/usr/local/mail/openmail"
	}
	return "/root"
}

// pendingServiceActions tracks in-flight async start/stop/restart actions
// fired from the services table via fetch(), keyed by real_name, so
// ServeActionStatus can report completion to the polling tab without the
// triggering request having to block on the systemctl/podman command --
// which is what used to freeze the tab (and any other tab sharing the
// connection) for the life of the command.
var (
	pendingServiceActionsMu sync.Mutex
	pendingServiceActions   = map[string]*serviceActionResult{}
)

type serviceActionResult struct {
	Done    bool   `json:"done"`
	Success bool   `json:"success"`
	Message string `json:"message"`
	// raw command output behind a failure, the toast shows it under "Show details"
	Details string `json:"details,omitempty"`
}

func (s *Services) handleStatusPost(w http.ResponseWriter, r *http.Request) {
	realName := r.FormValue("real_name")
	action := r.FormValue("action")
	container := r.FormValue("container")

	validAction := action == "start" || action == "stop" || action == "restart"
	validContainer := container == "system" || container == "docker"

	// The services table drives this endpoint via fetch() (marked with
	// this header) so it can show a toast and poll ServeActionStatus
	// instead of blocking page navigation on the command. Other,
	// non-JS callers (e.g. the mail server controls on /emails/settings)
	// still post here as a plain form and keep the original
	// blocking-then-redirect behavior.
	if r.Header.Get("X-Requested-With") == "XMLHttpRequest" {
		if !validAction || !validContainer {
			writeJSON(w, serviceActionResult{Done: true, Message: "Invalid action or service type."})
			return
		}

		result := &serviceActionResult{}
		pendingServiceActionsMu.Lock()
		pendingServiceActions[realName] = result
		pendingServiceActionsMu.Unlock()

		go func() {
			success, rawMessage := controlServiceRun(realName, container, action)
			resetMailserverStatus()
			message, details, _ := serviceActionMessage(realName, container, action, success, rawMessage)

			pendingServiceActionsMu.Lock()
			result.Done = true
			result.Success = success
			result.Message = message
			result.Details = details
			pendingServiceActionsMu.Unlock()
		}()

		writeJSON(w, map[string]bool{"scheduled": true})
		return
	}

	if !validAction {
		auth.AddFlash(w, r, s.Sessions, "Invalid action, please use one of: 'start', 'stop' or 'restart'.", "error")
	} else if !validContainer {
		auth.AddFlash(w, r, s.Sessions, "Invalid type, please set: 'system' or 'docker' as type.", "error")
	} else {
		success, rawMessage := controlServiceRun(realName, container, action)
		resetMailserverStatus()
		message, details, category := serviceActionMessage(realName, container, action, success, rawMessage)
		// a flash has no details box, so the output goes after the sentence
		if details != "" {
			message += " Details: " + details
		}
		auth.AddFlash(w, r, s.Sessions, message, category)
	}

	if redirectTo := r.FormValue("redirect"); redirectTo != "" {
		if u, err := url.Parse(redirectTo); err == nil && isSameOrigin(r, u) {
			http.Redirect(w, r, u.Path, http.StatusSeeOther)
			return
		}
	}
	http.Redirect(w, r, "/services", http.StatusSeeOther)
}

// ServeActionStatus handles GET /services/action-status: the services
// table polls this after firing an async start/stop/restart so it knows
// when to swap the "please wait" toast for the real success/error message,
// without ever blocking on the systemctl/podman command itself.
func (s *Services) ServeActionStatus(w http.ResponseWriter, r *http.Request) {
	realName := r.URL.Query().Get("real_name")

	pendingServiceActionsMu.Lock()
	result, ok := pendingServiceActions[realName]
	var resp serviceActionResult
	if ok {
		resp = *result
	} else {
		// No pending action was ever recorded for this service -- the
		// triggering POST never reached handleStatusPost (e.g. it 404'd).
		// Reporting success here would be a lie, so surface it as a
		// failure instead of silently pretending the action ran.
		resp = serviceActionResult{Done: true, Success: false, Message: "No action was recorded for this service. Please refresh and try again."}
	}
	pendingServiceActionsMu.Unlock()

	writeJSON(w, resp)
}

// isSameOrigin decides whether to honor a caller-supplied redirect
// target.
func isSameOrigin(r *http.Request, target *url.URL) bool {
	return target.Host == "" || target.Host == r.Host
}

// ServeAdminStatus handles GET /services/admin/status: reaching this at
// all means the admin service is up.
func (s *Services) ServeAdminStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]string{"status": "up"})
}

// ServeMonitored handles GET /services/monitored.
func (s *Services) ServeMonitored(w http.ResponseWriter, r *http.Request) {
	cfg := NotificationsConfigPath // /etc/openpanel/openadmin/config/notifications.ini, shared with notification_settings.go

	raw, err := os.ReadFile(cfg)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "Config file "+cfg+" does not exist")
		return
	}

	var monitored []string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "services=") {
			monitored = strings.Split(strings.TrimPrefix(line, "services="), ",")
			break
		}
	}
	writeJSON(w, map[string]interface{}{"monitored_services": monitored})
}

// --- monitored-services config editor ---

// ServeEdit handles GET/POST /services/edit.
func (s *Services) ServeEdit(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		newData := strings.TrimSpace(r.FormValue("data"))
		var parsed interface{}
		if err := json.Unmarshal([]byte(newData), &parsed); err != nil {
			auth.AddFlash(w, r, s.Sessions, "Invalid JSON data: "+err.Error(), "error")
			http.Redirect(w, r, "/services/edit", http.StatusSeeOther)
			return
		}
		pretty, _ := json.MarshalIndent(parsed, "", "    ")
		if err := os.WriteFile(ServicesConfigPath, pretty, 0644); err != nil {
			auth.AddFlash(w, r, s.Sessions, "Error saving the file: "+err.Error()+". Please edit via terminal: "+ServicesConfigPath, "error")
		} else {
			auth.AddFlash(w, r, s.Sessions, "Config file updated successfully.", "success")
		}
	}

	var data interface{} = map[string]interface{}{}
	if raw, err := os.ReadFile(ServicesConfigPath); err == nil {
		if json.Unmarshal(raw, &data) != nil {
			auth.AddFlash(w, r, s.Sessions, "Error: Invalid JSON format in config file.", "error")
		}
	}

	if r.URL.Query().Has("json") {
		writeJSON(w, data)
		return
	}

	pretty, _ := json.MarshalIndent(data, "", "  ")
	webtemplates.Render(w, "services_edit.html", mergeChrome(map[string]interface{}{
		"Data":      string(pretty),
		"CSRFToken": csrf.Token(r),
		"Flashes":   auth.PopFlashes(w, r, s.Sessions),
	}, r, "Edit services"))
}

// --- /service/{action}/{name} (a second, narrower control endpoint) ---

func loadAllowedServiceNames() map[string]bool {
	allowed := map[string]bool{}
	for _, svc := range loadMonitoredServices() {
		if name, ok := svc["real_name"].(string); ok {
			allowed[name] = true
		}
	}
	return allowed
}

var manageServiceRun = realManageService

// realManageService dispatches a service action against a narrower
// docker-services set than realControlService's, plus a generic
// `service <name> <action>` fallback for anything not in that set.
func realManageService(serviceName, action string) (bool, string) {
	if action == "restart" {
		if ok, msg, handled := recreateRootServiceRun(serviceName); handled {
			return ok, msg
		}
	}
	dockerServices := map[string]string{
		"openpanel_mysql": "openpanel_mysql", "caddy": "caddy", "openpanel": "openpanel",
		"openpanel_dns": "bind9", "openadmin_mailserver": "openadmin_mailserver",
		"openadmin_ftp": "openadmin_ftp", "openadmin_roundcube": "roundcube", "openadmin_golub": "golub",
	}

	svc, known := dockerServices[serviceName]
	if !known {
		if serviceName == "admin" && action == "restart" {
			_ = os.Remove(bootstrap.RestartFlagPath)
		}
		cmd := exec.Command("service", resolveUnitAlias(serviceName, systemdUnitExists), action)
		cmd.Dir = "/root"
		out, err := cmd.CombinedOutput()
		return err == nil, string(out)
	}

	workingDir := "/root"
	if serviceName == "openadmin_mailserver" || serviceName == "openadmin_roundcube" || serviceName == "openadmin_golub" {
		workingDir = "/usr/local/mail/openmail"
		if _, err := os.Stat(workingDir); err != nil {
			return false, "Error: Mail server is not installed! Emails are only available on OpenPanel Enterprise version and can be enabled from Emails page."
		}
	}
	if serviceName == "openadmin_mailserver" {
		svc = "mailserver"
	}

	runCompose := func(args ...string) ([]byte, error) {
		cmd, err := podman.ComposeCommand("default", args...)
		if err != nil {
			return nil, err
		}
		cmd.Dir = workingDir
		return cmd.CombinedOutput()
	}

	switch action {
	case "start":
		// Force-remove any leftover container by this name first -- it
		// may be wedged in a transitional state (e.g. stuck "Stopping"
		// after a crashed conmon/OCI process) that `compose up -d` can't
		// recover from on its own. Best-effort: no-op if none exists.
		_ = podmanForceRemoveContainer(svc)
		out, err := runCompose("up", "-d", svc)
		return err == nil, string(out)
	case "stop":
		out, err := runCompose("down", svc)
		if err != nil {
			if rmErr := podmanForceRemoveContainer(svc); rmErr == nil {
				return true, "Container was stuck in an improper state; force-removed it."
			}
		}
		return err == nil, string(out)
	case "restart":
		// stop and recreate only this container, compose down would also take its dependencies (mysql, redis) down and up again
		if cmd, err := podman.Command("default", "stop", "-t", "10", svc); err == nil {
			cmd.Dir = workingDir
			_ = cmd.Run()
		}
		// force-remove even after a clean stop, a container wedged in "Stopping" blocks up -d
		_ = podmanForceRemoveContainer(svc)
		out, err := runCompose("up", "-d", "--no-deps", svc)
		if err != nil {
			// a dependency that wasn't running has to come up too
			out, err = runCompose("up", "-d", svc)
		}
		if err == nil && serviceName == "openpanel" {
			// Emptied, not removed: the chrome banner checks for
			// non-empty content (os.ReadFile), unlike the openadmin
			// flag which is checked with os.Stat for mere existence.
			os.WriteFile(OpenpanelRestartFlagPath, []byte(""), 0644)
		}
		return err == nil, string(out)
	default:
		return false, "Invalid action: " + action
	}
}

// HandleManageService handles POST /service/{action}/{service_name}.
func (s *Services) HandleManageService(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	serviceName := r.PathValue("service_name")

	allowed := map[string]bool{"start": true, "restart": true, "stop": true}
	if !allowed[action] {
		auth.AddFlash(w, r, s.Sessions, "Invalid action: "+action, "error")
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}
	if !loadAllowedServiceNames()[serviceName] {
		auth.AddFlash(w, r, s.Sessions, "Invalid service: "+serviceName, "error")
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}

	success, message := manageServiceRun(serviceName, action)
	if success {
		auth.AddFlash(w, r, s.Sessions, capitalize(serviceName)+" "+action+"ed successfully", "success")
	} else {
		auth.AddFlash(w, r, s.Sessions, "Error "+action+"ing "+serviceName+": "+message, "error")
	}
	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func capitalize(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}
