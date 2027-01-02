package handlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/bootstrap"
	"openadmin/internal/paneldb"
	"openadmin/internal/podman"
	"openadmin/internal/safefile"
	"openadmin/internal/server"
	"openadmin/internal/webtemplates"
)

// Services bundles the /services and /service/{action}/{name} handlers.
type Services struct {
	MySQL    *sql.DB
	Sessions *auth.Manager
}

var ServicesConfigPath = "/etc/openpanel/openadmin/config/services.json"

// vars so tests can stub the commands that change things, read-only status checks stay real since they're harmless
var controlServiceRun = realControlService

// a plain restart never reread .env, handled is false when the container isn't in /root's compose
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

// kills and rm -f's a container stuck mid Stopping after a crashed conmon, compose down can't get it out, kill may fail, rm's result is what counts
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

// adminSelfReloadRun has this OpenAdmin hand its port to a fresh process that reads the settings again, admins stay logged in and open requests finish; false when it can't hand over
var adminSelfReloadRun = func() bool {
	b, err := os.ReadFile(server.HandoverFile)
	if err != nil || strings.TrimSpace(string(b)) != strconv.Itoa(os.Getpid()) {
		return false
	}
	// after the answer to this request is out, the handover waits for it anyway
	time.AfterFunc(time.Second, func() { _ = syscall.Kill(os.Getpid(), syscall.SIGHUP) })
	return true
}

// restartAdmin reloads OpenAdmin without a restart when it can, otherwise restarts the service once this request is answered
func restartAdmin() (bool, string) {
	_ = os.Remove(bootstrap.RestartFlagPath)
	if adminSelfReloadRun() {
		return true, "OpenAdmin reloaded without a restart, admins stay logged in"
	}
	_ = exec.Command("bash", "-c", "sleep 2 && systemctl restart admin").Start()
	return true, "OpenAdmin restart scheduled"
}

func realControlService(serviceName, serviceType, action string) (bool, string) {
	if serviceName == "admin" && action == "restart" {
		return restartAdmin()
	}
	if action == "restart" {
		if ok, msg, handled := gracefulRestartRun(serviceName); handled {
			return ok, msg
		}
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
		// remove a leftover container first, it may be stuck Stopping and compose up -d can't recover that, no-op if there's none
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
			// emptied not removed, the banner checks the content while the openadmin flag only needs to exist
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
	for name, c := range serviceContainersRun() {
		statuses[name] = c.Up
	}
	return statuses
}

// serviceContainer is what one podman ps line says about a container
type serviceContainer struct {
	Up, Unhealthy bool
	// "for 7 hours", or "stopped 3 minutes ago"
	Since, Version string
}

// swapped in tests
var serviceContainersRun = func() map[string]serviceContainer {
	cmd, err := podman.Command("default", "ps", "-a", "--format", "{{.Names}}\t{{.Status}}\t{{.Image}}")
	if err != nil {
		return nil
	}
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	return parseServiceContainers(string(out))
}

// shortAge is podman's text with one number and one unit, so the lines of a list are about as long
func shortAge(s string) string {
	switch {
	case s == "about an hour":
		return "1 hour"
	case s == "about a minute":
		return "1 minute"
	case s == "less than a second" || strings.HasSuffix(s, " second") || strings.HasSuffix(s, " seconds"):
		return "under a minute"
	}
	return s
}

// roundedUptime says the same for a duration, hours go to 47 because "1 day" says too little
func roundedUptime(d time.Duration) string {
	if d < time.Minute {
		return "under a minute"
	}
	if mins := int(d.Round(time.Minute).Minutes()); mins < 60 {
		return timesOf(mins, "minute")
	}
	if hours := int(d.Round(time.Hour).Hours()); hours < 48 {
		return timesOf(hours, "hour")
	}
	return timesOf(int(math.Round(d.Hours()/24)), "day")
}

var exitedStatusRe = regexp.MustCompile(`^exited \((\d+)\) (.+ ago)$`)

func parseServiceContainers(out string) map[string]serviceContainer {
	all := map[string]serviceContainer{}
	for _, line := range strings.Split(out, "\n") {
		parts := strings.SplitN(line, "\t", 3)
		if len(parts) < 2 {
			continue
		}
		status := strings.ToLower(strings.TrimSpace(parts[1]))
		c := serviceContainer{Up: strings.HasPrefix(status, "up"), Unhealthy: strings.Contains(status, "(unhealthy)")}
		if c.Up {
			since, _, _ := strings.Cut(strings.TrimSpace(strings.TrimPrefix(status, "up")), " (")
			if since != "" {
				c.Since = "for " + shortAge(since)
			}
		} else if m := exitedStatusRe.FindStringSubmatch(status); m != nil {
			c.Since = "stopped " + shortAge(strings.TrimSuffix(m[2], " ago")) + " ago"
			// 137 and 143 are what a normal stop leaves
			if m[1] != "0" && m[1] != "137" && m[1] != "143" {
				c.Since += ", exit code " + m[1]
			}
		}
		if len(parts) == 3 {
			image := strings.TrimSpace(parts[2])
			if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") && image[i+1:] != "latest" {
				c.Version = image[i+1:]
			}
		}
		all[strings.TrimSpace(parts[0])] = c
	}
	return all
}

// systemdSinceRun is how long each running unit is up, one call for all of them, swapped in tests
var systemdSinceRun = func(names []string) map[string]string {
	since := map[string]string{}
	if len(names) == 0 {
		return since
	}
	args := []string{"show", "-p", "ActiveState,ActiveEnterTimestampMonotonic"}
	for _, name := range names {
		if name == "podman" {
			name = "podman.socket"
		}
		args = append(args, name)
	}
	out, err := exec.Command("systemctl", args...).Output()
	if err != nil {
		return since
	}
	raw, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return since
	}
	up, _, _ := strings.Cut(string(raw), " ")
	seconds, _ := strconv.ParseFloat(up, 64)
	for i, block := range strings.Split(strings.TrimSpace(string(out)), "\n\n") {
		if i >= len(names) || !strings.Contains(block, "ActiveState=active") {
			continue
		}
		_, v, _ := strings.Cut(block, "ActiveEnterTimestampMonotonic=")
		v, _, _ = strings.Cut(v, "\n")
		if us, err := strconv.ParseFloat(v, 64); err == nil && us > 0 && seconds > us/1e6 {
			since[names[i]] = "for " + roundedUptime(time.Duration((seconds-us/1e6)*float64(time.Second)))
		}
	}
	return since
}

// serviceGroups is the order of the groups on /services and what is in them
var serviceGroups = []struct {
	Name  string
	Names []string
}{
	{"Panel", []string{"admin", "openpanel", "openpanel_mysql", "openpanel_redis"}},
	{"Websites and DNS", []string{"caddy", "openpanel_dns"}},
	{"Databases and files", []string{"phpmyadmin", "gavran", "openadmin_ftp"}},
	{"Email", []string{"openadmin_mailserver", "openadmin_roundcube", "openadmin_golub"}},
	{"Security", []string{"clamav", "crowdsec", "csf", "lfd", "imunify-antivirus", "fail2ban", "firewalld", "nftables"}},
	{"System", []string{"podman", "docker", "cron", "crond", "ssh", "sshd"}},
}

func serviceGroup(realName string) int {
	for i, g := range serviceGroups {
		if slices.Contains(g.Names, realName) {
			return i
		}
	}
	return len(serviceGroups)
}

// serviceRowView is a row of /services with what is known about it at no extra cost
type serviceRowView struct {
	serviceStatusRow
	Group, Since, Version, LogName string
	Monitored, Unhealthy           bool
}

// podman is socket activated so podman.service is idle most of the time, podman.socket is what really shows it's up (#1055)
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

// systemdStatusesByName is keyed by the configured name, each cron/ssh alias lookup is a systemctl call so they run side by side
func systemdStatusesByName(names []string) map[string]bool {
	units := make([]string, len(names))
	var wg sync.WaitGroup
	for i, name := range names {
		if _, ok := systemdUnitAliases[name]; !ok {
			units[i] = systemdUnitFor(name)
			continue
		}
		wg.Go(func() { units[i] = systemdUnitFor(name) })
	}
	wg.Wait()
	active := systemdActiveRun(units)
	statuses := make(map[string]bool, len(names))
	for i, name := range names {
		statuses[name] = active[units[i]]
	}
	return statuses
}

// swapped in tests
var systemdActiveRun = fetchAllSystemdStatuses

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
	// stopped on purpose, the next scan starts it
	OnDemand bool `json:"on_demand,omitempty"`
}

// status and control only, no version/port details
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
				systemdNames = append(systemdNames, name)
			}
		}
	}

	asJSON := r.URL.Query().Has("json")
	var systemdCache map[string]bool
	var containers map[string]serviceContainer
	var systemdSince map[string]string
	var wg sync.WaitGroup
	wg.Go(func() { containers = serviceContainersRun() })
	wg.Go(func() { systemdCache = systemdStatusesByName(systemdNames) })
	if !asJSON {
		wg.Go(func() { systemdSince = systemdSinceRun(systemdNames) })
	}
	wg.Wait()
	dockerCache := map[string]bool{}
	for name, c := range containers {
		dockerCache[name] = c.Up
	}
	userCount, _, _ := paneldb.GetUserAndPlanCount(s.MySQL)

	statuses := map[string]serviceStatusEntry{}
	for _, svc := range services {
		displayName, _ := svc["name"].(string)
		realName, _ := svc["real_name"].(string)
		serviceType, _ := svc["type"].(string)
		var status *bool
		if serviceType == "docker" {
			status = getServiceStatusFromCache(svc, dockerCache, nil, userCount)
		} else if svc != nil {
			up := systemdCache[realName]
			status = &up
		}

		onDemand := realName == "clamav" && (status == nil || !*status) && clamavStartsOnDemand()
		statuses[displayName] = serviceStatusEntry{RealName: realName, Type: serviceType, Status: status, OnDemand: onDemand}
	}

	if asJSON {
		writeJSON(w, statuses)
		return
	}

	// templates can't branch on a *bool's value, so turn the tri-state into a string first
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
		if entry.OnDemand {
			label = "ondemand"
		}
		views = append(views, serviceStatusRow{Name: name, RealName: entry.RealName, Type: entry.Type, Label: label})
	}
	// map order is random, name order is the default like before
	sortServiceStatuses(views, "name", "asc")
	sortCol, sortDirection := readSort(r, serviceSortKeys)
	sortServiceStatuses(views, sortCol, sortDirection)

	containerLogs := map[string]string{}
	for name, path := range loadLogPaths() {
		containerLogs[path] = name
	}
	monitored, _ := monitoredServices()
	rows := make([]serviceRowView, 0, len(views))
	for _, v := range views {
		row := serviceRowView{serviceStatusRow: v, Since: systemdSince[v.RealName], Monitored: isServiceMonitored(v.RealName, monitored)}
		if v.Type == "docker" {
			c := containers[v.RealName]
			row.Since, row.Version, row.Unhealthy, row.LogName = c.Since, c.Version, c.Unhealthy, containerLogs[v.RealName]
		}
		// a sort the admin asked for is one plain list
		if !r.URL.Query().Has("sort") {
			row.Group = "Other"
			if i := serviceGroup(v.RealName); i < len(serviceGroups) {
				row.Group = serviceGroups[i].Name
			}
		}
		rows = append(rows, row)
	}
	if !r.URL.Query().Has("sort") {
		slices.SortStableFunc(rows, func(a, b serviceRowView) int { return serviceGroup(a.RealName) - serviceGroup(b.RealName) })
	}

	webtemplates.Render(w, "services_status.html", mergeChrome(map[string]interface{}{
		"Statuses":      rows,
		"SortCol":       sortCol,
		"SortDirection": sortDirection,
		"CSRFToken":     csrf.Token(r),
		"Flashes":       auth.PopFlashes(w, r, s.Sessions),
		"BulkActions":   ServicesBulkActions(),
	}, r, "Service status"))
}

// serviceActionMessage is the toast sentence plus details, the raw output shown under Show details, same wording for form posts and polled fetches
func serviceActionMessage(realName, container, action string, success bool, rawMessage string) (message, details, category string) {
	if success {
		// a reload or handover says what it did, the service wasn't restarted
		if action == "restart" && strings.Contains(rawMessage, "without") {
			return strings.TrimSpace(rawMessage), "", "success"
		}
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

// podmanFailureHint turns common podman errors into a sentence that says what's wrong, "" otherwise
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

// in flight start/stop/restart by real_name so ServeActionStatus can answer polls, blocking on the command used to freeze the tab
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

	// the services table sends this header and polls, plain form posts like the mail controls on /emails/settings still block and redirect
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
		if u, err := url.Parse(redirectTo); err == nil && isSameOrigin(r, u) && isLocalPath(u.Path) {
			http.Redirect(w, r, u.Path, http.StatusSeeOther)
			return
		}
	}
	http.Redirect(w, r, "/services", http.StatusSeeOther)
}

// the services table polls this after an async start/stop/restart to swap the wait toast for the result
func (s *Services) ServeActionStatus(w http.ResponseWriter, r *http.Request) {
	realName := r.URL.Query().Get("real_name")

	pendingServiceActionsMu.Lock()
	result, ok := pendingServiceActions[realName]
	var resp serviceActionResult
	if ok {
		resp = *result
	} else {
		// nothing was recorded, the POST never got to handleStatusPost, so report a failure instead of pretending it ran
		resp = serviceActionResult{Done: true, Success: false, Message: "No action was recorded for this service. Please refresh and try again."}
	}
	pendingServiceActionsMu.Unlock()

	writeJSON(w, resp)
}

// isSameOrigin decides if a caller supplied redirect is ok
func isSameOrigin(r *http.Request, target *url.URL) bool {
	return target.Host == "" || target.Host == r.Host
}

// browsers open //host and /\host as another site
func isLocalPath(p string) bool {
	return strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "//") && !strings.Contains(p, "\\")
}

// if this answers the admin service is up
func (s *Services) ServeAdminStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]string{"status": "up"})
}

// monitoredServices is the services= line of notifications.ini, shared with notification_settings.go
func monitoredServices() ([]string, error) {
	raw, err := os.ReadFile(NotificationsConfigPath)
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if list, ok := strings.CutPrefix(strings.TrimSpace(line), "services="); ok {
			return strings.Split(list, ","), nil
		}
	}
	return nil, nil
}

// isServiceMonitored knows the short names notifications.ini uses for three of the containers
func isServiceMonitored(realName string, monitored []string) bool {
	short := map[string]string{"openpanel": "panel", "openpanel_dns": "named", "openpanel_mysql": "mysql"}[realName]
	return slices.ContainsFunc(monitored, func(m string) bool {
		return m == realName || short != "" && strings.Contains(m, short)
	})
}

// ServeMonitored handles GET /services/monitored.
func (s *Services) ServeMonitored(w http.ResponseWriter, r *http.Request) {
	monitored, err := monitoredServices()
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "Config file "+NotificationsConfigPath+" does not exist")
		return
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
		if err := safefile.Write(ServicesConfigPath, pretty, 0644); err != nil {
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

// realManageService handles a smaller docker set than realControlService and falls back to service <name> <action>
func realManageService(serviceName, action string) (bool, string) {
	if action == "restart" {
		if serviceName == "admin" {
			return restartAdmin()
		}
		if ok, msg, handled := gracefulRestartRun(serviceName); handled {
			return ok, msg
		}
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
			return restartAdmin()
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
		// remove a leftover container first, it may be stuck Stopping and compose up -d can't recover that, no-op if there's none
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
			// emptied not removed, the banner checks the content while the openadmin flag only needs to exist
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
