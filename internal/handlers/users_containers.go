package handlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"

	"openadmin/internal/auth"
	"openadmin/internal/paneldb"
	"openadmin/internal/podman"
)

// . and - become _ when turning a container name into an env var name
var containerEnvVarSanitizeRe = regexp.MustCompile(`[.-]`)

var containerLimitValueRe = map[string]*regexp.Regexp{
	"cpu":  regexp.MustCompile(`^[0-9]+(\.[0-9]+)?$`),
	"ram":  regexp.MustCompile(`^[0-9]+(\.[0-9]+)?[gG]?$`),
	"pids": regexp.MustCompile(`^[0-9]+$`),
}

// one resolved port mapping of a service on the #services tab
type composePortView struct {
	HostIP    string
	Published string
	Target    string
}

// one env var of a service, the template's Alpine decides what to mask by key name like the old page
type composeEnvView struct {
	Key   string
	Value string
}

// one service from the user's docker-compose.yml on the #services tab
type composeServiceView struct {
	Name          string
	ContainerName string // falls back to Name when the compose file doesn't set one
	Image         string
	Ports         []composePortView
	Environment   []composeEnvView
	CPULimit      string // raw "cpus" value (e.g. "0.5" or "0"), "" if unset, the template decides what "0" means
	MemoryLimitGB string // memory converted to GB and formatted to 2 decimals, "" if unset or zero
	PIDsLimit     string // raw "pids" value (e.g. "100" or "0"), "" if unset
	// shown when the row is expanded
	Restart     string
	DependsOn   []string
	Volumes     []string
	Networks    []string
	Command     string
	Healthcheck string
}

// composeList reads a compose field that can be a list or a map (depends_on, networks) as sorted names
func composeList(v interface{}) []string {
	var out []string
	switch t := v.(type) {
	case []interface{}:
		for _, x := range t {
			out = append(out, composeStringOrEmpty(x))
		}
	case map[string]interface{}:
		for k := range t {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// composeCommand joins a command or healthcheck test, which compose allows as a string or a list
func composeCommand(v interface{}) string {
	switch t := v.(type) {
	case string:
		return t
	case []interface{}:
		parts := make([]string, 0, len(t))
		for _, x := range t {
			parts = append(parts, composeStringOrEmpty(x))
		}
		return strings.Join(parts, " ")
	}
	return ""
}

func composeVolumes(v interface{}) []string {
	list, _ := v.([]interface{})
	out := make([]string, 0, len(list))
	for _, x := range list {
		switch t := x.(type) {
		case string:
			out = append(out, t)
		case map[string]interface{}:
			line := composeStringOrEmpty(t["source"]) + " → " + composeStringOrEmpty(t["target"])
			if t["source"] == nil {
				line = composeStringOrEmpty(t["target"])
			}
			if ro, _ := t["read_only"].(bool); ro {
				line += " (read-only)"
			}
			out = append(out, line)
		}
	}
	return out
}

// composeStringOrEmpty gives "" for nil instead of apiJSONValueToString's "<nil>"
func composeStringOrEmpty(v interface{}) string {
	if v == nil {
		return ""
	}
	return apiJSONValueToString(v)
}

// compose memory limit to bytes, usually a plain number but 512M style strings too, yaml.v3 gives int not float64 so both, ok false means no limit like the old page
func composeSizeToBytes(v interface{}) (bytes float64, ok bool) {
	switch t := v.(type) {
	case float64:
		return t, t != 0
	case int:
		return float64(t), t != 0
	case int64:
		return float64(t), t != 0
	case string:
		s := strings.TrimSuffix(strings.TrimSpace(strings.ToUpper(t)), "B")
		if s == "" || s == "0" {
			return 0, false
		}
		mult := 1.0
		switch {
		case strings.HasSuffix(s, "G"):
			mult, s = 1<<30, strings.TrimSuffix(s, "G")
		case strings.HasSuffix(s, "M"):
			mult, s = 1<<20, strings.TrimSuffix(s, "M")
		case strings.HasSuffix(s, "K"):
			mult, s = 1<<10, strings.TrimSuffix(s, "K")
		}
		n, err := strconv.ParseFloat(s, 64)
		if err != nil || n == 0 {
			return 0, false
		}
		return n * mult, true
	default:
		return 0, false
	}
}

// resolved compose services for the #services tab sorted by name since maps lose the file order, nil for a missing or broken file so the template says invalid or missing
func composeServicesForUser(mysqlDB *sql.DB, username string) []composeServiceView {
	data, err := apiContainersData(mysqlDB, username)
	if err != nil {
		return nil
	}
	rawServices, _ := data["services"].(map[string]interface{})
	if len(rawServices) == 0 {
		return nil
	}

	views := make([]composeServiceView, 0, len(rawServices))
	for name, raw := range rawServices {
		svc, _ := raw.(map[string]interface{})
		view := composeServiceView{Name: name, ContainerName: name}
		if cn, ok := svc["container_name"].(string); ok && cn != "" {
			view.ContainerName = cn
		}
		if img, ok := svc["image"].(string); ok {
			view.Image = img
		}
		if ports, ok := svc["ports"].([]interface{}); ok {
			for _, p := range ports {
				pm, ok := p.(map[string]interface{})
				if !ok {
					continue
				}
				view.Ports = append(view.Ports, composePortView{
					HostIP:    composeStringOrEmpty(pm["host_ip"]),
					Published: composeStringOrEmpty(pm["published"]),
					Target:    composeStringOrEmpty(pm["target"]),
				})
			}
		}
		if env, ok := svc["environment"].(map[string]interface{}); ok {
			keys := make([]string, 0, len(env))
			for k := range env {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				view.Environment = append(view.Environment, composeEnvView{Key: k, Value: composeStringOrEmpty(env[k])})
			}
		}
		view.Restart = composeStringOrEmpty(svc["restart"])
		view.DependsOn = composeList(svc["depends_on"])
		view.Networks = composeList(svc["networks"])
		view.Volumes = composeVolumes(svc["volumes"])
		view.Command = composeCommand(svc["command"])
		if hc, ok := svc["healthcheck"].(map[string]interface{}); ok {
			test := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(composeCommand(hc["test"]), "CMD-SHELL"), "CMD"))
			if test != "" && test != "NONE" {
				view.Healthcheck = test
				if iv := composeStringOrEmpty(hc["interval"]); iv != "" {
					view.Healthcheck += " (every " + iv + ")"
				}
			}
		}
		if deploy, ok := svc["deploy"].(map[string]interface{}); ok {
			if resources, ok := deploy["resources"].(map[string]interface{}); ok {
				if limits, ok := resources["limits"].(map[string]interface{}); ok {
					view.CPULimit = composeStringOrEmpty(limits["cpus"])
					if b, ok := composeSizeToBytes(limits["memory"]); ok {
						view.MemoryLimitGB = strconv.FormatFloat(b/(1<<30), 'f', 2, 64)
					}
					view.PIDsLimit = composeStringOrEmpty(limits["pids"])
				}
			}
		}
		views = append(views, view)
	}
	sort.Slice(views, func(i, j int) bool { return views[i].Name < views[j].Name })
	return views
}

// splitFileLinesPreserving keeps each line's \n and doesn't add an empty last element like strings.Split does
func splitFileLinesPreserving(content string) []string {
	if content == "" {
		return nil
	}
	parts := strings.SplitAfter(content, "\n")
	if parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	return parts
}

// nonzero exit comes back as *exec.ExitError, swapped in tests
var containerComposeCaptureRun = func(context, dir string, args ...string) (stdout, stderr string, err error) {
	cmd, cmdErr := podman.ComposeCommand(context, args...)
	if cmdErr != nil {
		return "", "", cmdErr
	}
	cmd.Dir = dir
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	runErr := cmd.Run()
	return outBuf.String(), errBuf.String(), runErr
}

// podman-compose config starts python and takes about 0.35s, so its output is kept until the compose file or the .env next to it changes
var composeConfigCache struct {
	mu sync.Mutex
	m  map[string][2]string
}

// mtime and size of the compose file and its .env, ok is false when the compose file is missing
func composeConfigStamp(composePath string) (string, bool) {
	info, err := os.Stat(composePath)
	if err != nil {
		return "", false
	}
	stamp := fmt.Sprintf("%d/%d", info.ModTime().UnixNano(), info.Size())
	if env, err := os.Stat(filepath.Join(filepath.Dir(composePath), ".env")); err == nil {
		stamp += fmt.Sprintf("|%d/%d", env.ModTime().UnixNano(), env.Size())
	}
	return stamp, true
}

// composeConfig is podman-compose -f composePath config, from the cache when nothing changed
func composeConfig(context, dir, composePath string) (string, error) {
	stamp, ok := composeConfigStamp(composePath)
	if ok {
		composeConfigCache.mu.Lock()
		e, hit := composeConfigCache.m[composePath]
		composeConfigCache.mu.Unlock()
		if hit && e[0] == stamp {
			return e[1], nil
		}
	}
	stdout, _, err := containerComposeCaptureRun(context, dir, "-f", composePath, "config")
	if ok && err == nil {
		composeConfigCache.mu.Lock()
		if composeConfigCache.m == nil {
			composeConfigCache.m = map[string][2]string{}
		}
		composeConfigCache.m[composePath] = [2]string{stamp, stdout}
		composeConfigCache.mu.Unlock()
	}
	return stdout, err
}

// any failure counts as not running, a stopped one gets its limits from .env on the next start, swapped in tests
var containerRunningRun = func(context, containerName string) bool {
	cmd, err := podman.Command(context, "inspect", "--type", "container", "--format", "{{.State.Running}}", containerName)
	if err != nil {
		return false
	}
	out, err := cmd.Output()
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

// true for services that size their cache from the container's RAM limit when they start (varnish, redis, mysql...), swapped in tests
var containerSizedAtStart = func(context, containerName string) bool {
	cmd, err := podman.Command(context, "inspect", "--type", "container", "--format", "{{.Config.Entrypoint}} {{.Config.Cmd}}", containerName)
	if err != nil {
		return false
	}
	out, err := cmd.Output()
	return err == nil && strings.Contains(string(out), "/sys/fs/cgroup/memory.max")
}

// runs the podman update for updateContainerRAMOrCPU, swapped in tests
var containerPodmanUpdateRun = func(context, dir string, args []string) error {
	run := func(args []string) (string, error) {
		cmd, err := podman.Command(context, args...)
		if err != nil {
			return "", err
		}
		cmd.Dir = dir
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	out, err := run(args)
	if err != nil && needsNoHealthcheck(out) {
		out, err = run(append([]string{"update", "--no-healthcheck"}, args[1:]...))
	}
	return composeRunError(out, err)
}

// podman 5.x rejects any update on a container with its healthcheck disabled, --no-healthcheck keeps it disabled and gets around that
func needsNoHealthcheck(out string) bool {
	return strings.Contains(out, "healthcheck-timeout must be at least")
}

// restarts just this container without recreating it, swapped in tests
var containerRestartRun = func(context, containerName string) error {
	cmd, err := podman.Command(context, "restart", "-t", "30", containerName)
	if err != nil {
		return err
	}
	out, err := cmd.CombinedOutput()
	return composeRunError(string(out), err)
}

// recreates just this service so it picks up .env, what it depends on (varnish -> webserver -> php) keeps running, errors go straight up unhandled on purpose
func restartContainerCmd(context, containerName string) error {
	path := filepath.Join(containerHomeBase, context)
	_, stderr, err := containerComposeCaptureRun(context, path, "up", "-d", "--no-deps", "--force-recreate", containerName)
	if err != nil {
		return composeRunError(stderr, err)
	}
	syncVarnish(context, containerName)
	return nil
}

// points varnish at the webserver's current IP and keeps the cache, does nothing when the IP is the same
const varnishSyncScript = `set -e
b=$(getent ahostsv4 "$WEB_SERVER" | awk 'NR==1{print $1}')
[ -n "$b" ]
grep -qF "\"$b\"" /etc/varnish/default.vcl && exit 0
cp /etc/varnish/default.vcl.template /etc/varnish/default.vcl
sed -i "s|VARNISH_BACKEND_HOST|$b|g" /etc/varnish/default.vcl
varnishreload`

// runs podman for syncVarnish, swapped in tests
var varnishSyncRun = func(context string, args ...string) error {
	cmd, err := podman.Command(context, args...)
	if err != nil {
		return err
	}
	return cmd.Run()
}

// for after the webserver (re)starts: it gets a new IP every time, varnish only looks it up when it loads the vcl and every uncached page is a 503 until then
func syncVarnish(context, started string) {
	if getUserEnvValue(context, "WEB_SERVER") != started || !containerRunningRun(context, "varnish") {
		return
	}
	if varnishSyncRun(context, "exec", "varnish", "sh", "-c", varnishSyncScript) != nil {
		_ = varnishSyncRun(context, "restart", "-t", "10", "varnish")
	}
}

// removes just this container, one that others depend on can't be removed and stays stopped, swapped in tests
var containerRemoveRun = func(context, containerName string) error {
	cmd, err := podman.Command(context, "rm", "-f", "--ignore", containerName)
	if err != nil {
		return err
	}
	return cmd.Run()
}

// composeRunError puts the last line podman-compose printed into the error, a bare exit status says nothing
func composeRunError(stderr string, err error) error {
	if err == nil {
		return nil
	}
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	if last := strings.TrimSpace(lines[len(lines)-1]); last != "" {
		return fmt.Errorf("%w: %s", err, last)
	}
	return err
}

// either a plain success string or a {"success": false, "message": ...} dict, see updateContainerRAMOrCPU
type containerActionResult struct {
	IsDict  bool
	Success bool
	Message string
	// cpu or ram set to 0, podman update can't lift those so the service needs a restart
	RestartNeeded bool
	Value         string
}

// containerHomeBase is where user contexts keep their compose project, swapped in tests
var containerHomeBase = "/home"

// sets a container's RAM, CPU or PIDs limit, error is only for a failed restart while resetting to unlimited and should be a bare 500
func updateContainerRAMOrCPU(context, containerName, action, value string) (containerActionResult, error) {
	path := filepath.Join(containerHomeBase, context)
	envVar := containerEnvVarSanitizeRe.ReplaceAllString(strings.ToUpper(containerName), "_") + "_" + strings.ToUpper(action)

	lowerAction := strings.ToLower(action)
	if lowerAction != "ram" && lowerAction != "cpu" && lowerAction != "pids" {
		return containerActionResult{IsDict: true, Message: fmt.Sprintf("Unsupported action: %s. Use 'ram', 'cpu', or 'pids'.", action)}, nil
	}

	// the value lands in .env and podman args, so only plain numbers get through
	value = strings.TrimSpace(value)
	if !containerLimitValueRe[lowerAction].MatchString(value) {
		return containerActionResult{IsDict: true, Message: fmt.Sprintf("Invalid %s limit '%s'.", strings.ToUpper(action), value)}, nil
	}

	if lowerAction == "ram" {
		if value != "0" && !strings.HasSuffix(strings.ToUpper(value), "G") {
			value = value + "G"
		}
	}

	envPath := filepath.Join(path, ".env")
	raw, err := readHomeFile(envPath)
	if err != nil {
		return containerActionResult{IsDict: true, Message: fmt.Sprintf(".env file not found at %s", envPath)}, nil
	}

	lines := splitFileLinesPreserving(string(raw))
	found := false
	for i, line := range lines {
		if strings.HasPrefix(line, envVar+"=") {
			lines[i] = envVar + `="` + value + "\"\n"
			found = true
		}
	}
	// the compose file can only read it if it's there, saying "set" and dropping it misled admins
	if !found {
		if n := len(lines); n > 0 && !strings.HasSuffix(lines[n-1], "\n") {
			lines[n-1] += "\n"
		}
		lines = append(lines, envVar+`="`+value+"\"\n")
	}
	if err := writeHomeFile(envPath, []byte(strings.Join(lines, ""))); err != nil {
		return containerActionResult{IsDict: true, Message: fmt.Sprintf("Failed to update .env: %v", err)}, nil
	}
	if lowerAction == "pids" {
		composePath := filepath.Join(path, "docker-compose.yml")
		if compose, err := readHomeFile(composePath); err == nil {
			if fixed, changed := pidsFromEnv(string(compose), containerName, envVar); changed {
				writeHomeFile(composePath, []byte(fixed))
			}
		}
	}

	unlimited := value == "0" || value == "0G"
	if containerRunningRun(context, containerName) {
		var updateArgs []string
		switch {
		case unlimited && lowerAction != "pids":
			// podman update ignores 0 and rejects -1 for these, the .env is saved and a restart picks it up
			msg := fmt.Sprintf("%s limit for %s set to unlimited, restart the service to apply it.", strings.ToUpper(action), containerName)
			return containerActionResult{Message: msg, RestartNeeded: true, Value: value}, nil
		case lowerAction == "ram":
			updateArgs = []string{"update", "--memory-swap", value, "--memory", value, containerName}
		case lowerAction == "pids":
			pids := value
			if unlimited {
				pids = "-1"
			}
			updateArgs = []string{"update", "--pids-limit", pids, containerName}
		default:
			updateArgs = []string{"update", "--cpus", value, containerName}
		}
		if err := containerPodmanUpdateRun(context, path, updateArgs); err != nil {
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				return containerActionResult{IsDict: true, Message: fmt.Sprintf("Podman command failed: %v", err)}, nil
			}
			return containerActionResult{IsDict: true, Message: fmt.Sprintf("Unexpected error: %v", err)}, nil
		}
		if lowerAction == "ram" && containerSizedAtStart(context, containerName) {
			if err := containerRestartRun(context, containerName); err != nil {
				return containerActionResult{IsDict: true, Message: fmt.Sprintf("The RAM limit is saved, but %s could not be restarted to use it: %v", containerName, err)}, nil
			}
		}
	}

	var message string
	if unlimited {
		message = fmt.Sprintf("%s limits for container %s removed and set to unlimited", strings.ToUpper(action), containerName)
	} else {
		message = fmt.Sprintf("Max %s for container %s set to %s", strings.ToUpper(action), containerName, value)
	}
	return containerActionResult{IsDict: false, Message: message, Value: value}, nil
}

// startStopResult is start_or_stop_container's always-a-dict return shape.
type startStopResult struct {
	Success bool
	Message string
}

// startOrStopContainer starts or stops a container via podman-compose.
func startOrStopContainer(context, containerName, action string, pull bool) startStopResult {
	path := "/home/" + context
	var args []string
	switch action {
	case "activate":
		args = []string{"up", "-d", containerName}
		if pull {
			args = append([]string{"--pull"}, args...)
		}
	case "deactivate":
		// not down, it also takes what the service depends on
		args = []string{"stop", containerName}
	default:
		return startStopResult{Success: false, Message: "Invalid action: " + action}
	}

	stdout, stderr, err := containerComposeCaptureRun(context, path, args...)
	if action == "deactivate" && containerRemoveRun(context, containerName) == nil {
		// compose can't stop a service that's no longer in the file, removing its container is enough
		err = nil
	}
	if err != nil {
		if _, ok := err.(*exec.ExitError); ok {
			return startStopResult{Success: false, Message: "Command failed with error:\n" + stderr}
		}
		return startStopResult{Success: false, Message: "Unexpected error: " + err.Error()}
	}
	if action == "activate" {
		syncVarnish(context, containerName)
	}
	message := stdout
	if message == "" {
		message = fmt.Sprintf("Container '%s' %sd successfully.", containerName, action)
	}
	return startStopResult{Success: true, Message: message}
}

// doesn't strip SUSPENDED_ before the ownership check, like the rest of this file
func (u *Users) ServeManageContainer(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	action := r.PathValue("action")
	containerName := r.PathValue("container_name")
	currentUser := auth.CurrentUser(r)

	if !paneldb.CheckIfOwnerForUser(u.MySQL, username, currentUser.Username, currentUser.Role) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	switch action {
	case "start", "stop", "restart", "cpu", "ram", "pids":
	default:
		http.Error(w, "Invalid action", http.StatusBadRequest)
		return
	}
	// podman would read it as an option
	if strings.HasPrefix(containerName, "-") {
		http.Error(w, "Invalid container name", http.StatusBadRequest)
		return
	}

	context, _ := queryContextByUsername(u.MySQL, username)
	ajax := r.Header.Get("X-Requested-With") == "XMLHttpRequest"

	switch action {
	case "cpu", "ram", "pids":
		value := r.PostFormValue("value")
		result, err := updateContainerRAMOrCPU(context, containerName, action, value)
		if ajax {
			if err != nil {
				writeJSONStatus(w, http.StatusInternalServerError, map[string]interface{}{"success": false, "error": err.Error()})
				return
			}
			if result.IsDict && !result.Success {
				writeJSONStatus(w, http.StatusBadRequest, map[string]interface{}{"success": false, "error": result.Message})
				return
			}
			writeJSONStatus(w, http.StatusOK, map[string]interface{}{
				"success": true, "message": result.Message, "restart_needed": result.RestartNeeded, "value": result.Value,
			})
			return
		}
		if err != nil {
			// a failed restart while resetting to unlimited is a bare 500, no flash
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		switch {
		case result.IsDict && !result.Success:
			auth.AddFlash(w, r, u.Sessions, result.Message, "error")
		case result.IsDict:
			// never happens since success is always a plain string, kept to match the IsDict branches
			auth.AddFlash(w, r, u.Sessions, result.Message, "success")
		default:
			auth.AddFlash(w, r, u.Sessions, result.Message, "info")
		}

	case "restart":
		if ajax {
			if err := restartContainerCmd(context, containerName); err != nil {
				writeJSONStatus(w, http.StatusInternalServerError, map[string]interface{}{"success": false, "error": "Failed to restart " + containerName + ": " + err.Error()})
				return
			}
			writeJSONStatus(w, http.StatusOK, map[string]interface{}{"success": true, "message": "Container '" + containerName + "' restarted successfully."})
			return
		}
		if err := restartContainerCmd(context, containerName); err != nil {
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		auth.AddFlash(w, r, u.Sessions, "Container '"+containerName+"' restarted successfully.", "success")

	default: // start, stop
		actionType := "deactivate"
		if action == "start" {
			actionType = "activate"
		}
		result := startOrStopContainer(context, containerName, actionType, false)
		category := "error"
		if result.Success {
			category = "success"
		}
		auth.AddFlash(w, r, u.Sessions, result.Message, category)
	}

	http.Redirect(w, r, "/users/"+username+"#services", http.StatusSeeOther)
}

// podman stats --all --no-stream as JSON lines, exit code checked by hand, swapped in tests
var containerStatsRun = func(context string) (stdout string, exitCode int, err error) {
	cmd, cmdErr := podman.Command(context, "stats", "--all", "--no-stream", "--format", "{{json .}}")
	if cmdErr != nil {
		return "", 0, cmdErr
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	runErr := cmd.Run()
	if runErr != nil {
		if exitErr, ok := runErr.(*exec.ExitError); ok {
			return outBuf.String(), exitErr.ExitCode(), nil
		}
		return "", 0, runErr
	}
	return outBuf.String(), 0, nil
}

// every container with its state, exit code and status, swapped in tests
var containerStatesRun = func(context string) (string, error) {
	cmd, err := podman.Command(context, "ps", "--all", "--format", "{{.Names}}\t{{.State}}\t{{.ExitCode}}\t{{.Status}}")
	if err != nil {
		return "", err
	}
	out, err := cmd.Output()
	return string(out), err
}

// containerStates is on, off, failed, restarting or unhealthy for each container, empty when podman doesn't answer
func containerStates(context string) map[string]string {
	out, err := containerStatesRun(context)
	states := map[string]string{}
	if err != nil {
		return states
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.SplitN(strings.TrimRight(line, "\r"), "\t", 4)
		if len(f) < 4 {
			continue
		}
		state, code := "off", f[2]
		switch {
		case f[1] == "restarting":
			state = "restarting"
		case f[1] == "running" && strings.Contains(f[3], "(unhealthy)"):
			state = "unhealthy"
		case f[1] == "running":
			state = "on"
		// 137 and 143 are a container that was stopped
		case f[1] == "exited" && code != "0" && code != "137" && code != "143":
			state = "failed"
		}
		states[f[0]] = state
	}
	return states
}

// false for both failed to run and nonzero exit, either is a 500, bad JSON lines are skipped
func getAllContainersStats(context string) ([]json.RawMessage, bool) {
	stdout, exitCode, err := containerStatsRun(context)
	if err != nil || exitCode != 0 {
		return nil, false
	}
	trimmed := strings.TrimSpace(stdout)
	stats := []json.RawMessage{}
	if trimmed == "" {
		return stats, true
	}
	for _, line := range strings.Split(trimmed, "\n") {
		if json.Valid([]byte(line)) {
			stats = append(stats, json.RawMessage(line))
		}
	}
	return stats, true
}

// ServeContainersStats handles GET /containers/stats/{username}.
func (u *Users) ServeContainersStats(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	currentUser := auth.CurrentUser(r)

	if !paneldb.CheckIfOwnerForUser(u.MySQL, username, currentUser.Username, currentUser.Role) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	context, _ := queryContextByUsername(u.MySQL, username)
	states := make(chan map[string]string, 1)
	go func() { states <- containerStates(context) }()
	stats, ok := getAllContainersStats(context)
	if !ok {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]string{"error": "Could not retrieve container stats"})
		return
	}
	writeJSON(w, map[string]interface{}{"container_stats": stats, "container_states": <-states})
}

// containerInspectRun is swapped in tests, it returns podman inspect's json for one container
var containerInspectRun = func(context, containerName string) ([]byte, error) {
	cmd, err := podman.Command(context, "inspect", "--type", "container", containerName)
	if err != nil {
		return nil, err
	}
	return cmd.Output()
}

// containerRuntimeInfo is what the expanded #services row shows about the running container
type containerRuntimeInfo struct {
	Exists       bool              `json:"exists"`
	Status       string            `json:"status"`
	Health       string            `json:"health"`
	StartedAt    string            `json:"started_at"`
	FinishedAt   string            `json:"finished_at"`
	ExitCode     int               `json:"exit_code"`
	RestartCount int               `json:"restart_count"`
	OOMKilled    bool              `json:"oom_killed"`
	Created      string            `json:"created"`
	ImageID      string            `json:"image_id"`
	ImageName    string            `json:"image_name"`
	IPs          map[string]string `json:"ips"`
	Mounts       []string          `json:"mounts"`
}

func parseContainerInspect(raw []byte) containerRuntimeInfo {
	var list []struct {
		Created   string
		Image     string
		ImageName string
		State     struct {
			Status     string
			StartedAt  string
			FinishedAt string
			ExitCode   int
			OOMKilled  bool
			Health     *struct{ Status string }
		}
		RestartCount    int
		NetworkSettings struct {
			Networks map[string]struct{ IPAddress string }
		}
		Mounts []struct {
			Type        string
			Name        string
			Source      string
			Destination string
			RW          bool
		}
	}
	if json.Unmarshal(raw, &list) != nil || len(list) == 0 {
		return containerRuntimeInfo{}
	}
	c := list[0]
	info := containerRuntimeInfo{
		Exists: true, Status: c.State.Status, StartedAt: c.State.StartedAt, FinishedAt: c.State.FinishedAt,
		ExitCode: c.State.ExitCode, OOMKilled: c.State.OOMKilled, RestartCount: c.RestartCount,
		Created: c.Created, ImageName: c.ImageName, IPs: map[string]string{}, Mounts: []string{},
	}
	if len(c.Image) > 12 {
		info.ImageID = c.Image[:12]
	}
	if c.State.Health != nil {
		info.Health = c.State.Health.Status
	}
	for name, n := range c.NetworkSettings.Networks {
		info.IPs[name] = n.IPAddress
	}
	for _, m := range c.Mounts {
		src := m.Source
		if m.Type == "volume" && m.Name != "" {
			src = m.Name
		}
		line := src + " → " + m.Destination
		if !m.RW {
			line += " (read-only)"
		}
		info.Mounts = append(info.Mounts, line)
	}
	return info
}

// ServeContainerInspect handles GET /containers/{username}/inspect/{container_name} for the expanded #services row
func (u *Users) ServeContainerInspect(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	currentUser := auth.CurrentUser(r)
	if !paneldb.CheckIfOwnerForUser(u.MySQL, username, currentUser.Username, currentUser.Role) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}
	// podman would read --out=<file> as an option
	if !terminalNameRe.MatchString(r.PathValue("container_name")) {
		http.Error(w, "Invalid container name", http.StatusBadRequest)
		return
	}
	context, _ := queryContextByUsername(u.MySQL, username)
	raw, err := containerInspectRun(context, r.PathValue("container_name"))
	if err != nil {
		// not created yet or removed, the row still shows what compose says
		writeJSON(w, containerRuntimeInfo{})
		return
	}
	writeJSON(w, parseContainerInspect(raw))
}
