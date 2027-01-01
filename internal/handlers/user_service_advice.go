package handlers

import (
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// UserHomeBase / UserCoreUsersDir are where a user's .env, vhosts and per-account markers live
var (
	UserHomeBase     = "/home"
	UserCoreUsersDir = "/etc/openpanel/openpanel/core/users"
)

const newAccountFor = 48 * time.Hour

var phpFPMNameRe = regexp.MustCompile(`^php-fpm-(\d+\.\d+)$`)

// userServiceState is everything the services tab advice looks at, gathered once per page load
type userServiceState struct {
	WebServer, DefaultPHP string
	// domain -> php version from its vhost, empty when the vhost has none
	DomainPHP    map[string]string
	Services     []string
	Running      map[string]bool
	AdminBackups bool
	// NewAccount is on for the first 48 hours, nobody has set up backups yet
	NewAccount bool
}

// isNewAccount is false when the date can't be read, so the advice still shows
func isNewAccount(registered string) bool {
	t, ok := parsePanelTime(registered)
	return ok && time.Since(t) < newAccountFor
}

func readUserEnvValue(path, key string) string {
	raw, err := readHomeFile(path)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if ok && strings.TrimSpace(k) == key {
			return strings.Trim(strings.TrimSpace(v), `"'`)
		}
	}
	return ""
}

var vhostPHPRe = regexp.MustCompile(`php-fpm-(\d+\.\d+)`)

// readDomainPHPVersions reads the php-fpm-X.Y each domain's vhost points to, same as opencli php-domain does
func readDomainPHPVersions(vhostDir string) map[string]string {
	out := map[string]string{}
	entries, err := os.ReadDir(vhostDir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".conf") {
			continue
		}
		raw, err := readHomeFile(filepath.Join(vhostDir, e.Name()))
		if err != nil {
			continue
		}
		version := ""
		if m := vhostPHPRe.FindSubmatch(raw); m != nil {
			version = string(m[1])
		}
		out[strings.TrimSuffix(e.Name(), ".conf")] = version
	}
	return out
}

// userServiceStateRun is swapped out in tests
var userServiceStateRun = func(db *sql.DB, username string, services []composeServiceView) userServiceState {
	ctx, err := queryContextByUsername(db, username)
	if err != nil || ctx == "" {
		ctx = username
	}
	home := filepath.Join(UserHomeBase, ctx)
	st := userServiceState{
		WebServer:  readUserEnvValue(filepath.Join(home, ".env"), "WEB_SERVER"),
		DefaultPHP: readUserEnvValue(filepath.Join(home, ".env"), "DEFAULT_PHP_VERSION"),
		DomainPHP:  readDomainPHPVersions(filepath.Join(home, "docker-data", "volumes", ctx+"_webserver_data", "_data")),
	}
	for _, s := range services {
		st.Services = append(st.Services, s.ContainerName)
	}
	if out, err := podmanRunContextRun(ctx, "ps", "--format", "{{.Names}}"); err == nil {
		st.Running = map[string]bool{}
		for _, name := range strings.Fields(out) {
			st.Running[name] = true
		}
	}
	_, flagErr := os.Stat(filepath.Join(UserCoreUsersDir, ctx, "admin.backups"))
	st.AdminBackups = flagErr == nil
	return st
}

// serviceNotes collects messages about services, the same message about several of them becomes one
type serviceNotes struct {
	keys  []string
	names map[string][]string
	one   map[string]string
}

// add takes the message for one service and for more of them, without the name it starts with
func (n *serviceNotes) add(name, one, many string) {
	if n.names == nil {
		n.names, n.one = map[string][]string{}, map[string]string{}
	}
	if n.names[many] == nil {
		n.keys, n.one[many] = append(n.keys, many), one
	}
	n.names[many] = append(n.names[many], name)
}

func (n *serviceNotes) list() []string {
	var out []string
	for _, many := range n.keys {
		names := n.names[many]
		if last := len(names) - 1; last > 0 {
			out = append(out, strings.Join(names[:last], ", ")+" and "+names[last]+" "+many)
		} else {
			out = append(out, names[0]+" "+n.one[many])
		}
	}
	return out
}

// adviseUserServices turns the state into the recommendations shown on the services tab
func adviseUserServices(username string, st userServiceState) []string {
	var out []string
	has := map[string]bool{}
	for _, s := range st.Services {
		has[s] = true
	}
	ws := strings.ToLower(st.WebServer)

	if len(st.DomainPHP) > 0 && st.Running != nil && ws != "" && has[ws] && !st.Running[ws] {
		out = append(out, fmt.Sprintf("The %s webserver isn't running, so this user's %d domain(s) are down. Recommended: start %s.", ws, len(st.DomainPHP), ws))
	}

	var runningPHP []string
	for name := range st.Running {
		if m := phpFPMNameRe.FindStringSubmatch(name); m != nil {
			runningPHP = append(runningPHP, m[1])
		}
	}
	sort.Strings(runningPHP)

	if ws == "openlitespeed" || ws == "litespeed" {
		name := map[string]string{"openlitespeed": "OpenLiteSpeed", "litespeed": "LiteSpeed"}[ws]
		var notes serviceNotes
		for _, v := range runningPHP {
			notes.add("php-fpm-"+v, fmt.Sprintf("isn't needed, %s uses its own LSPHP inside the same container. Recommended: stop php-fpm-%s.", name, v),
				fmt.Sprintf("aren't needed, %s uses its own LSPHP inside the same container. Recommended: stop them.", name))
		}
		out = append(out, notes.list()...)
	} else if len(st.DomainPHP) > 0 {
		used := map[string][]string{}
		for domain, v := range st.DomainPHP {
			if v != "" {
				used[v] = append(used[v], domain)
			}
		}
		var unused serviceNotes
		for _, v := range runningPHP {
			if len(used[v]) == 0 && v != st.DefaultPHP {
				unused.add("php-fpm-"+v, fmt.Sprintf("is running but no domain uses it and it isn't the default PHP version. Recommended: stop php-fpm-%s.", v),
					"are running but no domain uses them and none of them is the default PHP version. Recommended: stop them.")
			}
		}
		out = append(out, unused.list()...)
		if st.DefaultPHP != "" && len(used) > 0 && len(used[st.DefaultPHP]) == 0 {
			// suggest the version most domains already use
			best := ""
			for v, domains := range used {
				if best == "" || len(domains) > len(used[best]) || (len(domains) == len(used[best]) && compareVersionTags(v, best) > 0) {
					best = v
				}
			}
			msg := fmt.Sprintf("No domain uses the default PHP %s, %d domain(s) use PHP %s. Recommended: set PHP %s as the default with opencli php-default %s --update %s", st.DefaultPHP, len(used[best]), best, best, username, best)
			if st.Running[fmt.Sprintf("php-fpm-%s", st.DefaultPHP)] {
				msg += fmt.Sprintf(", then stop php-fpm-%s to save resources", st.DefaultPHP)
			}
			out = append(out, msg+".")
		}
	}

	if !st.AdminBackups && !st.NewAccount && has["backup"] && st.Running != nil && !st.Running["backup"] {
		out = append(out, "Backups aren't configured for this user: the backup service isn't running and backups aren't admin-configured.")
	}
	return out
}

// adviseServiceLimits flags service limits above the plan (the plan is the ceiling) or above the server itself (the container can't start), 0 is unlimited
func adviseServiceLimits(services []composeServiceView, planName, planCPU, planRAM string, host thresholdHost) []string {
	pCPU, pRAM := parseCPULimit(planCPU), parseRAMLimitGB(planRAM)
	var notes serviceNotes
	for _, s := range services {
		cpu, _ := strconv.ParseFloat(strings.TrimSpace(s.CPULimit), 64)
		ram, _ := strconv.ParseFloat(strings.TrimSpace(s.MemoryLimitGB), 64)
		switch {
		case cpu > 0 && host.Cores > 0 && cpu > float64(host.Cores):
			notes.add(s.ContainerName, fmt.Sprintf("can't be started with a CPU limit of %s, the server has %d CPU cores. Set it under %d.", formatLimit(cpu), host.Cores, host.Cores), fmt.Sprintf("can't be started with a CPU limit of %s, the server has %d CPU cores. Set them under %d.", formatLimit(cpu), host.Cores, host.Cores))
		case cpu > 0 && pCPU > 0 && cpu > pCPU:
			notes.add(s.ContainerName, fmt.Sprintf("has a CPU limit of %s, above the %s plan's %s CPU. The plan limit is the ceiling, so it can't use more than %s.", formatLimit(cpu), planName, formatLimit(pCPU), formatLimit(pCPU)), fmt.Sprintf("have a CPU limit of %s, above the %s plan's %s CPU. The plan limit is the ceiling, so they can't use more than %s.", formatLimit(cpu), planName, formatLimit(pCPU), formatLimit(pCPU)))
		}
		switch {
		case ram > 0 && host.RAMGB > 0 && ram > host.RAMGB:
			notes.add(s.ContainerName, fmt.Sprintf("can't be started with a memory limit of %s GB, the server has %.1f GB RAM. Set it under %.1f GB.", formatLimit(ram), host.RAMGB, host.RAMGB), fmt.Sprintf("can't be started with a memory limit of %s GB, the server has %.1f GB RAM. Set them under %.1f GB.", formatLimit(ram), host.RAMGB, host.RAMGB))
		case ram > 0 && pRAM > 0 && ram > pRAM:
			notes.add(s.ContainerName, fmt.Sprintf("has a memory limit of %s GB, above the %s plan's %s GB. The plan limit is the ceiling, so it can't use more than %s GB.", formatLimit(ram), planName, formatLimit(pRAM), formatLimit(pRAM)), fmt.Sprintf("have a memory limit of %s GB, above the %s plan's %s GB. The plan limit is the ceiling, so they can't use more than %s GB.", formatLimit(ram), planName, formatLimit(pRAM), formatLimit(pRAM)))
		}
	}
	return notes.list()
}
