// This file implements the domain/port/proxy/dev-mode general settings
// page.
package handlers

import (
	"database/sql"
	"net/http"
	"openadmin/internal/bootstrap"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"

	"openadmin/internal/auth"
	"openadmin/internal/cluster"
	"openadmin/internal/webtemplates"
)

// General bundles the /settings/general handler.
type General struct {
	Sessions *auth.Manager
	MySQL    *sql.DB
	// read once at startup on purpose, after toggling dev mode the page keeps the old value until OpenAdmin restarts, the restart flag only asks for it
	DevMode bool
}

var generalPortRe = regexp.MustCompile(`^[0-9]{1,5}$`)

// always read fresh, swapped in tests so opencli never runs
var (
	generalOpenpanelPortRun = func() (string, error) {
		out, err := exec.Command("opencli", "port").Output()
		return strings.TrimSpace(string(out)), err
	}
	generalOpenadminPortRun = func() (string, error) {
		out, err := exec.Command("opencli", "admin", "port").Output()
		return strings.TrimSpace(string(out)), err
	}
	generalAdminDomainRun = func() (string, error) {
		out, err := exec.Command("opencli", "domain").Output()
		return strings.TrimSpace(string(out)), err
	}
	generalOpenpanelProxyRun = func() (string, error) {
		out, err := exec.Command("opencli", "proxy").Output()
		return strings.TrimSpace(string(out)), err
	}
	generalHostnameRun = func() (string, error) {
		out, err := exec.Command("hostname").Output()
		return strings.TrimSpace(string(out)), err
	}

	generalSetOpenpanelPortRun = func(port string) { _ = exec.Command("opencli", "port", "set", port, "--no-restart").Run() }
	generalSetDomainRun        = func(domain string) { _ = exec.Command("opencli", "domain", "set", domain, "--no-restart").Run() }
	generalSetDevModeRun       = func(value string) { _ = exec.Command("opencli", "config", "update", "dev_mode", value).Run() }
	// what openpanel.config has now, the startup value lags until the restart and turning it back off was ignored
	generalSavedDevModeRun = func() (on bool, ok bool) { return bootstrap.IsDevMode(), true }
	generalSetAdminPortRun = func(port string) { _ = exec.Command("opencli", "admin", "port", port, "--no-restart").Run() }
	generalSetProxyRun     = func(proxy string) { _ = exec.Command("opencli", "proxy", "set", proxy, "--no-restart").Run() }
)

// restart flag paths, vars for tests
var (
	GeneralOpenpanelRestartFlagPath = "/root/openpanel_restart_needed"
	GeneralOpenadminRestartFlagPath = "/root/openadmin_restart_needed"
)

func generalValidatedPort(raw string, err error, fallback string) string {
	if err != nil || !generalPortRe.MatchString(raw) {
		return fallback
	}
	n, convErr := strconv.Atoi(raw)
	if convErr != nil || n < 0 || n > 65535 {
		return fallback
	}
	return raw
}

func generalOpenpanelPort() string {
	raw, err := generalOpenpanelPortRun()
	return generalValidatedPort(raw, err, "2083")
}

func generalOpenadminPort() string {
	raw, err := generalOpenadminPortRun()
	return generalValidatedPort(raw, err, "2087")
}

func generalAdminDomain() string {
	raw, err := generalAdminDomainRun()
	if err != nil {
		return ""
	}
	return raw
}

func generalOpenpanelProxy() string {
	raw, err := generalOpenpanelProxyRun()
	if err != nil {
		return "openpanel"
	}
	return raw
}

func generalHostname() string {
	if h, err := os.Hostname(); err == nil && h != "" {
		return h
	}
	h, _ := generalHostnameRun()
	return h
}

// generalSSLStatus is autossl, custom ssl or "" for the panel domain, opencli if it manages the domain, else the main Caddyfile's tls line like ServeSSL does
func generalSSLStatus(domain string) string {
	if domain == "" || !isDomain(domain) {
		return ""
	}
	if domainConfMissingOrEmpty(domain) {
		setting, _, found := caddyfileDomainSSLInfo(domain)
		if !found {
			return ""
		}
		return setting
	}
	stdout, _, exitCode, err := opencliSSLRun(domain, "status")
	if err != nil || exitCode != 0 {
		return ""
	}
	return strings.ToLower(strings.TrimSpace(stdout))
}

// ServeGeneral handles GET/POST /settings/general.
func (g *General) ServeGeneral(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		r.ParseForm()

		var changes []string
		openpanelChanged, openpanelPortChanged := false, false
		openadminRestartNeeded := false

		forceDomain := r.PostFormValue("force_domain")
		adminPortValue := r.PostFormValue("2087_port")
		openpanelPortValue := r.PostFormValue("2083_port")
		openpanelProxy := r.PostFormValue("openpanel_proxy")

		adminPort := 2087
		if adminPortValue != "" {
			if n, err := strconv.Atoi(adminPortValue); err == nil {
				adminPort = n
			}
		}
		openpanelPort := 2083
		if openpanelPortValue != "" {
			if n, err := strconv.Atoi(openpanelPortValue); err == nil {
				openpanelPort = n
			}
		}

		forceDomainCurrentValue := generalAdminDomain()
		openpanelPortCurrentValue, _ := strconv.Atoi(generalOpenpanelPort())

		if openpanelPort != openpanelPortCurrentValue {
			generalSetOpenpanelPortRun(strconv.Itoa(openpanelPort))
			changes = append(changes, "user-panel port")
			openpanelPortChanged = true
		}

		if forceDomain != "" && forceDomainCurrentValue != forceDomain {
			generalSetDomainRun(forceDomain)
			changes = append(changes, "domain")
			openpanelChanged = true
			openadminRestartNeeded = true
		}

		devModeNewValue := r.PostFormValue("dev_mode")
		devModeCurrent := "off"
		if g.savedDevMode() {
			devModeCurrent = "on"
		}
		if (devModeCurrent == "on" && devModeNewValue == "off") || (devModeCurrent == "off" && devModeNewValue == "on") {
			generalSetDevModeRun(devModeNewValue)
			changes = append(changes, "dev_mode")
			openpanelChanged = true
			openadminRestartNeeded = true
		}

		if saveUsageStats(r.PostFormValue("usage_stats")) {
			changes = append(changes, "usage_stats")
			openpanelChanged = true
		}
		if saveUsageShare(r.PostFormValue("usage_stats"), r.PostFormValue("usage_stats_share")) {
			changes = append(changes, "usage_stats_share")
		}

		openadminPortCurrentValue, _ := strconv.Atoi(generalOpenadminPort())
		if adminPort != openadminPortCurrentValue {
			generalSetAdminPortRun(strconv.Itoa(adminPort))
			changes = append(changes, "admin-panel port")
			openadminRestartNeeded = true
		}

		// only run opencli proxy set and restart when the value changed, not on every POST
		newProxy := openpanelProxy
		if newProxy == "" {
			newProxy = "openpanel"
		}
		if newProxy != generalOpenpanelProxy() {
			generalSetProxyRun(newProxy)
			changes = append(changes, "proxy")
			openadminRestartNeeded = true
		}

		// the port is mapped when the container is created, a reload is enough for the rest
		if openpanelPortChanged {
			panelRestartNeeded(GeneralOpenpanelRestartFlagPath)
		} else if openpanelChanged {
			applyPanelSettings(GeneralOpenpanelRestartFlagPath)
		}
		if openadminRestartNeeded {
			os.WriteFile(GeneralOpenadminRestartFlagPath, []byte("Restart needed"), 0644)
		}

		if len(changes) > 0 {
			auth.AddFlash(w, r, g.Sessions, "Settings updated: "+strings.Join(changes, ", "), "success")
		} else {
			auth.AddFlash(w, r, g.Sessions, "No changes made.", "info")
		}
		if redirectAfterSave(w, r) {
			return
		}
	}

	// the template gets raw on/off and converts it for the Alpine toggle itself
	devModeStr := "off"
	if g.savedDevMode() {
		devModeStr = "on"
	}

	forceDomain := generalAdminDomain()
	data := map[string]interface{}{
		"ServerHostname":      generalHostname(),
		"Port":                generalOpenpanelPort(),
		"AdminPort":           generalOpenadminPort(),
		"Proxy":               generalOpenpanelProxy(),
		"ForceDomain":         forceDomain,
		"ForceDomainIsDomain": isDomain(forceDomain),
		"SSLCurrentSetting":   generalSSLStatus(forceDomain),
		"DevMode":             devModeStr,
		"UsageStats":          usageStatsValue(),
		"UsageShare":          usageShareValue(),
	}
	if ClusterManager != nil {
		if st := ClusterManager.State(); st.Role == cluster.RoleSlave {
			data["ClusterMaster"] = st.MasterName
		}
	}

	if r.URL.Query().Get("output") == "json" {
		writeJSON(w, data)
		return
	}

	data["UsageOptedOut"] = usageOptOuts(g.MySQL)
	data["Flashes"] = auth.PopFlashes(w, r, g.Sessions)
	merged := mergeChrome(data, r, "General Settings")
	// mergeChrome's site-wide DevMode bool would overwrite this page's on/off value
	merged["DevMode"] = devModeStr
	webtemplates.Render(w, "settings_general.html", merged)
}

// savedDevMode is the dev_mode value in openpanel.config, falling back to the startup value
func (g *General) savedDevMode() bool {
	if on, ok := generalSavedDevModeRun(); ok {
		return on
	}
	return g.DevMode
}
