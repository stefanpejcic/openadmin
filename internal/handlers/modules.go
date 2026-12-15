// This file implements the enable/disable module checklist and its
// docker-compose service toggling side effects.
package handlers

import (
	"encoding/json"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/config"
	"openadmin/internal/podman"
	"openadmin/internal/webtemplates"
)

// Modules bundles the /settings/modules handler.
type Modules struct {
	Sessions *auth.Manager
}

// own vars instead of sharing with general.go and limits.go
var (
	ModulesConfigFilePath           = "/etc/openpanel/openpanel/conf/openpanel.config"
	ModulesFeaturesJSONPath         = "/etc/openpanel/openadmin/config/features.json"
	ModulesDockerComposePath        = "/root/docker-compose.yml"
	ModulesRndcKeyPath              = "/etc/bind/rndc.key"
	ModulesOpenpanelRestartFlagPath = "/root/openpanel_restart_needed"
)

// fire and forget, output dropped, swapped in tests
var modulesRndcGenRun = func() {
	cmd, err := podman.Command("default", "run", "--rm", "-v", "/etc/bind/:/etc/bind/",
		"--entrypoint=/bin/sh", "ubuntu/bind9:latest", "-c",
		"rndc-confgen -a -A hmac-sha256 -b 256 -c /etc/bind/rndc.key")
	if err != nil {
		return
	}
	_ = cmd.Start() // fire-and-forget; we don't wait for or track this process
}

// adds or removes serviceName in notifications.ini services= through the same opencli path as the notifications page, writes only on change
func setNotificationServiceMonitored(serviceName string, monitored bool) {
	notifConfig := config.Load(NotificationsConfigPath)
	var services []string
	present := false
	for _, s := range strings.Split(notifConfig.Get("DEFAULT", "services", ""), ",") {
		s = strings.TrimSpace(s)
		if s == "" || !notifServiceNameRe.MatchString(s) {
			continue
		}
		if s == serviceName {
			present = true
			if !monitored {
				continue
			}
		}
		services = append(services, s)
	}
	if monitored && !present {
		services = append(services, serviceName)
	} else if present == monitored {
		return // already in the desired state
	}
	runOpenCLINotificationUpdate("services", strings.Join(services, ","))
}

// comments or uncomments the - service_name line in docker-compose
func updateServiceInDockerCompose(serviceName string, enable bool) {
	raw, err := os.ReadFile(ModulesDockerComposePath)
	if err != nil {
		return
	}

	escaped := regexp.QuoteMeta(serviceName)
	var pattern *regexp.Regexp
	var replacement string
	if enable {
		pattern = regexp.MustCompile(`(?m)^(\s*)#\s*-\s*` + escaped)
		replacement = "${1}- " + serviceName
	} else {
		pattern = regexp.MustCompile(`(?m)^(\s*)-\s*` + escaped)
		replacement = "${1}# - " + serviceName
	}

	newContent := pattern.ReplaceAllString(string(raw), replacement)
	os.WriteFile(ModulesDockerComposePath, []byte(newContent), 0644)
}

// enabledModulesCache keeps the parsed enabled_modules until openpanel.config changes, every page's menu needs it
var enabledModulesCache fileCache[[]string]

func modulesEnabledList(configPath string) []string {
	mods, ok := enabledModulesCache.get(configPath, parseEnabledModules)
	if !ok || mods == nil {
		return nil
	}
	// a copy, callers are free to change theirs
	return append([]string(nil), mods...)
}

func parseEnabledModules(configPath string) []string {
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "enabled_modules=") {
			continue
		}
		value := strings.TrimPrefix(trimmed, "enabled_modules=")
		value = strings.Trim(value, `"`)
		if value == "" {
			return nil
		}
		return strings.Split(value, ",")
	}
	return nil
}

// ServeModules handles GET/POST /settings/modules.
func (m *Modules) ServeModules(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		r.ParseForm()

		// PostForm is a map so sort for stable output, order doesn't matter otherwise
		keys := make([]string, 0, len(r.PostForm))
		for k := range r.PostForm {
			if k == "csrf_token" {
				continue
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		enabledModulesValue := strings.Join(keys, ",")

		raw, err := os.ReadFile(ModulesConfigFilePath)
		if err != nil {
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}

		lines := strings.SplitAfter(string(raw), "\n")
		if n := len(lines); n > 0 && lines[n-1] == "" {
			lines = lines[:n-1]
		}
		for i, line := range lines {
			if strings.HasPrefix(line, "enabled_modules=") {
				lines[i] = `enabled_modules="` + enabledModulesValue + "\"\n"
			}
		}
		if err := os.WriteFile(ModulesConfigFilePath, []byte(strings.Join(lines, "")), 0644); err != nil {
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}

		// exact names, dynamic_dns used to switch on bind as if dns was enabled
		saved := strings.Split(enabledModulesValue, ",")

		// 1.7.60 autostarts the chosen database client, phpmyadmin or gavran, when the module is on
		phpmyadminEnabled := hasModule(saved, "phpmyadmin")
		dbClient := currentDBClient()
		updateServiceInDockerCompose(dbClient, phpmyadminEnabled)
		setNotificationServiceMonitored(dbClient, phpmyadminEnabled)
		updateServiceInDockerCompose("clamav", hasModule(saved, "malware_scan"))
		syncImunifyPanelGUI(enabledModulesValue)

		// added in 1.7.61 to generate rndc.key when dns module is enabled
		dnsEnabled := hasModule(saved, "dns")
		if dnsEnabled {
			if _, err := os.Stat(ModulesRndcKeyPath); os.IsNotExist(err) {
				modulesRndcGenRun()
			}
		}
		setNotificationServiceMonitored("named", dnsEnabled)

		os.WriteFile(ModulesOpenpanelRestartFlagPath, []byte("Restart needed for OpenPanel service."), 0644)
	}

	enabledModules := modulesEnabledList(ModulesConfigFilePath)
	enabledSet := make(map[string]bool, len(enabledModules))
	for _, name := range enabledModules {
		enabledSet[name] = true
	}

	rawFeatures, err := os.ReadFile(ModulesFeaturesJSONPath)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	var allFeatures []map[string]interface{}
	if err := json.Unmarshal(rawFeatures, &allFeatures); err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	allFeatures = withPluginFeatures(allFeatures)
	for _, feature := range allFeatures {
		name, _ := feature["name"].(string)
		feature["status"] = enabledSet[name]
	}

	if r.Method == http.MethodGet && r.URL.Query().Get("output") == "json" {
		writeJSON(w, map[string]interface{}{"features": allFeatures})
		return
	}

	plugins := pluginsWithUpdates(r.Context())
	updates := map[string]string{}
	for _, p := range plugins {
		updates[p.Folder] = p.UpdateVersion
	}
	for _, feature := range allFeatures {
		if name, _ := feature["name"].(string); feature["type"] == "plugin" {
			feature["update_version"] = updates[name]
		}
	}
	webtemplates.Render(w, "settings_modules.html", mergeChrome(map[string]interface{}{
		"Plugins":          plugins,
		"AvailablePlugins": availablePlugins(r.Context(), plugins),
		"Features":         allFeatures,
		"Groups":           groupModules(allFeatures),
		"CSRFToken":        csrf.Token(r),
		"Flashes":          auth.PopFlashes(w, r, m.Sessions),
	}, r, "Modules"))
}
