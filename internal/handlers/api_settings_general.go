// This file implements the JSON REST API's general-settings endpoint
// (domain/ports/proxy/dev-mode), reusing the same opencli-backed getters
// and setters as the HTML /settings/general page (general.go) -- only the
// request/response shape and a couple of validation details differ.
package handlers

import (
	"cmp"
	"net/http"
	"os"
	"strconv"
	"strings"
)

// APISettingsGeneral bundles the /api/settings/general handler.
type APISettingsGeneral struct {
	// read once at startup like General.DevMode, stays old until OpenAdmin restarts
	DevMode bool
}

type apiSettingsGeneralBody struct {
	ForceDomain    string `json:"force_domain"`
	AdminPort      string `json:"2087_port"`
	OpenpanelPort  string `json:"2083_port"`
	OpenpanelProxy string `json:"openpanel_proxy"`
	DevMode        string `json:"dev_mode"`
	UsageStats     string `json:"usage_stats"`
	UsageShare     string `json:"usage_stats_share"`
}

// ServeSettingsGeneral handles GET/POST /api/settings/general. Wrap with (*APIAuth).RequireAPIAdmin.
func (g *APISettingsGeneral) ServeSettingsGeneral(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		g.handlePost(w, r)
		return
	}

	devModeStr := "off"
	if (&General{DevMode: g.DevMode}).savedDevMode() {
		devModeStr = "on"
	}
	writeJSON(w, map[string]interface{}{
		"port":              generalOpenpanelPort(),
		"admin_port":        generalOpenadminPort(),
		"proxy":             generalOpenpanelProxy(),
		"force_domain":      generalAdminDomain(),
		"dev_mode":          devModeStr,
		"usage_stats":       usageStatsValue(),
		"usage_stats_share": usageShareValue(),
	})
}

func (g *APISettingsGeneral) handlePost(w http.ResponseWriter, r *http.Request) {
	var body apiSettingsGeneralBody
	if !apiDecodeJSONBody(r, &body) {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
		return
	}

	// a non-numeric port is a 400 instead of the crash int() would give
	adminPort := 2087
	if body.AdminPort != "" {
		n, err := strconv.Atoi(body.AdminPort)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "Invalid 2087_port value.")
			return
		}
		adminPort = n
	}
	openpanelPort := 2083
	if body.OpenpanelPort != "" {
		n, err := strconv.Atoi(body.OpenpanelPort)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, "Invalid 2083_port value.")
			return
		}
		openpanelPort = n
	}

	changes := []string{}
	openpanelChanged, openpanelPortChanged := false, false
	openadminRestartNeeded := false

	forceDomainCurrentValue := generalAdminDomain()
	openpanelPortCurrentValue, _ := strconv.Atoi(generalOpenpanelPort())

	if openpanelPort != openpanelPortCurrentValue {
		generalSetOpenpanelPortRun(strconv.Itoa(openpanelPort))
		changes = append(changes, "user-panel port")
		openpanelPortChanged = true
	}

	if body.ForceDomain != "" && forceDomainCurrentValue != body.ForceDomain {
		generalSetDomainRun(body.ForceDomain)
		changes = append(changes, "domain")
		openpanelChanged = true
		openadminRestartNeeded = true
	}

	devModeCurrent := "off"
	if (&General{DevMode: g.DevMode}).savedDevMode() {
		devModeCurrent = "on"
	}
	if (devModeCurrent == "on" && body.DevMode == "off") || (devModeCurrent == "off" && body.DevMode == "on") {
		generalSetDevModeRun(body.DevMode)
		changes = append(changes, "dev_mode")
		openpanelChanged = true
		openadminRestartNeeded = true
	}

	if saveUsageStats(body.UsageStats) {
		changes = append(changes, "usage_stats")
		openpanelChanged = true
	}
	if saveUsageShare(cmp.Or(body.UsageStats, usageStatsValue()), body.UsageShare) {
		changes = append(changes, "usage_stats_share")
	}

	openadminPortCurrentValue, _ := strconv.Atoi(generalOpenadminPort())
	if adminPort != openadminPortCurrentValue {
		generalSetAdminPortRun(strconv.Itoa(adminPort))
		changes = append(changes, "admin-panel port")
		openadminRestartNeeded = true
	}

	// the proxy is applied on every POST, back to openpanel if empty, and the restart flag is always set below
	if body.OpenpanelProxy != "" && body.OpenpanelProxy != "openpanel" {
		generalSetProxyRun(body.OpenpanelProxy)
		changes = append(changes, "proxy")
	} else {
		generalSetProxyRun("openpanel")
	}
	openadminRestartNeeded = true

	// the port is mapped when the container is created, a reload is enough for the rest
	if openpanelPortChanged {
		panelRestartNeeded(GeneralOpenpanelRestartFlagPath)
	} else if openpanelChanged {
		applyPanelSettings(GeneralOpenpanelRestartFlagPath)
	}
	if openadminRestartNeeded {
		os.WriteFile(GeneralOpenadminRestartFlagPath, []byte("Restart needed"), 0644)
	}

	message := "No changes made."
	if len(changes) > 0 {
		message = "Settings updated: " + strings.Join(changes, ", ")
	}
	writeJSON(w, map[string]interface{}{"success": true, "changes": changes, "message": message})
}
