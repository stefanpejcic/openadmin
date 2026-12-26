// the GoAccess report is a complete HTML page, so it's sent as is

package handlers

import (
	"net/http"
	"os"
	"path/filepath"

	"openadmin/internal/auth"
)

// per domain GoAccess reports
var GoAccessStatsDir = "/var/log/caddy/stats"

// GoAccessStats bundles the /domains/stats handler.
type GoAccessStats struct {
	Sessions *auth.Manager
}

// ServeStats handles GET /domains/stats/{current_username}/{domain_name}.
func (h *GoAccessStats) ServeStats(w http.ResponseWriter, r *http.Request) {
	currentUsername := r.PathValue("current_username")
	domainName := r.PathValue("domain_name")

	if !isDomain(domainName) {
		http.Error(w, http.StatusText(http.StatusBadRequest), http.StatusBadRequest)
		return
	}

	statsFilePath := filepath.Join(GoAccessStatsDir, currentUsername, domainName+".html")

	content, err := os.ReadFile(statsFilePath)
	if err != nil {
		auth.AddFlash(w, r, h.Sessions, "Stats file for domain "+domainName+" not found. Data is generated every 24h.", "error")
		http.Redirect(w, r, "/domains", http.StatusSeeOther)
		return
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", reportCSP)
	w.Write(content)
}

// reportCSP is for pages built from what visitors and senders put in the logs, a script that gets in there can't reach OpenAdmin
const reportCSP = "sandbox allow-scripts allow-popups"
