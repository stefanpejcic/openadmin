// This file implements the JSON REST API's diagnostics-bundle route.
package handlers

import (
	"encoding/json"
	"net/http"
	"strings"
)

// APISupport bundles the /api/support/report handler.
type APISupport struct{}

// runs opencli report --public --non-interactive like /support/report but returns errors as JSON since there's no session to redirect
func (a *APISupport) ServeSupportReport(w http.ResponseWriter, r *http.Request) {
	stdout, _, err := licenseRunOpenCLI("opencli", "report", "--public", "--non-interactive")
	if err != nil {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		json.NewEncoder(w).Encode(map[string]interface{}{
			"success": false,
			"error":   "Generating report failed. Please try running from the terminal: 'opencli report --public --non-interactive'.",
		})
		return
	}
	writeJSON(w, map[string]interface{}{"success": true, "message": strings.TrimSpace(stdout)})
}
