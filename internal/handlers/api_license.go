package handlers

import (
	"net/http"
	"strings"
)

// APILicense bundles the /api/license handler.
type APILicense struct{}

// GET reads the key, POST sets and validates it against the license server, DELETE removes it
func (a *APILicense) ServeLicense(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		stdout, _, err := licenseRunOpenCLI("opencli", "license", "key", "--json")
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "Failed to read license key")
			return
		}
		writeJSON(w, map[string]string{"key": licenseKeyFromOutput(stdout)})

	case http.MethodDelete:
		stdout, _, err := licenseRunOpenCLI("opencli", "license", "delete", "--json")
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "Failed to delete license")
			return
		}
		writeJSON(w, map[string]string{"delete": strings.TrimSpace(stdout)})

	default: // POST
		var body map[string]string
		if !apiDecodeJSONBody(r, &body) {
			writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
			return
		}
		key := body["key"]
		if key == "" {
			writeJSONError(w, http.StatusBadRequest, "Missing key in request")
			return
		}
		stdout, _, err := licenseRunOpenCLI("opencli", "license", key, "--json", "--no-restart")
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "License key validation failed")
			return
		}
		writeJSON(w, map[string]string{"response": strings.TrimSpace(stdout)})
	}
}
