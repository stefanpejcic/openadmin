// unlike the page, the API doesn't check the Enterprise license, scripts may already depend on that

package handlers

import (
	"net/http"
	"openadmin/internal/safefile"
)

// APISettingsCustomCode bundles the /api/settings/custom-code handler.
type APISettingsCustomCode struct{}

// Serve handles GET/POST /api/settings/custom-code.
func (a *APISettingsCustomCode) Serve(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		a.handlePost(w, r)
		return
	}
	a.handleGet(w, r)
}

func (a *APISettingsCustomCode) handlePost(w http.ResponseWriter, r *http.Request) {
	var data map[string]interface{}
	if !apiDecodeJSONBody(r, &data) {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
		return
	}

	startupBefore, _ := readFileOrEmpty(customCodeFilePaths["pre_startup"])
	for _, key := range customCodeFieldOrder {
		value, present := data[key]
		if !present || value == nil {
			continue
		}
		strVal, isString := value.(string)
		if !isString {
			continue
		}
		if err := safefile.Write(customCodeFilePaths[key], customCodeContent(key, strVal), 0644); err != nil {
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
	}

	applyCustomCode(startupBefore)

	writeJSON(w, map[string]interface{}{"success": true, "message": "Files updated successfully!"})
}

func (a *APISettingsCustomCode) handleGet(w http.ResponseWriter, r *http.Request) {
	fileContents := make(map[string]string, len(customCodeFieldOrder))
	for _, key := range customCodeFieldOrder {
		content, err := readFileOrEmpty(customCodeFilePaths[key])
		if err != nil {
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		fileContents[key] = content
	}
	writeJSON(w, fileContents)
}
