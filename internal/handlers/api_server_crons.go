// This file implements the JSON REST API's crontab-editing route: reading
// every parsed line of the managed crontab, or rewriting the schedule/
// logging flag of one or more lines by number.
package handlers

import "net/http"

// APIServerCrons bundles the /api/server/crons handler.
type APIServerCrons struct{}

// same cron helpers as /server/crons, just JSON in instead of a form
func (a *APIServerCrons) ServeCrons(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		var body struct {
			Jobs []struct {
				LineNumber int    `json:"line_number"`
				Schedule   string `json:"schedule"`
				Logging    bool   `json:"logging"`
			} `json:"jobs"`
		}
		// jobs that parse but aren't an array fail the typed decode and get the generic Invalid JSON format
		if !apiDecodeJSONBody(r, &body) {
			writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
			return
		}
		if len(body.Jobs) == 0 {
			writeJSONError(w, http.StatusBadRequest, "jobs must be a non-empty list")
			return
		}
		for _, job := range body.Jobs {
			if err := addOrUpdateCron(job.LineNumber, job.Schedule, job.Logging); err != nil {
				writeJSONError(w, http.StatusInternalServerError, "Failed to update cron jobs: "+err.Error())
				return
			}
		}
		writeJSON(w, map[string]interface{}{"success": true, "message": "Cron jobs updated successfully"})
		return
	}

	jobs, fileMissing := readCronJobs()
	if fileMissing {
		writeJSON(w, nil)
		return
	}
	writeJSON(w, jobs)
}
