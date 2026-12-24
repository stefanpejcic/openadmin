package handlers

import (
	"fmt"
	"io"
	"net/http"
)

// APISettingsCaddy bundles the /api/settings/caddy/metrics handler.
type APISettingsCaddy struct{}

// any fetch error or non-2xx comes back as a plaintext 500
func (a *APISettingsCaddy) ServeMetrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain")

	body, status, err := caddyFetchMetrics()
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprintf(w, "Error fetching metrics: %s", err)
		return
	}
	if status >= 400 {
		w.WriteHeader(http.StatusInternalServerError)
		fmt.Fprintf(w, "Error fetching metrics: %d %s", status, http.StatusText(status))
		return
	}
	io.WriteString(w, body)
}
