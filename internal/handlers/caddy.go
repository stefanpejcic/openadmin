// This file implements the (nearly empty) Caddy settings page and its
// /metrics reverse-proxy passthrough.
package handlers

import (
	"fmt"
	"io"
	"net/http"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/webtemplates"
)

// Caddy bundles the /settings/caddy* handlers.
type Caddy struct {
	Sessions *auth.Manager
}

// CaddyMetricsURL is Caddy's local admin API metrics endpoint.
var CaddyMetricsURL = "http://localhost:2019/metrics"

// swapped in tests so there's no real HTTP call
var caddyFetchMetrics = func() (body string, status int, err error) {
	resp, err := outboundHTTP.Get(CaddyMetricsURL)
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", 0, err
	}
	return string(b), resp.StatusCode, nil
}

// POST does nothing, both methods render the same near empty page
func (c *Caddy) ServeSettings(w http.ResponseWriter, r *http.Request) {
	webtemplates.Render(w, "settings_caddy.html", map[string]interface{}{
		"CSRFToken": csrf.Token(r),
		"Flashes":   auth.PopFlashes(w, r, c.Sessions),
	})
}

// proxies Caddy's local admin metrics, any fetch error or non-2xx is a plaintext 500
func (c *Caddy) ServeMetrics(w http.ResponseWriter, r *http.Request) {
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
