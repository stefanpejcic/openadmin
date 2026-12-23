// This file implements the (nearly empty) Caddy settings page and its
// /metrics reverse-proxy passthrough.
package handlers

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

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

// caddyAdminSocket is where the admin API is inside the caddy container since 2.0.41, no other local user can open it there
const caddyAdminSocket = "/run/caddy-admin.sock"

var caddyAdminHTTP = &http.Client{
	Timeout:   30 * time.Second,
	Transport: &http.Transport{DialContext: dialCaddyAdmin, DisableKeepAlives: true},
}

// dialCaddyAdmin goes to the socket through the container's root, a caddy that isn't recreated yet still listens on port 2019
func dialCaddyAdmin(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 5 * time.Second}
	out, err := exec.CommandContext(ctx, "podman", "inspect", "--format", "{{.State.Pid}}", "caddy").Output()
	if pid := strings.TrimSpace(string(out)); err == nil && pid != "" && pid != "0" {
		sock := "/proc/" + pid + "/root" + caddyAdminSocket
		if _, err := os.Stat(sock); err == nil {
			return d.DialContext(ctx, "unix", sock)
		}
	}
	return d.DialContext(ctx, network, addr)
}

// swapped in tests so there's no real HTTP call
var caddyFetchMetrics = func() (body string, status int, err error) {
	resp, err := caddyAdminHTTP.Get(CaddyMetricsURL)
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
