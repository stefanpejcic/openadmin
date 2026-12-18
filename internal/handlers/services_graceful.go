// Restart on /services for the services that can apply their config
// without going down: Caddy reloads, OpenPanel switches to a new process
// next to the running one, BIND reloads its zones, CrowdSec and SSH reload.
// Everything else, and these when they can't, are recreated as before.
package handlers

import (
	"context"
	"os"
	"os/exec"
	"strings"
	"time"
)

// gracefulRestartCmd runs one command for a graceful restart, combined output, swapped in tests
var gracefulRestartCmd = func(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

var gracefulRestartRun = gracefulRestart

// gracefulRestart applies a service's config without a restart, handled is false when only a restart or recreate can do it
func gracefulRestart(service string) (ok bool, msg string, handled bool) {
	running := func(c string) bool {
		out, err := gracefulRestartCmd("podman", "inspect", "-f", "{{.State.Running}}", c)
		return err == nil && out == "true"
	}
	switch service {
	case "caddy":
		if !running("caddy") {
			return false, "", false
		}
		// a recreate with a broken config would take every website down, the running one keeps the old config
		if out, err := gracefulRestartCmd("podman", "exec", "caddy", "caddy", "validate", "--config", "/etc/caddy/Caddyfile"); err != nil {
			return false, "Caddy configuration is invalid, Caddy keeps running with the previous one: " + lastLines(out, 3), true
		}
		if out, err := gracefulRestartCmd("podman", "exec", "caddy", "caddy", "reload", "--config", "/etc/caddy/Caddyfile"); err != nil {
			return false, "Caddy reload failed: " + lastLines(out, 3), true
		}
		return true, "Caddy reloaded without a restart, websites stayed online.", true

	case "openpanel":
		// the new port and the startup script only apply in a new container
		if b, err := os.ReadFile(OpenpanelRestartFlagPath); err == nil && strings.TrimSpace(string(b)) != "" {
			return false, "", false
		}
		if !reloadPanel(OpenpanelRestartFlagPath) {
			return false, "", false
		}
		return true, "OpenPanel switched to a new process without a restart, users stay logged in.", true

	case "openpanel_dns":
		if !running("openpanel_dns") {
			return false, "", false
		}
		if _, err := gracefulRestartCmd("podman", "exec", "openpanel_dns", "rndc", "reload"); err != nil {
			// rndc can't reach named, a recreate is the way out
			return false, "", false
		}
		return true, "BIND reloaded its configuration and zones without a restart.", true

	case "crowdsec", "ssh", "sshd":
		unit := resolveUnitAlias(service, systemdUnitExists)
		if out, err := gracefulRestartCmd("systemctl", "reload-or-restart", unit); err != nil {
			return false, out, true
		}
		return true, service + " reloaded without dropping connections.", true
	}
	return false, "", false
}

// lastLines keeps the end of a command's output for a message
func lastLines(out string, n int) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, " ")
}
