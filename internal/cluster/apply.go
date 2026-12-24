package cluster

import (
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const customCodeDir = "/etc/openpanel/openpanel/custom_code/"

var (
	// OpenPanel reads its config when it starts, except these: opencli uses them, or they're read again on every change
	panelIgnoresKeys = map[string]bool{
		"openpanel:PANEL.autoupdate": true, "openpanel:PANEL.autopatch": true,
		"openpanel:SECURITY.blacklist_useragents": true, "openpanel:SECURITY.email_plaintext_passwords": true,
		"openpanel:USERS.permit_subdomain_sharing": true, "openpanel:USERS.email_track_days": true,
		"openpanel:DOCKER.max_ram": true, "openpanel:DOCKER.max_cpu": true,
	}
	panelIgnoresSections = map[string]bool{"openpanel:LOGS": true, "openpanel:STATS": true}

	// OpenAdmin loads its config again on every use, only these are kept from its start
	adminStartKeys = map[string]bool{
		"admin:PANEL.login_blocklimit": true, "admin:PANEL.login_ratelimit": true,
		"openpanel:SECURITY.validate_ip_address_cookie": true,
	}
)

// DropFeaturesCache makes OpenPanel read feature sets again, set by main, false when redis can't be reached
var DropFeaturesCache = func() bool { return false }

// applyPlan is what has to happen on this server for a set of changes, everything else is live once it's written
type applyPlan struct {
	PanelReload  bool // new OpenPanel process next to the old one, no downtime
	PanelRestart bool // the startup script only runs when the container starts
	AdminReload  bool
	Features     bool
	Imunify      bool // rebuild the real-time scanner's patterns
}

func planApply(changes []Change) applyPlan {
	var p applyPlan
	for _, c := range changes {
		path, isFile := strings.CutPrefix(c.Key, filePrefix)
		if !isFile {
			section, _, _ := strings.Cut(c.Key, ".")
			if strings.HasPrefix(c.Key, "openpanel:") && !panelIgnoresKeys[c.Key] && !panelIgnoresSections[section] {
				p.PanelReload = true
			}
			if adminStartKeys[c.Key] {
				p.AdminReload = true
			}
			continue
		}
		switch {
		case path == imunifyPatternsPath:
			p.Imunify = true
		case strings.HasPrefix(path, "/etc/openpanel/openpanel/features/"):
			p.Features = true
		case path == customCodeDir+"run_on_startup":
			p.PanelRestart = true
		case path == customCodeDir+"in_header.html", path == customCodeDir+"in_footer.html":
			p.PanelReload = true
		case strings.HasPrefix(path, customCodeDir) && path != customCodeDir+"welcome.html":
			// served from disk, OpenPanel only has to know when one appears or is emptied
			if (len(c.Old) > 1) != (len(c.New) > 1) || filepath.Ext(path) == "" {
				p.PanelReload = true
			}
		}
	}
	return p
}

// run applies the plan and says what it did, "" when the changes were live already
func (p applyPlan) run() string {
	if p.Features && !p.PanelReload && !DropFeaturesCache() {
		p.PanelReload = true
	} else if p.Features && p.PanelReload {
		DropFeaturesCache()
	}
	script := p.script()
	if script != "" {
		runDetached(script)
	}
	var parts []string
	switch {
	case p.PanelRestart:
		parts = append(parts, "OpenPanel restarts to run the startup script")
	case p.PanelReload:
		parts = append(parts, "OpenPanel reloads without downtime")
	}
	if p.AdminReload {
		parts = append(parts, "OpenAdmin reloads without downtime")
	}
	return strings.Join(parts, ", ")
}

const (
	// a restart can hang with the container stuck in "Stopping", then it's removed and brought up again
	panelRestartScript = `timeout 90 podman restart openpanel >/dev/null 2>&1 || { timeout 60 podman rm -f openpanel >/dev/null 2>&1; cd /root && timeout 180 podman-compose up -d openpanel >/dev/null 2>&1; }`
	panelReloadScript  = `timeout 15 podman exec openpanel sh -c '[ -s "/run/openpanel.handover.$(cut -d" " -f22 /proc/1/stat)" ] && kill -HUP 1' >/dev/null 2>&1`
	adminReloadScript  = `pid=$(systemctl show -p MainPID --value admin); if [ "$pid" != 0 ] && [ "$(cat /run/openadmin.handover 2>/dev/null)" = "$pid" ]; then kill -HUP "$pid"; else systemctl restart admin; fi`
)

func (p applyPlan) script() string {
	var steps []string
	if p.PanelRestart {
		steps = append(steps, panelRestartScript)
	} else if p.PanelReload {
		steps = append(steps, panelReloadScript+" || "+panelRestartScript)
	}
	if p.AdminReload {
		steps = append(steps, adminReloadScript)
	}
	if p.Imunify {
		steps = append(steps, "timeout 300 imunify360-agent malware rebuild patterns >/dev/null 2>&1")
	}
	if len(steps) == 0 {
		return ""
	}
	// delayed so the http response that triggered it still goes out
	// podman leaves conmon in our unit when it sees INVOCATION_ID, systemd then kills it with the unit and OpenPanel goes down at its next reload
	return "unset INVOCATION_ID NOTIFY_SOCKET; sleep 2; " + strings.Join(steps, "; ")
}

// runDetached survives OpenAdmin's own reload, swapped in tests
var runDetached = func(script string) {
	if path, err := exec.LookPath("systemd-run"); err == nil {
		unit := fmt.Sprintf("openadmin-cluster-restart-%d", time.Now().UnixNano())
		if exec.Command(path, "--unit="+unit, "--collect", "--quiet", "-p", "KillMode=process", "/bin/bash", "-c", script).Run() == nil {
			return
		}
	}
	cmd := exec.Command("/bin/bash", "-c", script)
	if cmd.Start() == nil {
		go func() { _ = cmd.Wait() }()
	}
}

// snapshotChanges lists every key that differs, including ones only one side has
func snapshotChanges(before, after map[string]string) []Change {
	var out []Change
	for k, v := range after {
		if old, ok := before[k]; !ok || old != v {
			out = append(out, Change{Key: k, Old: old, New: v})
		}
	}
	for k, v := range before {
		if _, ok := after[k]; !ok {
			out = append(out, Change{Key: k, Old: v})
		}
	}
	return out
}
