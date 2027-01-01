package handlers

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"openadmin/internal/auth"
	"openadmin/internal/safefile"
)

// secMailLayers are the rows read from the mail server's own settings
var secMailLayers = []string{"mail_filter", "mail_fail2ban", "mail_auth", "mail_queue", "ptr", "image_mailserver", "image_roundcube", "clamav"}

// secPageLayers are the checks a page can change. The keys are path prefixes, every one that matches counts.
var secPageLayers = map[string][]string{
	"/security/firewall":             {"firewall", "brute_force", "blocklists", "smtp_block"},
	"/configservercsf/iframe":        {"firewall", "brute_force", "blocklists", "smtp_block"},
	"/security/crowdsec":             {"crowdsec"},
	"/security/waf":                  {"waf", "waf_rules"},
	"/security/bot-control":          {"bot_control"},
	"/security/blacklist-useragents": {"user_agents"},
	"/security/imunify":              {"realtime_scan", "imunify_scan", "auto_repair"},
	"/imav":                          {"realtime_scan", "imunify_scan", "auto_repair"},
	"/security/realtime":             {"realtime_scan"},
	"/security/smtp-restrictions":    {"smtp_block", "firewall"},
	"/security/basic_auth":           {"admin_access"},
	"/security/basic-auth":           {"admin_access"},
	"/security/disable-admin":        {"admin_access"},
	"/settings/notifications":        {"flood", "login_alerts", "mail_queue", "smtp_block", "web_ratelimit", "rbl_server"},
	"/settings/api":                  {"api_access"},
	"/settings/general":              {"admin_access", "api_access", "login_alerts", "ptr"},
	"/settings/updates":              {"panel_updates"},
	"/settings/defaults":             {"default_php"},
	"/settings/open-panel":           {"user_passwords"},
	"/server/ssh":                    {"ssh", "ssh_sessions"},
	"/server/root-password":          {"ssh"},
	"/server/cluster":                {"cluster"},
	"/emails/settings":               secMailLayers,
	"/emails/install":                secMailLayers,
	"/emails/queue":                  {"mail_queue"},
	"/services":                      append([]string{"firewall", "brute_force", "crowdsec", "ssh", "waf", "ftp", "image_phpmyadmin"}, secMailLayers...),
	"/domains":                       {"ssl", "waf", "bot_control", "hidden_files", "cloudflare", "web_ratelimit"},
	// a command in the terminal can fix anything the page tells the admin to run there
	"/ws/terminal": {"os", "os_updates", "ssh", "ssh_sessions", "firewall", "brute_force", "realtime_scan", "imunify_scan", "clamav", "crowdsec",
		"panel_updates", "image_mailserver", "image_roundcube", "image_phpmyadmin", "ftp"},
}

// secSlowPages start something that goes on after the answer, like an install, so their checks run again on every visit for a while
var secSlowPages = []string{"/security/crowdsec/install", "/security/imunify/install", "/security/imunify", "/imav", "/security/waf", "/settings/updates", "/emails/install", "/services/podman", "/server/cluster"}

const secSlowFor = 30 * time.Minute

// secRecheckWait is how long the Security center waits for the checks of a setting saved right before it was opened
var secRecheckWait = 6 * time.Second

// secOpencliLayers are the ones opencli security status reports, the rest are OpenAdmin's own
var secOpencliLayers = []string{"firewall", "brute_force", "blocklists", "waf", "waf_rules", "bot_control", "realtime_scan", "imunify_scan", "clamav", "auto_repair",
	"rbl_server", "os_updates", "os", "ssh", "admin_access", "api_access", "ssl", "ssh_sessions"}

var secRecheck struct {
	sync.Mutex
	pending map[string]bool
	// done is closed when the checks asked for are in the report, nil while nothing runs
	done    chan struct{}
	touched map[string]time.Time
	slow    map[string]time.Time
}

type secOnlyKey struct{}

// secWants is false when a partial check doesn't need any of these layers, so it skips the ones that ask the network
func secWants(ctx context.Context, ids ...string) bool {
	only, ok := ctx.Value(secOnlyKey{}).([]string)
	return !ok || slices.ContainsFunc(ids, func(id string) bool { return slices.Contains(only, id) })
}

// secLayersFor lists the checks a request to this path can change, the API has the same paths under /api
func secLayersFor(path string) []string {
	path = strings.TrimPrefix(path, "/api")
	var out []string
	for prefix, ids := range secPageLayers {
		if path != prefix && !strings.HasPrefix(path, prefix+"/") {
			continue
		}
		for _, id := range ids {
			if !slices.Contains(out, id) {
				out = append(out, id)
			}
		}
	}
	slices.Sort(out)
	return out
}

func secSlowPage(path string) bool {
	path = strings.TrimPrefix(path, "/api")
	return slices.ContainsFunc(secSlowPages, func(p string) bool { return path == p || strings.HasPrefix(path, p+"/") })
}

// SecurityRecheckMiddleware checks the matching part of the Security center again after a page saved something
func SecurityRecheckMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		terminal := path == "/ws/terminal"
		if !terminal && (r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions) {
			next.ServeHTTP(w, r)
			return
		}
		ids := secLayersFor(path)
		php := strings.HasPrefix(path, "/settings/php") || strings.HasPrefix(path, "/users/")
		if len(ids) == 0 && !php {
			next.ServeHTTP(w, r)
			return
		}
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		if rec.status >= 400 {
			return
		}
		if php {
			secPHPCache.Lock()
			secPHPCache.snuffle = nil
			secPHPCache.Unlock()
		}
		if secSlowPage(path) {
			secRecheck.Lock()
			if secRecheck.slow == nil {
				secRecheck.slow = map[string]time.Time{}
			}
			for _, id := range ids {
				secRecheck.slow[id] = time.Now().Add(secSlowFor)
			}
			secRecheck.Unlock()
		}
		recheckSecurity(ids...)
	})
}

// secTouchedSince lists the layers a setting changed after t
func secTouchedSince(t time.Time) []string {
	secRecheck.Lock()
	defer secRecheck.Unlock()
	var out []string
	for id, at := range secRecheck.touched {
		if at.After(t) {
			out = append(out, id)
		}
	}
	return out
}

// recheckSecurity runs only these checks in the background and puts them in the saved report
func recheckSecurity(ids ...string) {
	if len(ids) == 0 {
		return
	}
	secCache.Lock()
	none, running := secCache.report == nil, secCache.running
	secCache.Unlock()
	c := &secRecheck
	c.Lock()
	defer c.Unlock()
	if c.touched == nil {
		c.touched = map[string]time.Time{}
	}
	for _, id := range ids {
		c.touched[id] = time.Now()
	}
	if none && !running {
		// nothing to update yet, the first visit checks everything
		return
	}
	if c.pending == nil {
		c.pending = map[string]bool{}
	}
	for _, id := range ids {
		c.pending[id] = true
	}
	if c.done != nil {
		// the running one picks these up when it's done with its own
		return
	}
	c.done = make(chan struct{})
	go func() {
		for {
			c.Lock()
			if len(c.pending) == 0 {
				close(c.done)
				c.done = nil
				c.Unlock()
				return
			}
			var todo []string
			for id := range c.pending {
				todo = append(todo, id)
			}
			c.pending = nil
			c.Unlock()
			slices.Sort(todo)
			secRunLayers(todo)
		}
	}()
}

var secLayersRun = func(ctx context.Context, ids []string) (string, error) {
	return securityStatusCommand(ctx, false, "--only="+strings.Join(ids, ","))
}

// secRunLayers checks these layers and replaces them in the report, one whose check failed keeps its last result
func secRunLayers(ids []string) {
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), secOnlyKey{}, ids), 3*time.Minute)
	defer cancel()
	var fromOpencli, own []string
	for _, id := range ids {
		if slices.Contains(secOpencliLayers, id) {
			fromOpencli = append(fromOpencli, id)
		} else {
			own = append(own, id)
		}
	}
	extra := make(chan []secLayer, 1)
	go func() {
		if len(own) == 0 {
			extra <- nil
			return
		}
		extra <- secExtraLayers(ctx)
	}()
	var fresh []secLayer
	checked := own
	if len(fromOpencli) > 0 {
		var rep secReport
		out, err := secLayersRun(ctx, fromOpencli)
		if err == nil {
			err = json.Unmarshal([]byte(out), &rep)
		}
		if err != nil {
			log.Printf("security center: checking %s again: %v", strings.Join(fromOpencli, ", "), err)
		} else {
			fresh, checked = rep.Layers, append(checked, fromOpencli...)
		}
	}
	if slices.Contains(fromOpencli, "os_updates") {
		// podman comes from the same packages
		secVulnRefreshHost(ctx)
	}
	fresh = append(fresh, <-extra...)
	secMergeLayers(checked, fresh)
}

// secMergeLayers swaps the checked layers for the fresh ones, a layer that's gone (its service was removed) goes from the report too
func secMergeLayers(checked []string, fresh []secLayer) {
	secCache.Lock()
	defer secCache.Unlock()
	old := secCache.report
	if old == nil {
		return
	}
	rep := &secReport{CheckedAt: old.CheckedAt, TookMS: old.TookMS}
	for _, l := range old.Layers {
		if !slices.Contains(checked, l.ID) {
			rep.Layers = append(rep.Layers, l)
		}
	}
	for _, l := range fresh {
		if slices.Contains(checked, l.ID) {
			rep.Layers = append(rep.Layers, l)
		}
	}
	secCache.report = rep
	secSaveReport(rep)
	pokeHeroDates()
}

// secSaveReport keeps the report for the next start, called with secCache locked
func secSaveReport(rep *secReport) {
	if b, err := json.Marshal(rep); err == nil {
		_ = os.MkdirAll(filepath.Dir(SecurityCenterCachePath), 0o700)
		_ = safefile.Write(SecurityCenterCachePath, b, 0o600)
	}
}

// waitSecurityRecheck is false when the checks of a saved setting are still running after the wait
func waitSecurityRecheck(wait time.Duration) bool {
	c := &secRecheck
	c.Lock()
	var again []string
	for id, until := range c.slow {
		if time.Now().After(until) {
			delete(c.slow, id)
		} else if time.Since(c.touched[id]) > 2*time.Second {
			again = append(again, id)
		}
	}
	c.Unlock()
	recheckSecurity(again...)
	c.Lock()
	done := c.done
	c.Unlock()
	if done == nil {
		return true
	}
	select {
	case <-done:
		return true
	case <-time.After(wait):
		return false
	}
}

func secCheckingNote(current bool) string {
	if !current {
		return "Checking the settings you just changed."
	}
	return "Checking all security features."
}

// secRealtimeScanners are the names malware-realtime reports, the way the page writes them
var secRealtimeScanners = map[string]string{"imunify": "ImunifyAV", "clamav": "ClamAV", "maldet": "maldet"}

var secRealtimeRun = func(ctx context.Context, action string) (string, error) {
	out, err := exec.CommandContext(ctx, "opencli", "malware-realtime", action).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// ServeRealtimeScan handles POST /security/realtime: action enable or disable
func (s *SecurityCenter) ServeRealtimeScan(w http.ResponseWriter, r *http.Request) {
	action := r.PostFormValue("action")
	if action != "enable" && action != "disable" {
		http.Error(w, "action has to be enable or disable", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
	defer cancel()
	out, err := secRealtimeRun(ctx, action)
	msg := strings.TrimPrefix(strings.Join(strings.Fields(out), " "), "ERROR: ")
	category := "success"
	if err != nil {
		category = "error"
		if msg == "" {
			msg = "Real-time scanning could not be changed: " + err.Error()
		}
	}
	_ = auth.AddFlash(w, r, s.Sessions, msg, category)
	http.Redirect(w, r, "/security/center#malware", http.StatusSeeOther)
}
