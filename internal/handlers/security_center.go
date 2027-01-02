// Security center: every protection layer on one page, read from opencli security status --json.
package handlers

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"html/template"
	"log"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/admindb"
	"openadmin/internal/auth"
	"openadmin/internal/cluster"
	"openadmin/internal/config"
	"openadmin/internal/webtemplates"
)

// SecurityCenter serves /security/center.
type SecurityCenter struct {
	Sessions *auth.Manager
	DB       *admindb.DB
	MySQL    *sql.DB
}

// the status command takes 5 to 60 seconds, so the page always shows the last result and refreshes it in the background
const securityCenterTTL = 10 * time.Minute

// the last result survives restarts, so a new binary doesn't greet the admin with an empty page
var SecurityCenterCachePath = "/var/cache/openadmin/security-center.json"

var securityStatusRun = func(ctx context.Context, idle bool) (string, error) {
	return securityStatusCommand(ctx, idle)
}

func securityStatusCommand(ctx context.Context, idle bool, extra ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	var stdout, stderr bytes.Buffer
	name, args := lowPrio(idle, "opencli", append([]string{"security", "status", "--json"}, extra...)...)
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		// on failure the caller shows what the command printed, wherever it printed it
		return strings.TrimSpace(stderr.String() + "\n" + stdout.String()), err
	}
	return stdout.String(), nil
}

// secFailure is the error line on the page: what the command said, then how it ended
func secFailure(out string, err error) string {
	msg := strings.Join(strings.Fields(out), " ")
	if len(msg) > 400 {
		msg = msg[:400] + "…"
	}
	if msg == "" {
		return "opencli security status failed: " + err.Error()
	}
	return "opencli security status failed: " + msg + " (" + err.Error() + ")"
}

type secLayer struct {
	ID       string         `json:"id"`
	State    string         `json:"state"`
	MemoryMB int            `json:"memory_mb"`
	Facts    map[string]any `json:"facts"`
}

type secReport struct {
	CheckedAt string     `json:"checked_at"`
	TookMS    int64      `json:"took_ms"`
	Layers    []secLayer `json:"layers"`
}

var secCache struct {
	sync.Mutex
	report  *secReport
	at      time.Time
	running bool
	// manual is a run the admin asked for with Check again, only that one shows the checking note
	manual bool
	err    string
}

// ServeSystemSummary gives the dashboard's System information the status of the OS, kernel and package rows, from the last check only
func (s *SecurityCenter) ServeSystemSummary(w http.ResponseWriter, r *http.Request) {
	secCache.Lock()
	rep := secCache.report
	secCache.Unlock()
	out := map[string]map[string]any{}
	if rep != nil {
		reboot := false
		for _, l := range rep.Layers {
			reboot = reboot || l.ID == "os" && l.Facts["kernel_pending"] == true
		}
		for _, row := range securityRows(rep, 0, 0, -1) {
			if row.ID == "os" || row.ID == "kernel" || row.ID == "os_updates" {
				out[row.ID] = map[string]any{"status": row.Status, "now": row.Now, "reboot": reboot && row.ID == "kernel"}
			}
		}
	}
	writeJSON(w, out)
}

// refreshSecurityStatus starts one background run, a second call while it runs does nothing
func refreshSecurityStatus(manual bool) {
	secCache.Lock()
	if secCache.running {
		secCache.manual = secCache.manual || manual
		secCache.Unlock()
		return
	}
	secCache.running, secCache.manual = true, manual
	secCache.Unlock()
	started := time.Now()
	go func() {
		// a setting saved while this ran may have been read before the change
		defer func() { recheckSecurity(secTouchedSince(started)...) }()
		// OpenAdmin's own checks run next to the opencli one
		extra := make(chan []secLayer, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			// podman may have been updated since the last check
			secVulnRefreshHost(ctx)
			extra <- secExtraLayers(ctx)
		}()
		// nobody waits on a background refresh, so it gets the idle io class
		out, err := securityStatusRun(context.Background(), !manual)
		var rep secReport
		if err == nil && json.Unmarshal([]byte(out), &rep) != nil {
			err = fmt.Errorf("the answer is not JSON")
		}
		rep.Layers = append(rep.Layers, <-extra...)
		secCache.Lock()
		defer secCache.Unlock()
		secCache.running, secCache.manual = false, false
		secCache.at = time.Now()
		if err != nil {
			secCache.err = secFailure(out, err)
			return
		}
		secCache.report, secCache.err = &rep, ""
		secSaveReport(&rep)
	}()
}

// secExtraLayers checks the features OpenAdmin manages itself and opencli security status doesn't report
var secExtraLayers = func(ctx context.Context) []secLayer {
	var out []secLayer
	cs := crowdsecStatus(ctx)
	l := secLayer{ID: "crowdsec", Facts: map[string]any{
		"blocked_local": float64(cs.BlockedLocal), "blocked_community": float64(cs.BlockedCommunity),
		"sharing": cs.Sharing,
	}}
	switch {
	case !cs.Installed:
		l.State = "missing"
	case cs.Running && cs.BouncerRunning:
		l.State = "on"
	case cs.Running:
		l.State = "partial"
	default:
		l.State = "off"
	}
	out = append(out, l)
	// Sentinel settings, a key that isn't set counts as yes the way Sentinel reads it
	ini := config.Load(NotificationsConfigPath)
	// Sentinel reads a key from whichever section has it, max_conn_per_ip lives under [HTTP]
	sentinelGet := func(k, fallback string) string {
		if v := ini.Get("DEFAULT", k, ""); v != "" {
			return v
		}
		for _, sec := range ini {
			if v := sec[k]; v != "" {
				return v
			}
		}
		return fallback
	}
	sentinelOn := func(k string) bool { return sentinelGet(k, "yes") != "no" }
	// no CSF or an old opencli means no row
	if st, err := smtpBlockStatusRun(ctx); err == nil {
		attempts, accounts := secSMTPBlockLog(SMTPBlockLogPath, time.Now().Add(-7*24*time.Hour))
		l := secLayer{ID: "smtp_block", State: "off", Facts: map[string]any{
			"allowed": float64(len(st.AllowUsers)), "alerts": sentinelOn("smtp_block"),
			"blocked_7d": float64(attempts), "accounts_7d": accounts,
		}}
		if st.Enabled {
			l.State = "on"
		}
		out = append(out, l)
	}
	flood := secLayer{ID: "flood", State: "off", Facts: map[string]any{"max_conn_per_ip": sentinelGet("max_conn_per_ip", "500")}}
	if sentinelOn("attack") {
		flood.State = "on"
	}
	out = append(out, flood)
	mail := config.Load(config.OpenpanelConfigPath)
	logins := secLayer{ID: "login_alerts", Facts: map[string]any{
		"login": sentinelOn("login"), "ssh": sentinelOn("ssh"),
		"email": mail.Get("DEFAULT", "email", "") != "", "webhook": sentinelGet("webhook_url", "") != "",
	}}
	switch {
	case sentinelOn("login") && sentinelOn("ssh"):
		logins.State = "on"
	case sentinelOn("login") || sentinelOn("ssh"):
		logins.State = "partial"
	default:
		logins.State = "off"
	}
	out = append(out, logins)
	if secWants(ctx, "panel_updates") {
		out = append(out, secPanelUpdatesLayer())
	}
	if secWants(ctx, "image_mailserver", "image_roundcube", "image_phpmyadmin") {
		out = append(out, secServiceImageLayers()...)
	}
	if names, err := ftpPsRun(); err == nil && strings.TrimSpace(names) != "" {
		if raw, err := os.ReadFile(FTPConfPath); err == nil {
			out = append(out, secFTPLayer(string(raw)))
		}
	}
	out = append(out, secHiddenFilesLayer(readTemplateFiles([]string{"docker_nginx_domain", "docker_openresty_domain", "docker_apache_domain"})))
	if secWants(ctx, "cloudflare") && !dnsModuleOff() {
		domains := secDomainCloudflareOnly()
		// it can't be enabled then, so only domains that have it matter
		if cloudflareOff() != "" {
			maps.DeleteFunc(domains, func(_ string, only bool) bool { return !only })
		}
		if l, ok := secCloudflareLayer(ctx, domains); ok {
			out = append(out, l)
		}
	}
	if st, err := readRateLimitStatus(); err == nil && len(st.Domains) > 0 {
		out = append(out, secRateLimitLayer(st, sentinelOn("ratelimit")))
	}
	if SecurityClusterManager != nil && secWants(ctx, "cluster") {
		if l, ok := secClusterLayer(SecurityClusterManager.State(), SecurityClusterManager.Health, SecurityClusterManager.PreviewPull); ok {
			out = append(out, l)
		}
	}
	if l, ok := secDefaultPHPLayer(); ok {
		out = append(out, l)
	}
	users := config.Load(config.OpenpanelConfigPath)
	strength, _ := strconv.Atoi(users.Get("USERS", "password_strength", "0"))
	pw := secLayer{ID: "user_passwords", Facts: map[string]any{
		"strength": float64(strength), "password_breach_check": users.Get("USERS", "password_breach_check", "") == "yes", "twofa": users.Get("USERS", "twofa_enforce", "") == "yes",
	}}
	switch weak := strength < secMinPasswordStrength; {
	case weak && !pw.Facts["password_breach_check"].(bool):
		pw.State = "warn"
	case weak || !pw.Facts["password_breach_check"].(bool):
		pw.State = "partial"
	default:
		pw.State = "on"
	}
	out = append(out, pw)
	// the queue check only matters on a server that has mailboxes
	if secWants(ctx, "ptr") && !dnsModuleOff() {
		if l, ok := secMailPTR(ctx); ok {
			out = append(out, l)
		}
	}
	if emailAccountsCount() > 0 {
		if env, err := parseEnvFile(); err == nil {
			out = append(out, secMailServiceLayers(env)...)
		}
		limit := sentinelGet("mail_queue", "500")
		held, _ := os.ReadFile(MailHoldFile)
		q := secLayer{ID: "mail_queue", State: "on", Facts: map[string]any{
			"limit": limit, "hold": sentinelOn("mail_hold"), "held_sender": strings.TrimSpace(string(held)),
		}}
		switch {
		case limit == "0":
			q.State = "off"
		case !sentinelOn("mail_hold"):
			q.State = "partial"
		}
		out = append(out, q)
	}
	enabled, _, _ := runOpenCLICaptured("opencli", "config", "get", "blacklist_useragents")
	agents := 0
	if b, err := os.ReadFile(BlacklistUseragentsFilePath); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if t := strings.TrimSpace(line); t != "" && !strings.HasPrefix(t, "#") {
				agents++
			}
		}
	}
	ua := secLayer{ID: "user_agents", State: "off", Facts: map[string]any{"agents": float64(agents)}}
	if v := strings.TrimSpace(enabled); v == "yes" || v == "on" || v == "true" {
		ua.State = "on"
	}
	return append(out, ua)
}

// secPanelUpdates reads what /settings/updates shows: installed and latest version, the update preference and how the last update ended
var secPanelUpdatesLayer = func() secLayer {
	installed := (&Updates{}).currentPanelVersion()
	latest := getLatestVersion()
	cfg := config.Load(UpdatesConfigFilePath)
	l := secLayer{ID: "panel_updates", Facts: map[string]any{
		"installed": installed, "latest": latest,
		"autopatch": cfg.Get("PANEL", "autopatch", "") == "on", "autoupdate": cfg.Get("PANEL", "autoupdate", "") == "on",
	}}
	if file, failed := secLastUpdateFailed(getOpUpdateLogs()); failed {
		l.Facts["failed_log"] = file
	}
	notice := updateVersionNotice(installed, latest)
	switch {
	case l.Facts["failed_log"] != nil || notice.Level == "error":
		l.State = "warn"
	case latest != "" && latest != "0.0.0" && compareVersionTags(latest, installed) > 0:
		l.State = "partial"
	case !l.Facts["autopatch"].(bool):
		l.State = "partial"
	default:
		l.State = "on"
	}
	if notice.Level == "error" {
		l.Facts["notice"] = notice.Title
	}
	return l
}

// secLastUpdateFailed looks at the newest version update log, 2.0.29.log and not the -php or -manual side logs, and says whether it ended without success
func secLastUpdateFailed(logs []updateLogEntry) (file string, failed bool) {
	for _, e := range logs {
		name := strings.TrimSuffix(e.File, ".log")
		if name == e.File || !isVersionLikeTag(name) {
			continue
		}
		b, err := os.ReadFile(filepath.Join(e.LogDir, e.File))
		if err != nil {
			return "", false
		}
		text := string(b)
		// an update still running hasn't failed yet
		if updateNowRunning() {
			return "", false
		}
		return e.File, strings.Contains(text, "Update failed") || !strings.Contains(text, "Update completed successfully")
	}
	return "", false
}

// secDefaultPHPLayer compares the default PHP version for new accounts with php.watch, like /settings/defaults does
var secDefaultPHPLayer = func() (secLayer, bool) {
	var current string
	if g := readDefaultsEnvGroups(); g != nil && g["DEFAULTS"] != nil {
		current, _ = g["DEFAULTS"]["PHP_VERSION"].(string)
	}
	if current == "" {
		return secLayer{}, false
	}
	status, err := phpWatchStatuses()
	if err != nil {
		return secLayer{ID: "default_php", State: "unknown", Facts: map[string]any{"current": current}}, true
	}
	latest := ""
	for v, st := range status {
		if st.IsLatestVersion {
			latest = v
		}
	}
	support := phpSupportOf(current, status, defaultPHPImages()[current], time.Now())
	// only versions with an ini file can be picked on /settings/defaults
	installed, _ := discoverPHPVersions(phpIniDir)
	available := slices.Contains(installed, latest)
	l := secLayer{ID: "default_php", Facts: map[string]any{"current": current, "latest": latest, "eol": support.Level == "unsupported", "patched": support.Level == "patched", "available": available}}
	switch {
	case support.Level == "unsupported":
		l.State = "warn"
	case support.Level == "patched":
		l.State = "partial"
	case latest != "" && current != latest && available:
		l.State = "partial"
	default:
		l.State = "on"
	}
	return l, true
}

// secLookupPTR is swapped in tests, notFound tells an IP without a PTR record from a DNS failure
var secLookupPTR = func(ctx context.Context, ip string) (names []string, notFound bool, err error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	names, err = net.DefaultResolver.LookupAddr(ctx, ip)
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
		return nil, true, nil
	}
	return names, len(names) == 0 && err == nil, err
}

// secMailPTR is the PTR check with this server's IPs and mail hostname, only on a server that has mailboxes, swapped in tests
var secMailPTR = func(ctx context.Context) (secLayer, bool) {
	if emailAccountsCount() == 0 {
		return secLayer{}, false
	}
	hostname := ""
	if env, err := parseEnvFile(); err == nil {
		hostname = strings.Trim(env["OVERRIDE_HOSTNAME"], `"' `)
	}
	return secPTRLayer(ctx, serverPublicIPs(), hostname), true
}

// refreshSecurityPTR runs only the PTR check again and puts it in the saved report, so Check again on the deliverability page updates both pages
func refreshSecurityPTR(ctx context.Context) *secReport {
	l, ok := secMailPTR(ctx)
	secCache.Lock()
	defer secCache.Unlock()
	old := secCache.report
	if old == nil {
		// no full check yet, the fresh result is only shown and not saved as a report
		if !ok {
			return nil
		}
		return &secReport{Layers: []secLayer{l}}
	}
	rep := &secReport{CheckedAt: old.CheckedAt, TookMS: old.TookMS}
	for _, x := range old.Layers {
		if x.ID != "ptr" {
			rep.Layers = append(rep.Layers, x)
		}
	}
	if ok {
		rep.Layers = append(rep.Layers, l)
	}
	secCache.report = rep
	secSaveReport(rep)
	return rep
}

// secPTRLayer checks that each public IPv4 has a PTR record that matches the mail server's hostname
func secPTRLayer(ctx context.Context, ips []string, hostname string) secLayer {
	l := secLayer{ID: "ptr", State: "on", Facts: map[string]any{"hostname": hostname}}
	var v4 []string
	for _, ip := range ips {
		if p := net.ParseIP(ip); p != nil && p.To4() != nil {
			v4 = append(v4, ip)
		}
	}
	if len(v4) == 0 {
		l.State = "unknown"
		return l
	}
	var missing, wrong, fix []any
	for _, ip := range v4 {
		names, notFound, err := secLookupPTR(ctx, ip)
		switch {
		case err != nil:
			l.State = "unknown"
			return l
		case notFound:
			missing = append(missing, ip)
			fix = append(fix, ip)
		case hostname == "" || !slices.ContainsFunc(names, func(n string) bool { return strings.EqualFold(strings.TrimSuffix(n, "."), hostname) }):
			wrong = append(wrong, ip+" points to "+strings.TrimSuffix(names[0], "."))
			fix = append(fix, ip)
		}
	}
	l.Facts["ips"], l.Facts["missing"], l.Facts["wrong"], l.Facts["fix"] = len(v4), missing, wrong, fix
	switch {
	case len(missing) > 0:
		l.State = "warn"
	case len(wrong) > 0:
		l.State = "partial"
	}
	return l
}

// SecurityClusterManager is set by main so the security center can show the multi-server state
var SecurityClusterManager *cluster.Manager

// clusterProblemsNote is the box above the servers, Down means a server is offline or a service on it isn't running
type clusterProblemsNote struct {
	Lines []string
	Down  bool
}

// clusterProblems uses the same rules as the dashboard widget, paused servers are left out on purpose
func clusterProblems(health []cluster.NodeHealth) clusterProblemsNote {
	var n clusterProblemsNote
	for _, h := range health {
		var what string
		switch {
		case h.Paused:
			continue
		case !h.Online:
			what = "offline"
			if h.Error != "" {
				what += " (" + h.Error + ")"
			}
			n.Down = true
		case len(h.Down) > 0:
			what = strings.Join(h.Down, ", ") + " down"
			n.Down = true
		case h.DiskPct >= webtemplates.UseWarn:
			what = fmt.Sprintf("disk %d%% full", h.DiskPct)
		case h.MemPct >= webtemplates.UseWarn:
			what = fmt.Sprintf("memory %d%% used", h.MemPct)
		default:
			continue
		}
		n.Lines = append(n.Lines, h.Name+": "+what+".")
	}
	return n
}

// clusterBehind counts the servers with an older version
func clusterBehind(health []cluster.NodeHealth) (n int) {
	for _, h := range health {
		if h.Online && !h.Paused && h.Latest != "" {
			n++
		}
	}
	return n
}

// secClusterLayer is what /server/cluster shows: problems with servers on a master, follow mode and pending changes on a slave
func secClusterLayer(st cluster.State, health func() []cluster.NodeHealth, preview func([]string) ([]cluster.Change, error)) (secLayer, bool) {
	switch st.Role {
	case cluster.RoleMaster:
		h := health()
		p := clusterProblems(h)
		l := secLayer{ID: "cluster", State: "on", Facts: map[string]any{"role": "master", "servers": len(h) - 1, "problems": p.Lines, "behind": clusterBehind(h)}}
		switch {
		case p.Down:
			l.State = "warn"
		case len(p.Lines) > 0:
			l.State = "partial"
		}
		return l, true
	case cluster.RoleSlave:
		l := secLayer{ID: "cluster", State: "on", Facts: map[string]any{"role": "slave", "master": st.MasterName, "follow": st.Mode == cluster.ModeFollow, "last_sync_msg": st.LastSyncMsg}}
		if !st.LastSyncAt.IsZero() {
			l.Facts["last_sync"] = st.LastSyncAt.Format("2 Jan 15:04")
		}
		changes, err := preview(nil)
		if err != nil {
			l.State = "warn"
			l.Facts["error"] = err.Error()
			return l, true
		}
		pending := 0
		for _, c := range changes {
			if !c.Pinned {
				pending++
			}
		}
		l.Facts["pending"] = pending
		if pending > 0 || st.Mode != cluster.ModeFollow {
			l.State = "partial"
		}
		return l, true
	}
	return secLayer{}, false
}

// secRateLimitLayer counts domains with the request rate limit turned off, like /domains/ratelimit shows them
func secRateLimitLayer(st rateLimitStatus, alerts bool) secLayer {
	var off []any
	for _, d := range st.Domains {
		if d.Mode == "off" {
			off = append(off, d.Domain)
		}
	}
	l := secLayer{ID: "web_ratelimit", State: "on", Facts: map[string]any{
		"domains": len(st.Domains), "off": off, "per_ip": st.Default.PerIP, "per_site": st.Default.PerSite, "alerts": alerts,
	}}
	switch {
	case len(off) == len(st.Domains):
		l.State = "off"
	case len(off) > 0:
		l.State = "partial"
	}
	return l
}

var (
	secServerBlockRe = map[string]*regexp.Regexp{
		"nginx":  regexp.MustCompile(`(?m)^\s*server\s*\{`),
		"apache": regexp.MustCompile(`(?i)<VirtualHost\b`),
	}
	secHiddenRuleRe = map[string]*regexp.Regexp{
		"nginx":  regexp.MustCompile(`location\s+~\*?\s+"?/\\\.\(\?!well-known/?\)"?\s*\{\s*(?:#[^\n]*\s*)*(?:deny\s+all|return\s+40[34])`),
		"apache": regexp.MustCompile(`(?i)<(?:LocationMatch|DirectoryMatch)\s+"?/\\\.\(\?!well-known/?\)"?\s*>\s*(?:#[^\n]*\s*)*Require\s+all\s+denied`),
	}
	secVhostTemplateNames = map[string]string{"docker_nginx_domain": "Nginx", "docker_openresty_domain": "OpenResty", "docker_apache_domain": "Apache"}
)

// secHiddenFilesMissing says which server blocks of a vhost template don't deny hidden files, like the rule the default templates ship with
func secHiddenFilesMissing(kind, content string) (blocks, missing int) {
	starts := secServerBlockRe[kind].FindAllStringIndex(content, -1)
	for i, st := range starts {
		end := len(content)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		if !secHiddenRuleRe[kind].MatchString(content[st[0]:end]) {
			missing++
		}
	}
	return len(starts), missing
}

// secHiddenFilesLayer checks the vhost templates new domains get for the hidden files rule
func secHiddenFilesLayer(files map[string]string) secLayer {
	var bad []any
	checked := 0
	for _, key := range []string{"docker_apache_domain", "docker_nginx_domain", "docker_openresty_domain"} {
		content := files[key]
		if strings.TrimSpace(content) == "" {
			continue
		}
		kind := "nginx"
		if key == "docker_apache_domain" {
			kind = "apache"
		}
		checked++
		if blocks, missing := secHiddenFilesMissing(kind, content); blocks == 0 || missing > 0 {
			bad = append(bad, secVhostTemplateNames[key])
		}
	}
	l := secLayer{ID: "hidden_files", State: "on", Facts: map[string]any{"checked": checked, "missing": bad}}
	switch {
	case checked == 0:
		l.State = "unknown"
	case len(bad) == checked:
		l.State = "off"
	case len(bad) > 0:
		l.State = "warn"
	}
	return l
}

// secMailServiceLayers reads the docker-mailserver services from mailserver.env, the same switches as /emails/settings
func secMailServiceLayers(env map[string]string) []secLayer {
	on := func(k string) bool { return strings.Trim(env[k], `"' `) == "1" }
	spam := on("ENABLE_RSPAMD") || (on("ENABLE_AMAVIS") && on("ENABLE_SPAMASSASSIN"))
	filter := secLayer{ID: "mail_filter", State: "on", Facts: map[string]any{
		"rspamd": on("ENABLE_RSPAMD"), "spamassassin": on("ENABLE_AMAVIS") && on("ENABLE_SPAMASSASSIN"), "clamav": on("ENABLE_CLAMAV"),
	}}
	switch {
	case !spam && !on("ENABLE_CLAMAV"):
		filter.State = "off"
	case !spam:
		filter.State = "partial"
	}
	f2b := secLayer{ID: "mail_fail2ban", State: "off"}
	if on("ENABLE_FAIL2BAN") {
		f2b.State = "on"
	}
	// Rspamd checks DMARC itself, OpenDMARC is off with it
	dmarc := on("ENABLE_OPENDMARC") || on("ENABLE_RSPAMD")
	auth := secLayer{ID: "mail_auth", State: "on", Facts: map[string]any{"dkim": on("ENABLE_OPENDKIM"), "dmarc": dmarc}}
	switch {
	case !on("ENABLE_OPENDKIM") && !dmarc:
		auth.State = "off"
	case !on("ENABLE_OPENDKIM") || !dmarc:
		auth.State = "partial"
	}
	return []secLayer{filter, f2b, auth}
}

// secFTPLayer reads vsftpd.conf like vsftpd does, the last value wins and a missing key takes vsftpd's own default
func secFTPLayer(conf string) secLayer {
	v := map[string]string{"anonymous_enable": "YES", "chroot_local_user": "NO", "ssl_enable": "NO"}
	for _, line := range strings.Split(conf, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, val, ok := strings.Cut(line, "="); ok {
			v[strings.TrimSpace(k)] = strings.ToUpper(strings.TrimSpace(val))
		}
	}
	l := secLayer{ID: "ftp", State: "on", Facts: map[string]any{
		"anonymous": v["anonymous_enable"] == "YES", "chroot": v["chroot_local_user"] == "YES", "tls": v["ssl_enable"] == "YES",
	}}
	if v["anonymous_enable"] == "YES" || v["chroot_local_user"] != "YES" {
		l.State = "warn"
	}
	return l
}

// secImageUpdateCmd is the opencli command that updates a service image, phpMyAdmin has its own update flag
func secImageUpdateCmd(id, image string) string {
	if id == "image_phpmyadmin" {
		return "opencli update --phpmyadmin"
	}
	return "opencli docker-update " + image
}

// secServiceImages are the system containers whose images admins update themselves, checked only while running
var secServiceImages = []struct{ id, container string }{
	{"image_mailserver", "openadmin_mailserver"},
	{"image_roundcube", "openadmin_roundcube"},
	{"image_phpmyadmin", "phpmyadmin"},
}

// secServiceImageLayers compares each running service's image with the registry, the same digest check as /services/podman, plus the last Trivy scan from there
var secServiceImageLayers = func() []secLayer {
	vulns := podmanVulnStatusSnapshot()
	var out []secLayer
	for _, svc := range secServiceImages {
		info, err := podmanRunRunStdout("inspect", "--type", "container", "--format", "{{.State.Running}}|{{.ImageName}}", svc.container)
		running, ref, _ := strings.Cut(strings.TrimSpace(info), "|")
		if err != nil || running != "true" || ref == "" {
			continue
		}
		l := secLayer{ID: svc.id, State: "on", Facts: map[string]any{"image": ref}}
		if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
			l.Facts["tag"] = ref[i+1:]
		}
		available, err := podmanCheckImageUpdateRun(ref)
		l.Facts["update"] = available
		switch {
		case err != nil:
			l.State = "unknown"
		case available:
			l.State = "partial"
		}
		if st, ok := vulns[ref]; ok {
			_, sum := podmanGroupVulns(st.Details)
			l.Facts["scanned"] = st.CheckedAt.Format("2 Jan")
			l.Facts["fixable"], l.Facts["critical_fixable"] = sum.Fixable, sum.CriticalFixable
			if sum.CriticalFixable > 0 {
				l.State = "warn"
			}
		}
		out = append(out, l)
	}
	return out
}

// secCloudflareNets are Cloudflare's published edge ranges, cloudflare.com/ips
var secCloudflareNets = func() []*net.IPNet {
	var out []*net.IPNet
	for _, c := range strings.Fields(`173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 108.162.192.0/18
		190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 104.16.0.0/13 104.24.0.0/14 172.64.0.0/13
		131.0.72.0/22 2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32`) {
		if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, n)
		}
	}
	return out
}()

// secLookupIP is swapped in tests
var secLookupIP = func(ctx context.Context, host string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	return net.DefaultResolver.LookupHost(ctx, host)
}

// secDomainCloudflareOnly maps every domain to whether its Caddy file imports cloudflare-only
func secDomainCloudflareOnly() map[string]bool {
	entries, err := os.ReadDir(CaddyDomainsConfDir)
	if err != nil {
		return nil
	}
	out := map[string]bool{}
	for _, e := range entries {
		if d, ok := strings.CutSuffix(e.Name(), ".conf"); ok && !e.IsDir() {
			out[d] = readDomainConf(d).Cloudflare
		}
	}
	return out
}

// secCloudflareLayer finds domains proxied through Cloudflare without Cloudflare-only, and Cloudflare-only domains that aren't proxied
func secCloudflareLayer(ctx context.Context, domains map[string]bool) (secLayer, bool) {
	type res struct {
		domain  string
		proxied bool
		ok      bool
	}
	ch := make(chan res)
	sem := make(chan struct{}, 10)
	for d := range domains {
		go func(d string) {
			sem <- struct{}{}
			defer func() { <-sem }()
			ips, err := secLookupIP(ctx, d)
			if err != nil || len(ips) == 0 {
				ch <- res{domain: d}
				return
			}
			// proxied only when every address is a Cloudflare edge, a grey cloud points at the server
			proxied := true
			for _, ip := range ips {
				p := net.ParseIP(ip)
				if p == nil || !slices.ContainsFunc(secCloudflareNets, func(n *net.IPNet) bool { return n.Contains(p) }) {
					proxied = false
				}
			}
			ch <- res{d, proxied, true}
		}(d)
	}
	var open, broken []string
	proxiedN, onlyN := 0, 0
	for range domains {
		r := <-ch
		only := domains[r.domain]
		if only {
			onlyN++
		}
		if !r.ok {
			continue
		}
		if r.proxied {
			proxiedN++
		}
		switch {
		case r.proxied && !only:
			open = append(open, r.domain)
		case !r.proxied && only:
			broken = append(broken, r.domain)
		}
	}
	if proxiedN == 0 && onlyN == 0 {
		return secLayer{}, false
	}
	sort.Strings(open)
	sort.Strings(broken)
	l := secLayer{ID: "cloudflare", State: "on", Facts: map[string]any{"proxied": proxiedN, "only": onlyN, "open": open, "broken": broken}}
	switch {
	case len(broken) > 0:
		l.State = "warn"
	case len(open) > 0:
		l.State = "partial"
	}
	return l, true
}

// secMinPasswordStrength is the lowest minimum password strength we call safe, the panel's own default
const secMinPasswordStrength = 50

// MailHoldFile has the sender whose mail Sentinel last put on hold, until the admin releases or deletes it
var MailHoldFile = "/tmp/sentinel.mailhold"

// SMTPBlockLogPath is where Sentinel writes accounts the port 25 block stopped
var SMTPBlockLogPath = "/var/log/openpanel/admin/smtp_block.log"

// secSMTPBlockLog counts blocked attempts since a time and which accounts made them, lines look like "2026-12-14 21:00:00 bob: at least 12 attempts to 3 mail servers"
func secSMTPBlockLog(path string, since time.Time) (attempts int, accounts []string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, nil
	}
	for _, line := range strings.Split(string(b), "\n") {
		if len(line) < 21 {
			continue
		}
		t, err := time.ParseInLocation("2006-01-02 15:04:05", line[:19], time.Local)
		if err != nil || t.Before(since) {
			continue
		}
		user, rest, ok := strings.Cut(line[20:], ": ")
		if !ok {
			continue
		}
		n := 1
		fmt.Sscanf(rest, "at least %d", &n)
		attempts += n
		if !slices.Contains(accounts, user) {
			accounts = append(accounts, user)
		}
	}
	return attempts, accounts
}

// loadSecurityCache reads the result the last run left on disk, it counts as fresh for as long as it is younger than the TTL
func loadSecurityCache() {
	b, err := os.ReadFile(SecurityCenterCachePath)
	if err != nil {
		return
	}
	var rep secReport
	if json.Unmarshal(b, &rep) != nil {
		return
	}
	at, err := time.Parse(time.RFC3339, rep.CheckedAt)
	if err != nil {
		return
	}
	secCache.Lock()
	if secCache.report == nil {
		secCache.report, secCache.at = &rep, at
	}
	secCache.Unlock()
}

// WarmSecurityCenter loads the saved result at startup and refreshes it in the background when it's old, so the first visit doesn't wait
func WarmSecurityCenter(delay time.Duration) {
	loadSecurityCache()
	go func() {
		time.Sleep(delay)
		secVulnData()
		secCache.Lock()
		stale := secCache.report == nil || time.Since(secCache.at) > securityCenterTTL
		secCache.Unlock()
		if stale {
			refreshSecurityStatus(false)
			return
		}
		// an update or a reboot restarts OpenAdmin, the saved result still has the old versions
		recheckSecurity("panel_updates", "os", "os_updates")
	}()
}

// SecRow is one protection on the page
type SecRow struct {
	ID, Stage, Name, Tool, State string
	Does, Now, Why, Rec, Act     string
	MemoryMB                     int
	// RecHTML is Rec with its [text](/path) links turned into anchors
	RecHTML template.HTML
	// ActLines is Recent activity one item per line, split from Act when a row doesn't set it
	ActLines []string
	// Optional is a protection this server can do without, off it isn't something to fix
	Optional bool
	// Docs is the openpanel.com guide for setting it up, empty when there's none
	Docs string
	// Status is what the admin sees: ok, todo, optional or unknown
	Status, Label string
	// Button turns the protection on or off right on the page
	Button *SecButton
}

// SecButton posts Value as the action to Href
type SecButton struct{ Href, Value, Label string }

// SecStage groups rows by where in the request path they act
type SecStage struct {
	Key, Title, Sub string
	Rows            []SecRow
}

type securityCenterPageData struct {
	webtemplates.Chrome
	CSRFToken string
	Flashes   []auth.Flash
	// Checking is the admin waiting on a run, Updating is a quiet refresh of an old result
	Checking, Updating bool
	Error              string
	CheckedAt, Ago     string
	Stages             []SecStage
	Rows, Todo         []SecRow
	Working, Optional  int
	NoWebsites         bool
	// Sections are the areas the page lists
	Sections []SecSection
	Icons    map[string]template.HTML
	// Risk, Review and Areas feed the summary line, Bad counts areas that need attention
	Risk, Review, Areas, Bad int
}

var secLinkRe = regexp.MustCompile(`\[([^\]]+)\]\((/[^)\s]*)\)`)

// secLinkify escapes the text and turns [text](/path) into a link, only local paths are allowed
func secLinkify(s string) template.HTML {
	out := secLinkRe.ReplaceAllString(html.EscapeString(s), `<a href="$2" class="text-blue-600 hover:underline dark:text-blue-400">$1</a>`)
	return template.HTML(out)
}

// secSentences splits text into sentences at ". " before a capital or a digit, IPs and versions have no space after the dot
func secSentences(s string) []string {
	var out []string
	for s = strings.TrimSpace(s); s != ""; {
		cut := -1
		for i := 0; i+2 < len(s); i++ {
			if s[i] == '.' && s[i+1] == ' ' && (s[i+2] >= 'A' && s[i+2] <= 'Z' || s[i+2] >= '0' && s[i+2] <= '9') {
				cut = i + 1
				break
			}
		}
		if cut < 0 {
			out = append(out, s)
			break
		}
		out = append(out, s[:cut])
		s = strings.TrimSpace(s[cut:])
	}
	return out
}

// secRecOK replaces the advice once a row is OK, so it points to where the setting lives instead of saying fix it
var secRecOK = map[string]string{
	"firewall":         "No action needed. Manage ports and rules in [Firewall](/security/firewall).",
	"flood":            "No action needed. The connection limit is set in [Notifications](/settings/notifications).",
	"brute_force":      "No action needed. Manage it in [Firewall](/security/firewall).",
	"crowdsec":         "No action needed. Manage it on the [CrowdSec](/security/crowdsec) page.",
	"blocklists":       "No action needed. Manage blocklists in [Firewall](/security/firewall).",
	"ssl":              "No action needed. Certificates are listed on the [Domains](/domains) page.",
	"waf":              "No action needed. Manage it on the [WAF](/security/waf) page.",
	"waf_rules":        "No action needed. The [rule set](/security/waf/rules) is kept up to date.",
	"hidden_files":     "No action needed. Keep the rule when editing the [VirtualHost templates](/domains/vhost-templates).",
	"web_ratelimit":    "No action needed. Adjust limits per domain in [Rate limiting](/domains/ratelimit).",
	"cloudflare":       "No action needed. When you proxy another domain through Cloudflare, enable Cloudflare-only access for it on the [Domains](/domains) page.",
	"bot_control":      "No action needed. Manage it in [AI & Bot Control](/security/bot-control).",
	"default_php":      "No action needed. The default is set in [Defaults](/settings/defaults#default-php).",
	"eol_php":          "No action needed.",
	"wp_vulns":         "No action needed. Scans are listed on the [Websites](/websites) page.",
	"realtime_scan":    "No action needed.",
	"malware_scan":     "No action needed.",
	"mail_filter":      "No action needed. Mail services are set in [Email settings](/emails/settings).",
	"mail_fail2ban":    "No action needed. Mail services are set in [Email settings](/emails/settings).",
	"mail_auth":        "No action needed. Mail services are set in [Email settings](/emails/settings).",
	"ptr":              "No action needed. If the server IP or the panel domain changes, update the PTR record with your provider.",
	"rbl_server":       "No action needed. You are notified if the IP address gets listed.",
	"smtp_block":       "No action needed. Manage allowed accounts in [SMTP restrictions](/security/smtp-restrictions).",
	"email_ratelimit":  "No action needed. Set a limit for new domains in [Domain limits](/emails/domain-limits).",
	"mail_queue":       "No action needed. Held mail is reviewed on the [Queue](/emails/queue) page.",
	"image_mailserver": "No action needed. Images can be checked on the [Podman](/services/podman#images) page.",
	"image_roundcube":  "No action needed. Images can be checked on the [Podman](/services/podman#images) page.",
	"image_phpmyadmin": "No action needed. Images can be checked on the [Podman](/services/podman#images) page.",
	"os":               "No action needed. Before support ends, [migrate](/server/migrate) the accounts to a server with a current release.",
	"kernel":           "No action needed.",
	"os_updates":       "No action needed. Run opencli update --system in the [Terminal](/terminal) when updates appear.",
	"panel_updates":    "No action needed. Update preferences are set in [Updates](/settings/updates).",
	"cluster":          "No action needed. Servers are managed in [Multi-server](/server/cluster).",
	"admin_access":     "No action needed. Access is managed in [Firewall](/security/firewall) and [Basic Auth](/security/basic_auth).",
	"admin_2fa":        "No action needed. New administrators should also enable [two-factor authentication](/security/2fa) or add a [passkey](/security/passkeys).",
	"api_access":       "No action needed. The API is managed in [API settings](/settings/api).",
	"ssh":              "No action needed. Manage it in [SSH settings](/server/ssh).",
	"sudo":             "No action needed.",
	"login_alerts":     "No action needed. Alerts are set in [Notifications](/settings/notifications).",
	"ftp":              "No action needed. The configuration is in [FTP settings](/services/ftp/settings).",
	"panel_logins":     "No action needed.",
	"user_passwords":   "No action needed. Password rules are set in [Passwords & 2FA](/settings/open-panel#passwords).",
	"user_limits":      "No action needed. Limits are set on each [plan](/plans).",
	"user_agents":      "No action needed. Manage the list in [Blocked user agents](/security/blacklist-useragents).",
}

// secDocs are the guides on openpanel.com for what a row recommends
var secDocs = map[string]string{
	"admin_access":    "/docs/articles/dev-experience/limit_access_to_openadmin/",
	"admin_2fa":       "/docs/admin/security/2fa/",
	"api_access":      "/docs/admin/settings/api/",
	"ssh":             "/docs/admin/advanced/ssh/",
	"firewall":        "/docs/admin/security/firewall/",
	"blocklists":      "/docs/articles/security/csf-blocklists/",
	"flood":           "/docs/articles/security/how-to-limit-connections-csf/",
	"crowdsec":        "/docs/admin/security/crowdsec/",
	"waf":             "/docs/admin/security/waf/",
	"bot_control":     "/docs/admin/security/bot-control/",
	"user_agents":     "/docs/admin/security/blacklist-useragents/",
	"cloudflare":      "/docs/articles/domains/cloudflare-with-openpanel/",
	"ssl":             "/docs/articles/domains/ssl-troubleshooting-guide/",
	"eol_php":         "/docs/articles/user-experience/how-to-remove-old-php-versions/",
	"realtime_scan":   "/docs/opencli/malware-realtime/",
	"panel_logins":    "/docs/articles/dev-experience/rate_limiting_for_openpanel/",
	"panel_updates":   "/docs/articles/install-update/how-to-enable-auto-update-openpanel/",
	"kernel":          "/docs/articles/security/kernel-livepatch/",
	"login_alerts":    "/docs/admin/settings/notifications/",
	"smtp_block":      "/docs/admin/security/smtp-restrictions/",
	"email_ratelimit": "/docs/admin/emails/domain-limits/",
	"mail_queue":      "/docs/admin/emails/queue/",
	"ptr":             "/docs/articles/email/reverse-dns-ptr-record/",
	"mail_auth":       "/docs/articles/email/how-to-setup-dkim-for-mailserver/",
	"mail_fail2ban":   "/docs/articles/email/how-to-setup-fail2ban-mailserver-openpanel/",
	"ftp":             "/docs/articles/user-experience/how-to-setup-tls-ftp-in-openpanel/",
}

// secStatus sorts a row into what the admin has to do about it
func secStatus(r *SecRow) {
	if p, ok := secDocs[r.ID]; ok && r.Docs == "" {
		r.Docs = "https://openpanel.com" + p
	}
	r.RecHTML = secLinkify(r.Rec)
	if len(r.ActLines) == 0 {
		r.ActLines = secSentences(r.Act)
	}
	switch {
	case r.State == "on":
		r.Status, r.Label = "ok", "OK"
	case r.State == "unknown":
		r.Status, r.Label = "unknown", "Unknown"
	case r.Optional && (r.State == "off" || r.State == "missing" || r.State == "partial"):
		r.Status, r.Label = "optional", "Optional"
	case r.State == "partial":
		r.Status, r.Label = "todo", "Review"
	case r.State == "warn":
		r.Status, r.Label = "todo", "At risk"
	case r.State == "off":
		r.Status, r.Label = "todo", "Disabled"
	default:
		r.Status, r.Label = "todo", "Not installed"
	}
	if r.Status == "ok" {
		ok, found := secRecOK[r.ID]
		if !found {
			ok = "No action needed."
		}
		r.RecHTML = secLinkify(ok)
	}
}

// secAgo says how long ago a check ran, in words
func secAgo(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "just now"
	case d < time.Hour:
		return secPlural(int(d.Minutes()), "minute", "minutes") + " ago"
	case d < 48*time.Hour:
		return secPlural(int(d.Hours()), "hour", "hours") + " ago"
	}
	return secPlural(int(d.Hours()/24), "day", "days") + " ago"
}

// ServeSecurityCenter handles GET/POST /security/center.
func (s *SecurityCenter) ServeSecurityCenter(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		refreshSecurityStatus(true)
		http.Redirect(w, r, "/security/center", http.StatusSeeOther)
		return
	}
	// a setting saved a moment ago is checked again before the page is shown
	current := waitSecurityRecheck(secRecheckWait)
	secCache.Lock()
	rep, at, running, manual, errText := secCache.report, secCache.at, secCache.running, secCache.manual, secCache.err
	secCache.Unlock()
	if !running && (rep == nil && errText == "" || time.Since(at) > securityCenterTTL) {
		// an old result stays on the page while the new one is made
		refreshSecurityStatus(rep == nil)
		running, manual = true, rep == nil
	}
	data := securityCenterPageData{
		Chrome:    buildChrome(r, "Security center"),
		CSRFToken: csrf.Token(r),
		Flashes:   auth.PopFlashes(w, r, s.Sessions),
		Checking:  running && (manual || rep == nil) || !current,
		Updating:  running && !manual && rep != nil,
		Error:     errText,
	}
	// a re-check with results already on screen is a toast like on other pages, the first check gets the big spinner
	if data.Checking && rep != nil {
		data.Flashes = append(data.Flashes, auth.Flash{Category: "info", Message: secCheckingNote(current || running && manual) + " The page reloads when the check is complete."})
	}
	if rep != nil {
		with, total := s.admin2FA()
		sites := s.websiteCount()
		rows := securityRows(rep, with, total, sites)
		secResellerAccess(rows, s.resellerCount())
		if row, ok := secWebsiteVulnRow(s.wordpressSites()); ok {
			rows = secInsertAfter(rows, "ssl", row)
		}
		panelUsers := s.panelUsernames()
		if row, ok := secSudoRow(secSudoers(SudoersPath, GroupFilePath), panelUsers); ok {
			rows = append(rows, row)
		}
		if row, ok := secPanelLoginsRow(panelUsers, ShadowPath, PasswdPath); ok {
			rows = append(rows, row)
		}
		if row, ok := secUserLimitsRow(s.planUsage()); ok {
			rows = secInsertAfter(rows, "user_passwords", row)
		}
		if status, err := phpWatchStatuses(); err == nil {
			if row, ok := secEOLPHPRow(s.domainPHPVersions(), status, s.patchedPHPDomains(status, time.Now())); ok {
				rows = secInsertAfter(rows, "default_php", row)
			}
		}
		rows = append(rows, secVulnRow(secVulnData()))
		snuffle, inis := s.phpState(at)
		if row, ok := secSnuffleupagusRow(secSnuffleupagusInstalled(), snuffle, loadSnuffleupagusRules().Server); ok {
			rows = append(rows, row)
		}
		for _, f := range []func() (SecRow, bool){
			func() (SecRow, bool) { return secURLIncludeRow(inis) },
			func() (SecRow, bool) { return secDisplayErrorsRow(inis) },
			func() (SecRow, bool) { return secDisabledFunctionsRow(inis, snuffle) },
		} {
			if row, ok := f(); ok {
				rows = append(rows, row)
			}
		}
		if row, ok := secEmailRateLimitRow(emailAccountsFromFile(), parsePostfwdRules(readPostfwdRaw())); ok {
			if env, err := parseEnvFile(); err == nil && env["ENABLE_POSTFWD"] == "0" {
				secPostfwdOff(&row)
			}
			rows = secInsertAfter(rows, "smtp_block", row)
		}
		if checkMailserverStatus() != "running" {
			rows = secWithoutMail(rows)
		}
		if until, paused := currentNotificationsPause(); paused {
			secNotificationsPaused(rows, until)
		}
		secSortRows(rows)
		data.NoWebsites = sites == 0
		for i := range rows {
			switch rows[i].Status {
			case "ok":
				data.Working++
			case "optional":
				data.Optional++
			case "todo":
				data.Todo = append(data.Todo, rows[i])
			}
		}
		data.Rows = rows
		data.Stages = securityStages(rows)
		data.Sections = secGroups(rows)
		data.Icons = secIcons
		for _, r := range rows {
			switch secTone(r) {
			case "risk":
				data.Risk++
			case "todo":
				data.Review++
			}
		}
		for _, sec := range data.Sections {
			for _, g := range sec.Groups {
				data.Areas++
				if g.Tone == "risk" || g.Tone == "todo" {
					data.Bad++
				}
			}
		}
		if t, err := time.Parse(time.RFC3339, rep.CheckedAt); err == nil {
			data.CheckedAt = t.Local().Format("2 Jan 15:04")
			data.Ago = secAgo(time.Since(t))
		}
	}
	if err := webtemplates.Render(w, "security_center.html", data); err != nil {
		log.Printf("render security_center.html: %v", err)
	}
}

// wordpressSites lists the WordPress sites the vulnerability scan covers
func (s *SecurityCenter) wordpressSites() []string {
	if s.MySQL == nil {
		return nil
	}
	rows, err := s.MySQL.Query("SELECT site_name FROM sites WHERE LOWER(type) = 'wordpress' ORDER BY site_name")
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var n string
		if rows.Scan(&n) == nil && n != "" {
			out = append(out, n)
		}
	}
	return out
}

// secWebsiteVulnRow sums up the reports opencli websites-vulnerability left for each WordPress site
func secWebsiteVulnRow(sites []string) (SecRow, bool) {
	if len(sites) == 0 {
		return SecRow{}, false
	}
	r := SecRow{ID: "wp_vulns", Stage: "web", Name: "WordPress vulnerabilities", Tool: "Vulnerability scan",
		Does: "Checks WordPress core, plugins and themes on each site against a database of known vulnerabilities.",
		Why:  "Outdated plugins and themes with known vulnerabilities are the most common way WordPress sites are compromised.",
		Rec:  "Run a vulnerability scan for each site on the [Websites](/websites) page, and update or remove the affected plugins and themes."}
	var affected, unscanned []string
	issues := 0
	for _, site := range sites {
		// a clean report parses to nil, so the file tells scanned from not scanned
		if _, err := os.Stat(reportFile(WebsitesVulnerabilityDir, site)); err != nil {
			unscanned = append(unscanned, site)
			continue
		}
		if rep := readVulnerabilities(site); rep.Count() > 0 {
			affected = append(affected, fmt.Sprintf("%s (%d)", site, rep.Total))
			issues += rep.Total
		}
	}
	scanned := len(sites) - len(unscanned)
	switch {
	case len(affected) > 0:
		r.State = "warn"
		r.Now = fmt.Sprintf("%s found on %s.", secPlural(issues, "known vulnerability", "known vulnerabilities"), secPlural(len(affected), "site", "sites"))
	case scanned == 0:
		r.State = "off"
		r.Now = fmt.Sprintf("None of the %s has been scanned.", secPlural(len(sites), "WordPress site", "WordPress sites"))
	case len(unscanned) > 0:
		r.State = "partial"
		r.Now = fmt.Sprintf("No known vulnerabilities on %s, %d not scanned yet.", secPlural(scanned, "scanned site", "scanned sites"), len(unscanned))
	default:
		r.State = "on"
		r.Now = fmt.Sprintf("No known vulnerabilities on %s.", secPlural(len(sites), "WordPress site", "WordPress sites"))
	}
	var act []string
	if len(affected) > 0 {
		act = append(act, "Affected: "+secShortList(affected)+".")
	}
	if len(unscanned) > 0 && len(affected) > 0 {
		act = append(act, "Not scanned: "+secShortList(unscanned)+".")
	}
	r.Act = strings.Join(act, " ")
	secStatus(&r)
	return r, true
}

// secPostfwdOff flags the rate limit row when postfwd is off, the limits are only words then
func secPostfwdOff(r *SecRow) {
	r.State = "warn"
	r.Now = "Postfwd is disabled in Email settings, so sending limits are not enforced."
	r.Act = ""
	r.ActLines = nil
	r.Rec = "Enable Postfwd in [Email settings](/emails/settings), then set a sending limit for every domain with email accounts in [Domain limits](/emails/domain-limits)."
	secStatus(r)
}

// secEmailRateLimitRow checks every domain with email accounts has a sending limit, no row without accounts
func secEmailRateLimitRow(accounts []emailQuota, rules []postfwdRule) (SecRow, bool) {
	var domains []string
	for _, a := range accounts {
		if _, d, ok := strings.Cut(a.Email, "@"); ok && d != "" {
			d = strings.ToLower(d)
			if !slices.Contains(domains, d) {
				domains = append(domains, d)
			}
		}
	}
	if len(domains) == 0 {
		return SecRow{}, false
	}
	limited := map[string]bool{}
	for _, r := range rules {
		limited[strings.ToLower(r.Domain)] = true
	}
	var missing []string
	for _, d := range domains {
		if !limited[d] {
			missing = append(missing, d)
		}
	}
	sort.Strings(missing)
	r := SecRow{ID: "email_ratelimit", Stage: "mail", Name: "Email rate limits", Tool: "postfwd",
		Does: "Limits how many emails each domain can send per hour.",
		Why:  "A compromised email account or website can send thousands of spam messages in minutes. A sending limit stops it early and protects the server's IP reputation.",
		Rec:  "Set a sending limit for every domain with email accounts in [Domain limits](/emails/domain-limits)."}
	switch {
	case len(missing) == 0:
		r.State = "on"
		r.Now = fmt.Sprintf("All %d domains with email accounts have a sending limit.", len(domains))
		if len(domains) == 1 {
			r.Now = "The domain with email accounts has a sending limit."
		}
	case len(missing) == len(domains):
		r.State = "off"
		r.Now = fmt.Sprintf("None of the %d domains with email accounts has a sending limit.", len(domains))
		if len(domains) == 1 {
			r.Now = "The domain with email accounts has no sending limit."
		}
	default:
		r.State = "partial"
		r.Now = fmt.Sprintf("%d of %d domains with email accounts have no sending limit.", len(missing), len(domains))
	}
	if len(missing) > 0 {
		r.Act = "No limit: " + secShortList(missing) + "."
	}
	secStatus(&r)
	return r, true
}

// secShortList joins up to 5 names and says how many more there are
func secShortList(l []string) string {
	if len(l) <= 5 {
		return strings.Join(l, ", ")
	}
	return fmt.Sprintf("%s and %d more", strings.Join(l[:5], ", "), len(l)-5)
}

// secInsertAfter puts a row right after the one with the given id, or at the end
func secInsertAfter(rows []SecRow, id string, row SecRow) []SecRow {
	for i := range rows {
		if rows[i].ID == id {
			return slices.Insert(rows, i+1, row)
		}
	}
	return append(rows, row)
}

// ShadowPath and PasswdPath are vars so tests can point them at fixtures
var (
	ShadowPath = "/etc/shadow"
	PasswdPath = "/etc/passwd"
)

// secPanelLoginsRow finds OpenPanel users that can log in to the host, OpenPanel never sets a password or ssh key for them
func secPanelLoginsRow(panelUsers map[string]bool, shadowPath, passwdPath string) (SecRow, bool) {
	if len(panelUsers) == 0 {
		return SecRow{}, false
	}
	homes := map[string]string{}
	if raw, err := os.ReadFile(passwdPath); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if f := strings.Split(line, ":"); len(f) >= 6 && panelUsers[f[0]] {
				homes[f[0]] = f[5]
			}
		}
	}
	raw, err := os.ReadFile(shadowPath)
	if err != nil {
		return SecRow{}, false
	}
	var withPass, withKeys []string
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Split(line, ":")
		if len(f) < 2 || !panelUsers[f[0]] {
			continue
		}
		// ! and * are locked, an empty field means no password is needed at all
		if !strings.HasPrefix(f[1], "!") && !strings.HasPrefix(f[1], "*") {
			withPass = append(withPass, f[0])
		}
	}
	for u, home := range homes {
		for _, k := range []string{"authorized_keys", "authorized_keys2"} {
			if st, err := os.Stat(filepath.Join(home, ".ssh", k)); err == nil && st.Size() > 0 {
				withKeys = append(withKeys, u)
				break
			}
		}
	}
	sort.Strings(withPass)
	sort.Strings(withKeys)
	r := SecRow{ID: "panel_logins", State: "on", Stage: "users", Name: "OpenPanel user logins", Tool: "System accounts",
		Does: "Checks that OpenPanel users cannot log in to the server itself. OpenPanel sets no password and no SSH key for them.",
		Why:  "An OpenPanel user who can log in to the server can manage files and containers outside of OpenPanel, bypassing its limits and checks.",
		Rec:  "In the [Terminal](/terminal), lock the password with passwd -l USER and remove /home/USER/.ssh/authorized_keys. OpenPanel users should manage their files and containers only through OpenPanel."}
	var now []string
	if len(withPass) > 0 {
		now = append(now, secPlural(len(withPass), "OpenPanel user has", "OpenPanel users have")+" a password for the server: "+secShortList(withPass)+".")
	}
	if len(withKeys) > 0 {
		now = append(now, secPlural(len(withKeys), "OpenPanel user has", "OpenPanel users have")+" an SSH key for the server: "+secShortList(withKeys)+".")
	}
	if len(now) > 0 {
		r.State = "warn"
		r.Now = strings.Join(now, " ")
	} else {
		r.Now = "No OpenPanel user can log in to the server with a password or SSH key."
	}
	secStatus(&r)
	return r, true
}

// SudoersPath and GroupFilePath are vars so tests can point them at fixtures
var (
	SudoersPath   = "/etc/sudoers"
	GroupFilePath = "/etc/group"
)

// secSudoEntry is an account that sudoers lets run commands as root
type secSudoEntry struct {
	User   string
	Via    string // the group it came from, empty for a user line
	NoPass bool
}

// secSudoers reads sudoers and its include dir and lists who besides root may use sudo, aliases are left out
func secSudoers(path, groupPath string) []secSudoEntry {
	members := map[string][]string{}
	if raw, err := os.ReadFile(groupPath); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			f := strings.Split(line, ":")
			if len(f) == 4 && f[3] != "" {
				members[f[0]] = strings.Split(f[3], ",")
			}
		}
	}
	var lines []string
	var read func(p string, depth int)
	read = func(p string, depth int) {
		raw, err := os.ReadFile(p)
		if err != nil || depth > 3 {
			return
		}
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if dir, ok := strings.CutPrefix(line, "@includedir "); ok {
				line = "#includedir " + dir
			}
			if dir, ok := strings.CutPrefix(line, "#includedir "); ok {
				entries, _ := os.ReadDir(strings.TrimSpace(dir))
				for _, e := range entries {
					// sudo skips files with a dot or ending in ~, like README
					if n := e.Name(); !e.IsDir() && !strings.Contains(n, ".") && !strings.HasSuffix(n, "~") && n != "README" {
						read(filepath.Join(strings.TrimSpace(dir), n), depth+1)
					}
				}
				continue
			}
			if inc, ok := strings.CutPrefix(line, "@include "); ok {
				read(strings.TrimSpace(inc), depth+1)
				continue
			}
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "Defaults") || strings.Contains(line, "_Alias") {
				continue
			}
			lines = append(lines, line)
		}
	}
	read(path, 0)
	var out []secSudoEntry
	seen := map[string]bool{}
	for _, line := range lines {
		who, rest, ok := strings.Cut(strings.ReplaceAll(line, "\t", " "), " ")
		if !ok || !strings.Contains(rest, "=") {
			continue
		}
		nopass := strings.Contains(rest, "NOPASSWD")
		add := func(u, via string) {
			if u == "" || u == "root" || seen[u+via] {
				return
			}
			seen[u+via] = true
			out = append(out, secSudoEntry{User: u, Via: via, NoPass: nopass})
		}
		if g, ok := strings.CutPrefix(who, "%"); ok {
			for _, m := range members[g] {
				add(strings.TrimSpace(m), g)
			}
			continue
		}
		add(who, "")
	}
	return out
}

// panelUsernames are the OpenPanel accounts, each one is also a Linux user for its rootless podman
func (s *SecurityCenter) panelUsernames() map[string]bool {
	out := map[string]bool{}
	if s.MySQL == nil {
		return out
	}
	rows, err := s.MySQL.Query("SELECT username FROM users")
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var u string
		if rows.Scan(&u) == nil {
			out[u] = true
		}
	}
	return out
}

// secSudoRow flags hosting accounts with sudo, that is root on the whole server, and passwordless sudo for anyone
func secSudoRow(entries []secSudoEntry, panelUsers map[string]bool) (SecRow, bool) {
	r := SecRow{ID: "sudo", State: "on", Stage: "users", Name: "Sudo access", Tool: "sudoers",
		Does: "Lists the system accounts besides root that can run commands as root with sudo.",
		Why:  "Every OpenPanel user is also a system account. If one of them has sudo, a hacked website or password gives root access to the whole server.",
		Rec:  "Remove sudo access for OpenPanel users from /etc/sudoers, /etc/sudoers.d and the sudo or wheel group, in the [Terminal](/terminal) with visudo and gpasswd -d USER sudo. Give sudo only to administrator accounts, and avoid NOPASSWD."}
	var panel, nopass, others []string
	for _, e := range entries {
		name := e.User
		if e.Via != "" {
			name += " (group " + e.Via + ")"
		}
		switch {
		case panelUsers[e.User]:
			panel = append(panel, name)
		case e.NoPass:
			nopass = append(nopass, name)
		default:
			others = append(others, name)
		}
	}
	switch {
	case len(panel) > 0:
		r.State = "warn"
		r.Now = secPlural(len(panel), "OpenPanel user has", "OpenPanel users have") + " sudo access: " + secShortList(panel) + "."
	case len(nopass) > 0:
		r.State = "partial"
		r.Now = secPlural(len(nopass), "account can", "accounts can") + " use sudo without a password: " + secShortList(nopass) + "."
	case len(others) > 0:
		r.Now = "Only administrator accounts have sudo access."
	default:
		r.Now = "Only root has sudo access."
	}
	if len(others) > 0 {
		r.ActLines = []string{"Sudo with a password: " + secShortList(others) + "."}
	}
	secStatus(&r)
	return r, true
}

// secPlanUsage is a plan with users on it and the limits that apply to them
type secPlanUsage struct {
	Name                            string
	CPU, RAM, Disk, Inodes, PortMbs string
	Users                           int
}

// planUsage lists plans that have users, nil when the database is down
func (s *SecurityCenter) planUsage() []secPlanUsage {
	if s.MySQL == nil {
		return nil
	}
	rows, err := s.MySQL.Query(`SELECT p.name, COALESCE(p.cpu,''), COALESCE(p.ram,''), COALESCE(p.disk_limit,''), COALESCE(p.inodes_limit,''), COALESCE(p.bandwidth,''), COUNT(u.id)
		FROM plans p JOIN users u ON u.plan_id = p.id GROUP BY p.id, p.name, p.cpu, p.ram, p.disk_limit, p.inodes_limit, p.bandwidth`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []secPlanUsage
	for rows.Next() {
		var p secPlanUsage
		if rows.Scan(&p.Name, &p.CPU, &p.RAM, &p.Disk, &p.Inodes, &p.PortMbs, &p.Users) == nil {
			out = append(out, p)
		}
	}
	return out
}

// secUnlimited reads a plan limit the way opencli does, a leading 0 like "0", "0g" or "0 GB" is unlimited
func secUnlimited(v string) bool {
	v = strings.TrimSpace(v)
	if v == "" {
		return true
	}
	n, err := strconv.ParseFloat(strings.TrimRight(strings.Fields(v)[0], "gGmMkKbB"), 64)
	return err == nil && n == 0
}

// secUserLimitsRow lists plans whose users can use all of a server resource, which only matters when several users share the server
func secUserLimitsRow(plans []secPlanUsage) (SecRow, bool) {
	users := 0
	for _, p := range plans {
		users += p.Users
	}
	if users == 0 {
		return SecRow{}, false
	}
	r := SecRow{ID: "user_limits", State: "on", Stage: "users", Name: "User resource limits", Tool: "Plans",
		Does: "Limits the CPU, memory, disk space, files and port speed each user can use, based on their hosting plan.",
		Why:  "A user without limits can use the resources of the whole server and slow down or take down the websites of all other users.",
		Rec:  "Set limits for CPU, memory, disk, inodes and port speed on every [plan](/plans) that is used by more than one user. Unlimited is fine when a single user is the only account on the server."}
	var lines []string
	unlimitedUsers := 0
	for _, p := range plans {
		var what []string
		for _, l := range []struct{ name, v string }{{"CPU", p.CPU}, {"memory", p.RAM}, {"disk", p.Disk}, {"inodes", p.Inodes}, {"port speed", p.PortMbs}} {
			if secUnlimited(l.v) {
				what = append(what, l.name)
			}
		}
		if len(what) > 0 {
			unlimitedUsers += p.Users
			lines = append(lines, fmt.Sprintf("%s (%s): unlimited %s.", p.Name, secPlural(p.Users, "user", "users"), strings.Join(what, ", ")))
		}
	}
	sort.Strings(lines)
	switch {
	case unlimitedUsers == 0:
		r.Now = "All users have limits for CPU, memory, disk, inodes and port speed."
	case users == 1:
		r.Now = "The only user on this server has unlimited resources."
		r.Optional = true
		r.State = "off"
		r.Rec = "Optional on this server because it has a single user. " + r.Rec
	default:
		r.State = "partial"
		r.Now = fmt.Sprintf("%s of %d can use all of some server resources.", secPlural(unlimitedUsers, "user", "users"), users)
		r.ActLines = lines
		r.Act = strings.Join(lines, " ")
		if unlimitedUsers == 1 {
			r.Now = fmt.Sprintf("1 user of %d can use all of some server resources.", users)
		}
	}
	if r.State != "on" && len(r.ActLines) == 0 {
		r.ActLines = lines
	}
	secStatus(&r)
	return r, true
}

// domainPHPVersions counts domains per PHP version, nil when the database is down
func (s *SecurityCenter) domainPHPVersions() map[string]int {
	if s.MySQL == nil {
		return nil
	}
	rows, err := s.MySQL.Query("SELECT php_version, COUNT(*) FROM domains GROUP BY php_version")
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var v sql.NullString
		var n int
		if rows.Scan(&v, &n) == nil && v.String != "" {
			out[v.String] += n
		}
	}
	return out
}

// secEOLPHPRow lists domains on PHP versions without support from php.net, patched are the ones on images we add fixes to
func secEOLPHPRow(counts map[string]int, status map[string]phpVersionStatus, patched map[string]int) (SecRow, bool) {
	if len(counts) == 0 || status == nil {
		return SecRow{}, false
	}
	r := SecRow{ID: "eol_php", State: "on", Stage: "web", Name: "End-of-life PHP versions", Optional: true,
		Does: "Domains that use a PHP version that has reached its end of life.",
		Why:  "php.net no longer fixes these versions and many plugins and libraries drop support for them. OpenPanel adds security fixes to its own PHP images, other images get none.",
		Rec:  "Optional. Plan to move these domains to a supported PHP version on the [Domains](/domains) page, and test the websites after the change."}
	var versions []string
	total, safe := 0, 0
	for v, n := range counts {
		if phpEnded(v, status, time.Now()) {
			versions = append(versions, v)
			total += n
			safe += min(patched[v], n)
		}
	}
	slices.SortFunc(versions, compareVersionTags)
	if total == 0 {
		r.Now = "No domain uses an end-of-life PHP version."
	} else {
		r.State = "partial"
		r.Now = secPlural(total, "domain uses", "domains use") + " an end-of-life PHP version."
		switch {
		case safe == total:
			r.Now += " OpenPanel still adds security fixes to the image."
		case safe == 0 && patched != nil:
			r.Now += " " + map[bool]string{true: "It gets", false: "They get"}[total == 1] + " no security fixes, the image isn't from OpenPanel."
		case safe > 0:
			r.Now += " " + secPlural(total-safe, "domain gets", "domains get") + " no security fixes, the image isn't from OpenPanel."
		}
		for _, v := range versions {
			line := "PHP " + v + ": " + secPlural(counts[v], "domain", "domains")
			if patched[v] > 0 && patched[v] < counts[v] {
				line += ", " + strconv.Itoa(patched[v]) + " with security fixes by OpenPanel"
			} else if patched[v] > 0 {
				line += ", security fixes by OpenPanel"
			}
			r.ActLines = append(r.ActLines, line)
		}
		r.Act = strings.Join(r.ActLines, ", ")
	}
	secStatus(&r)
	return r, true
}

// websiteCount is how many sites the panel hosts, -1 when it can't tell so nothing is called optional by mistake
func (s *SecurityCenter) websiteCount() int {
	if s.MySQL == nil {
		return -1
	}
	var n int
	if s.MySQL.QueryRow("SELECT COUNT(*) FROM sites").Scan(&n) != nil {
		return -1
	}
	return n
}

// resellerCount is how many active reseller logins the admin panel has
func (s *SecurityCenter) resellerCount() int {
	if s.DB == nil {
		return 0
	}
	users, err := s.DB.AllUsers()
	if err != nil {
		return 0
	}
	n := 0
	for _, u := range users {
		if u.IsActive && u.Role == "reseller" {
			n++
		}
	}
	return n
}

// secResellerAccess makes locking down the admin panel optional when resellers log in to it from their own IPs
func secResellerAccess(rows []SecRow, resellers int) {
	if resellers == 0 {
		return
	}
	for i := range rows {
		if rows[i].ID != "admin_access" {
			continue
		}
		rows[i].Optional = true
		// a public login page is expected here, not a risk
		if rows[i].State == "warn" {
			rows[i].State = "partial"
		}
		rows[i].Rec = fmt.Sprintf("Optional on this server because %s use OpenAdmin, and restricting the port to trusted IP addresses would lock them out. To protect the login page without blocking resellers, enable [Basic Auth](/security/basic_auth) and share its username and password with them.", secPlural(resellers, "reseller", "resellers"))
		secStatus(&rows[i])
	}
}

// admin2FA counts active admins and how many of them have two-factor login on, resellers share the table and are skipped
func (s *SecurityCenter) admin2FA() (with, total int) {
	if s.DB == nil {
		return 0, 0
	}
	users, err := s.DB.AllUsers()
	if err != nil {
		return 0, 0
	}
	for _, u := range users {
		if !u.IsActive || u.Role == "reseller" {
			continue
		}
		total++
		if u.TOTPEnabled {
			with++
		} else if creds, err := s.DB.CredentialsByUserID(u.ID); err == nil && len(creds) > 0 {
			// a passkey is a second factor too
			with++
		}
	}
	return with, total
}

var secStageInfo = []SecStage{
	{Key: "net", Title: "Network", Sub: "Filters incoming connections before they reach any service."},
	{Key: "web", Title: "Websites", Sub: "Protects the domains and web applications hosted on the server."},
	{Key: "inside", Title: "Malware", Sub: "Detects malicious files in user accounts."},
	{Key: "mail", Title: "Email", Sub: "Spam filtering, sender authentication, sending limits and the reputation of the server's IP address."},
	{Key: "server", Title: "Server", Sub: "The operating system and updates, and access to the server and OpenAdmin."},
	{Key: "users", Title: "Users", Sub: "OpenPanel user accounts: how they log in and how many resources they can use."},
}

// secWithoutMail drops the email rows while the mail server isn't running, SMTP restrictions stay since they stop websites and user containers from sending spam directly
func secWithoutMail(rows []SecRow) []SecRow {
	return slices.DeleteFunc(rows, func(r SecRow) bool { return r.Stage == "mail" && r.ID != "smtp_block" })
}

// secNotificationsPaused marks the rows that only work by sending alerts, a pause silences all of Sentinel's email and webhook alerts
func secNotificationsPaused(rows []SecRow, until time.Time) {
	line := "Notifications are paused until " + until.Local().Format("2 Jan 15:04") + "."
	for i := range rows {
		r := &rows[i]
		switch r.ID {
		case "login_alerts", "mail_queue", "rbl_server":
			// the check still runs, but nobody hears about it
			if r.State == "on" {
				r.State = "partial"
			}
		case "smtp_block", "web_ratelimit", "flood":
		default:
			continue
		}
		r.Act = strings.TrimSpace(line + " " + r.Act)
		r.ActLines = append([]string{line}, r.ActLines...)
		secStatus(r)
	}
}

// secRowOrder is the order inside each section, basics first: the OS before the kernel before OpenPanel, the firewall before what runs behind it
var secRowOrder = []string{
	// network
	"firewall", "flood", "brute_force", "crowdsec", "blocklists",
	// websites
	"ssl", "waf", "waf_rules", "hidden_files", "web_ratelimit", "cloudflare", "bot_control", "default_php", "eol_php", "php_snuffleupagus", "php_url_include", "php_display_errors", "php_disable_functions", "wp_vulns", "image_phpmyadmin",
	// malware
	"realtime_scan", "malware_scan",
	// email
	"image_mailserver", "image_roundcube", "mail_filter", "mail_fail2ban", "mail_auth", "ptr", "rbl_server", "smtp_block", "email_ratelimit", "mail_queue",
	// server
	"os", "kernel", "os_updates", "panel_updates", "known_vulns", "cluster", "admin_access", "admin_2fa", "api_access", "ssh", "login_alerts",
	"ftp",
	// users
	"panel_logins", "sudo", "user_passwords", "user_limits", "user_agents",
}

// secSortRows puts rows in secRowOrder, anything not listed keeps its place after the listed ones
func secSortRows(rows []SecRow) {
	pos := func(id string) int {
		if i := slices.Index(secRowOrder, id); i >= 0 {
			return i
		}
		return len(secRowOrder)
	}
	sort.SliceStable(rows, func(i, j int) bool { return pos(rows[i].ID) < pos(rows[j].ID) })
}

func securityStages(rows []SecRow) []SecStage {
	out := make([]SecStage, 0, len(secStageInfo))
	for _, st := range secStageInfo {
		for _, row := range rows {
			if row.Stage == st.Key {
				st.Rows = append(st.Rows, row)
			}
		}
		if len(st.Rows) > 0 {
			out = append(out, st)
		}
	}
	return out
}

// facts come back from JSON, so numbers are float64
type secFacts map[string]any

// num and list also take Go types, layers built in openadmin skip the JSON round trip until the cache is reloaded
func (f secFacts) num(k string) int {
	switch v := f[k].(type) {
	case float64:
		return int(v)
	case int:
		return v
	}
	return 0
}

func (f secFacts) str(k string) string {
	if v, ok := f[k].(string); ok {
		return v
	}
	return ""
}

func (f secFacts) flag(k string) bool {
	v, _ := f[k].(bool)
	return v
}

func (f secFacts) list(k string) []string {
	if l, ok := f[k].([]string); ok {
		return l
	}
	raw, _ := f[k].([]any)
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// secNoSitesRec starts the advice on rows that only protect websites, when the server has none
const secNoSitesRec = "Optional on this server because no websites are hosted, for example on a mail-only server."

// secMemory rounds a memory figure the way people say it, 1025 MB is about 1 GB
func secMemory(mb int) string {
	if mb >= 1000 {
		return fmt.Sprintf("about %.1f GB", float64(mb)/1024)
	}
	return fmt.Sprintf("about %d MB", mb)
}

// thousands puts commas in big counts, 15231 reads better as 15,231
func thousands(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}

func secPlural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return thousands(n) + " " + many
}

func notThere(state, tool string) string {
	switch state {
	case "missing":
		return tool + " is not installed."
	case "unknown":
		return tool + " did not respond in time. Click Check again to retry."
	}
	return ""
}

// malwareScanRow is one row for the scanners, a server needs one of them working, not both
func malwareScanRow(by map[string]secLayer) (SecRow, bool) {
	imu, hasImu := by["imunify_scan"]
	clam, hasClam := by["clamav"]
	if !hasImu && !hasClam {
		return SecRow{}, false
	}
	fi, fc, repair := secFacts(imu.Facts), secFacts(clam.Facts), by["auto_repair"]
	r := SecRow{ID: "malware_scan", Stage: "inside", Name: "Malware scanner",
		Does: "Scans user files for malware on a schedule and lets users run on-demand scans.",
		Why:  "Detects malware that was uploaded before scanning was enabled or was missed by real-time scanning.",
		Rec:  "One scanner is sufficient. Schedule a monthly scan outside peak hours in [ImunifyAV](/security/imunify/). ClamAV requires about 1 GB of memory while it scans and is not recommended on servers with less than 4 GB."}
	var tools, now []string
	if imu.State == "on" {
		tools = append(tools, "ImunifyAV")
		now = append(now, "ImunifyAV scans all accounts every "+fi.str("interval")+".")
	}
	if clam.State == "on" {
		tools = append(tools, "ClamAV")
		if fc.flag("on_demand") && fc.str("container") != "running" {
			now = append(now, "ClamAV is stopped and starts when a scan needs it.")
		} else {
			now = append(now, "ClamAV is available for on-demand scans.")
		}
		r.MemoryMB += clam.MemoryMB
	}
	if hasImu && imu.State != "missing" {
		r.MemoryMB += imu.MemoryMB
	}
	switch {
	case len(tools) > 0:
		r.State = "on"
	case imu.State == "unknown":
		r.State = "unknown"
		now = append(now, notThere("unknown", "ImunifyAV"))
	case imu.State == "off" || clam.State == "off":
		r.State = "off"
		if imu.State == "off" {
			tools = append(tools, "ImunifyAV")
			now = append(now, "ImunifyAV is installed, but no scan schedule is configured.")
		}
		if clam.State == "off" {
			tools = append(tools, "ClamAV")
			now = append(now, "The ClamAV container is "+fc.str("container")+".")
		}
	default:
		r.State = "missing"
		now = append(now, "No malware scanner is installed.")
	}
	r.Tool, r.Now = strings.Join(tools, " + "), strings.Join(now, " ")
	var act []string
	if d := fi.str("last_scan"); imu.State == "on" && d != "" {
		act = append(act, fmt.Sprintf("Last scan %s: %s checked, %s found.", d, secPlural(fi.num("last_scan_files"), "file", "files"), secPlural(fi.num("last_scan_malicious"), "infected file", "infected files")))
	}
	switch {
	case imu.State != "on":
	case repair.State == "on":
		act = append(act, "Infected files are cleaned automatically ("+secFacts(repair.Facts).str("license")+" license).")
	case repair.State == "off":
		act = append(act, "Infected files are reported only. Automatic cleanup requires an ImunifyAV+ license.")
	}
	r.Act = strings.Join(act, " ")
	return r, true
}

// securityRows turns the layer report into page rows in page order, sites 0 makes website protections optional and -1 means unknown
func securityRows(rep *secReport, admins2FA, admins, sites int) []SecRow {
	by := map[string]secLayer{}
	for _, l := range rep.Layers {
		by[l.ID] = l
	}
	var rows []SecRow
	noSites := sites == 0
	cost := func(row *SecRow, mem int) {
		row.MemoryMB = mem
		// only worth a mention when it's a noticeable share of a small server
		if mem >= 300 {
			row.Rec += " It currently uses " + secMemory(mem) + " of memory on this server."
		}
	}
	if osl, ok := by["os"]; ok {
		k := secLayer{ID: "kernel", State: "on", Facts: map[string]any{}}
		for _, key := range []string{"kernel_running", "kernel_newest", "kernel_pending", "livepatch"} {
			if v, ok := osl.Facts[key]; ok {
				k.Facts[key] = v
			}
		}
		if up, ok := by["os_updates"]; ok {
			for _, key := range []string{"kernel_updates", "kernel_packages", "kernel_available", "reboot_needed"} {
				if v, ok := up.Facts[key]; ok {
					k.Facts[key] = v
				}
			}
			k.Facts["updates_unknown"] = up.State == "unknown"
		}
		f := secFacts(k.Facts)
		switch {
		case f.str("kernel_running") == "":
			k.State = "unknown"
		case f.num("kernel_updates") > 0 && f.str("livepatch") != "":
			// the running kernel is livepatched, the package only matters at the next boot
			k.State = "partial"
		case f.num("kernel_updates") > 0:
			k.State = "warn"
		case f.flag("kernel_pending") && f.str("livepatch") == "":
			k.State = "partial"
		case f.flag("updates_unknown") && !f.flag("kernel_pending"):
			k.State = "unknown"
		}
		by["kernel"] = k
	}
	add := func(id string, build func(f secFacts, row *SecRow)) {
		l, ok := by[id]
		if !ok {
			return
		}
		row := SecRow{ID: id, State: l.State}
		f := secFacts(l.Facts)
		if f == nil {
			f = secFacts{}
		}
		build(f, &row)
		cost(&row, l.MemoryMB)
		secStatus(&row)
		rows = append(rows, row)
	}

	add("firewall", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "net", Name: "Firewall", Tool: "CSF",
			Does: "Allows only the ports required by OpenPanel and its services, and drops all other incoming traffic.",
			Why:  "Without a firewall, every service on the server is reachable from the internet, including internal ones.",
			Rec:  "Keep the [firewall](/security/firewall) enabled and open additional ports only when a service requires them. If the server is behind an external firewall, for example one provided by your hosting provider or data center, CSF is not required."}
		switch r.State {
		case "on":
			r.Now = "Active, " + secPlural(f.num("deny_count"), "IP address", "IP addresses") + " on the deny list."
		case "warn":
			r.Now = "CSF is in testing mode and flushes its rules every few minutes."
			r.Rec = "Set TESTING to 0 in the [firewall](/security/firewall) settings once the open ports are correct."
		case "off":
			r.Now = "CSF is installed but not running."
		default:
			r.Now = notThere(r.State, "CSF")
		}
	})
	add("brute_force", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "net", Name: "Brute-force blocking", Tool: "lfd",
			Does: "Temporarily blocks IP addresses after repeated failed logins to SSH, FTP or email.",
			Why:  "SSH and email services receive constant password-guessing attempts. Blocking the source after a few failures stops these attacks early.",
			Rec:  "Keep the default limits in the [firewall](/security/firewall) settings. If only administrators use SSH, lower the SSH limit to 3 attempts."}
		switch r.State {
		case "on":
			r.Now = fmt.Sprintf("Blocks after %d failed SSH, %d FTP or %d email logins.", f.num("ssh_tries"), f.num("ftp_tries"), f.num("mail_tries"))
			r.Act = fmt.Sprintf("%s in the last 24 hours, %s in total.", secPlural(f.num("blocks_24h"), "IP blocked", "IPs blocked"), thousands(f.num("blocks_total")))
			if f.flag("blocks_total_capped") {
				// only the end of a big log is read
				r.Act = fmt.Sprintf("%s in the last 24 hours, at least %s in total.", secPlural(f.num("blocks_24h"), "IP blocked", "IPs blocked"), thousands(f.num("blocks_total")))
			}
		case "off":
			r.Now = "lfd is not running, or the SSH login limit is set to 0."
		default:
			r.Now = notThere(r.State, "lfd")
		}
	})
	add("blocklists", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "net", Name: "IP blocklists", Tool: "CSF", Optional: true,
			Does: "Blocks IP ranges published on public blocklists such as Spamhaus DROP and DShield.",
			Why:  "Spamhaus DROP lists hijacked IP ranges and ranges operated by spammers. DShield lists the subnets currently sending the most attacks. Legitimate traffic does not originate from these ranges.",
			Rec:  "Optional. Spamhaus DROP and DShield are small and can be enabled on any server in the [firewall](/security/firewall) blocklist settings. Larger lists add thousands of firewall rules and use more memory, so they are not recommended on servers with limited memory."}
		switch r.State {
		case "on":
			r.Now = "Enabled: " + strings.Join(f.list("enabled"), ", ") + "."
		case "off":
			r.Now = "No blocklists are enabled."
		default:
			r.Now = notThere(r.State, "CSF")
		}
	})

	add("crowdsec", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "net", Name: "CrowdSec", Optional: true,
			Does: "Blocks IP addresses that attack this server, and IP addresses reported by other servers in the CrowdSec community.",
			Why:  "IP addresses attacking other servers are blocked before they reach this one, and attacks that lfd does not detect, such as web scanning, are blocked as well.",
			Rec:  "Optional. Install and manage it on the [CrowdSec](/security/crowdsec) page. It uses about 100 to 200 MB of memory."}
		switch r.State {
		case "on":
			r.Now = fmt.Sprintf("Active. %s blocked locally, %s from the community blocklist.", secPlural(f.num("blocked_local"), "IP address", "IP addresses"), thousands(f.num("blocked_community")))
		case "partial":
			r.Now = "CrowdSec is running, but detected IP addresses are not being blocked. Start blocking on the CrowdSec page."
		case "off":
			r.Now = "CrowdSec is installed but not running."
		default:
			r.Now = "CrowdSec is not installed."
		}
		if r.State == "on" && !f.flag("sharing") {
			r.Act = "Signal sharing is disabled, so the community blocklist is limited."
		}
	})

	add("waf", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "web", Name: "Web application firewall", Tool: "Coraza + OWASP rules",
			Does: "Inspects each HTTP request and blocks known attacks such as SQL injection, XSS and plugin exploits.",
			Why:  "Most compromised websites are attacked through a vulnerable plugin or theme. The WAF blocks the malicious request before it reaches the application.",
			Rec:  "Enable the [WAF](/security/waf) for every domain. It adds a few milliseconds to each request. If a website stops working, disable the specific rule instead of the WAF."}
		total, on := f.num("domains"), f.num("domains_on")
		if noSites {
			r.Optional = true
			r.Rec = secNoSitesRec + " " + r.Rec
		}
		switch r.State {
		case "on":
			r.Now = fmt.Sprintf("Enabled for all %s.", secPlural(total, "domain", "domains"))
		case "partial":
			off, mon := len(f.list("domains_off")), len(f.list("domains_monitor"))
			switch {
			case mon > 0 && off > 0:
				r.Now = fmt.Sprintf("Disabled on %d of %d domains, detection only on %d.", off, total, mon)
			case mon > 0:
				r.Now = fmt.Sprintf("Detection only on %s, attacks are logged but not blocked.", secPlural(mon, "domain", "domains"))
			default:
				r.Now = fmt.Sprintf("Disabled on %d of %d domains.", total-on, total)
			}
			r.Rec = "Enable the WAF on the remaining [domains](/security/waf/domains). It adds a few milliseconds to each request. If a website stops working, disable the specific rule instead of the WAF."
		case "off":
			if !f.flag("module") || !f.flag("image") {
				r.Now = "The WAF module is disabled or the Coraza image is not in use."
			} else {
				r.Now = "Disabled on all domains."
			}
		default:
			r.Now = notThere(r.State, "Coraza")
		}
		if r.State == "on" || r.State == "partial" {
			r.Act = fmt.Sprintf("%s in the last 24 hours.", secPlural(f.num("blocked_24h"), "request blocked", "requests blocked"))
			if f.flag("blocked_24h_capped") {
				// busy logs are only read up to a cap, so the real number is higher
				r.Act = "At least " + r.Act
			}
		}
		if off := f.list("domains_off"); r.State == "partial" && len(off) > 0 && len(off) <= 5 {
			r.Act = "Disabled on: " + strings.Join(off, ", ") + ". " + r.Act
		}
		if mon := f.list("domains_monitor"); r.State == "partial" && len(mon) > 0 && len(mon) <= 5 {
			r.Act = "Detection only: " + strings.Join(mon, ", ") + ". " + r.Act
		}
	})
	add("waf_rules", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "web", Name: "WAF rule updates", Tool: "OWASP CRS",
			Does: "The OWASP Core Rule Set that the WAF uses to detect attacks.",
			Why:  "New exploits are published every week, and an outdated rule set does not detect them.",
			Rec:  "Update the [rule set](/security/waf/rules) at least every two months."}
		// old rules only matter when the WAF uses them
		if w := by["waf"].State; noSites || w == "off" || w == "missing" {
			r.Optional = true
		}
		switch r.State {
		case "on", "warn":
			r.Now = fmt.Sprintf("Version %s, updated on %s.", f.str("version"), f.str("updated"))
			if r.State == "warn" {
				r.Now = fmt.Sprintf("Version %s, last updated %d days ago.", f.str("version"), f.num("age_days"))
			}
		default:
			r.Now = "The rule set is not installed."
		}
		if r.Optional && r.State == "warn" {
			// a stale rule set nobody uses isn't a risk
			r.State = "off"
			r.Now += " Not in use while the WAF is disabled."
		}
	})
	add("ssl", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "web", Name: "SSL certificates", Tool: "Let's Encrypt",
			Does: "Encrypts website traffic. Let's Encrypt certificates are issued and renewed automatically.",
			Why:  "Browsers show a warning on websites with an expired or self-signed certificate, and credentials sent over plain HTTP can be intercepted.",
			Rec:  "Point each domain's DNS to this server so a certificate can be issued. Renew custom certificates on the [Domains](/domains) page before they expire."}
		total, valid := f.num("domains"), f.num("valid")
		noCert, self, soon, expired := f.list("no_cert"), f.list("self_signed"), f.list("expiring"), f.list("expired")
		var now []string
		switch {
		case r.State == "missing":
			now = append(now, "No domains on the server.")
		case valid == total:
			now = append(now, fmt.Sprintf("All %s have a valid certificate.", secPlural(total, "domain", "domains")))
		default:
			now = append(now, fmt.Sprintf("%d of %d domains have a valid certificate.", valid, total))
		}
		if len(expired) > 0 {
			now = append(now, secPlural(len(expired), "certificate has", "certificates have")+" expired.")
		}
		if len(soon) > 0 {
			now = append(now, secPlural(len(soon), "certificate expires", "certificates expire")+" within 14 days and could not be renewed.")
		}
		if n := len(noCert) + len(self); n > 0 && r.State != "missing" {
			now = append(now, fmt.Sprintf("%s %s a self-signed certificate or none, usually because DNS does not point to this server.", secPlural(n, "domain", "domains"), map[bool]string{true: "has", false: "have"}[n == 1]))
		}
		if f.flag("rate_limited") {
			now = append(now, "Let's Encrypt rate limit reached, new certificates are delayed.")
		}
		r.Now = strings.Join(now, " ")
		var act []string
		short := func(label string, list []string) {
			if len(list) > 0 && len(list) <= 5 {
				act = append(act, label+": "+strings.Join(list, ", ")+".")
			} else if len(list) > 5 {
				act = append(act, fmt.Sprintf("%s: %s and %d more.", label, strings.Join(list[:5], ", "), len(list)-5))
			}
		}
		short("Expired", expired)
		short("Expiring", soon)
		short("Certificate requests failed in the last 24 hours", f.list("acme_failed_24h"))
		if c := f.num("custom"); c > 0 {
			act = append(act, secPlural(c, "domain uses", "domains use")+" a custom certificate that must be renewed manually.")
		}
		r.Act = strings.Join(act, " ")
	})
	add("hidden_files", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "web", Name: "Hidden files protection", Tool: "VirtualHost templates",
			Does: "Blocks web access to hidden files and folders such as .git, .env, .htpasswd and .user.ini, except .well-known.",
			Why:  "Hidden files often contain passwords, API keys or the full source code of a website, and bots scan for them constantly.",
			Rec:  "Keep the rule that blocks hidden files in every server block of the [VirtualHost templates](/domains/vhost-templates). The templates apply to new domains, existing domains keep their own configuration."}
		missing := f.list("missing")
		switch r.State {
		case "on":
			r.Now = "All VirtualHost templates block hidden files."
		case "unknown":
			r.Now = "The VirtualHost templates could not be read."
		default:
			names := strings.Join(missing, ", ")
			if n := len(missing); n > 1 {
				names = strings.Join(missing[:n-1], ", ") + " and " + missing[n-1]
			}
			r.Now = "The " + names + " " + map[bool]string{true: "template does", false: "templates do"}[len(missing) == 1] + " not block hidden files in every server block, so new domains will expose them."
		}
		if noSites {
			r.Optional = true
			r.Rec = secNoSitesRec + " " + r.Rec
		}
	})

	add("cloudflare", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "web", Name: "Cloudflare-only access", Tool: "Cloudflare",
			Does: "Accepts requests only from Cloudflare for domains that are proxied through Cloudflare.",
			Why:  "Without it, attackers can bypass the Cloudflare firewall and DDoS protection by connecting to the server IP directly.",
			Rec:  "On the [Domains](/domains) page, enable Cloudflare-only access for every domain that is proxied through Cloudflare (orange cloud). Disable it for domains that are not proxied, otherwise visitors get a 403 error."}
		open, broken := f.list("open"), f.list("broken")
		var now, act []string
		if len(broken) > 0 {
			now = append(now, secPlural(len(broken), "domain has", "domains have")+" Cloudflare-only access enabled but is not proxied through Cloudflare, so visitors get a 403 error.")
			act = append(act, "Not proxied: "+secShortList(broken)+".")
		}
		if len(open) > 0 {
			now = append(now, secPlural(len(open), "domain is", "domains are")+" proxied through Cloudflare but also accept direct connections.")
			act = append(act, "Without Cloudflare-only: "+secShortList(open)+".")
		}
		if len(now) == 0 {
			now = append(now, "All "+secPlural(f.num("proxied"), "domain", "domains")+" proxied through Cloudflare accept requests only from Cloudflare.")
			if f.num("proxied") == 1 {
				now = []string{"The domain proxied through Cloudflare accepts requests only from Cloudflare."}
			}
		}
		r.Now = strings.Join(now, " ")
		r.Act = strings.Join(act, " ")
	})

	add("web_ratelimit", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "web", Name: "Website rate limits", Tool: "OpenPanel",
			Does: "Limits how many requests per minute a single IP address, and all visitors together, can send to a domain.",
			Why:  "Rate limits slow down brute-force attacks on login forms, aggressive crawlers and small floods before they overload a website.",
			Rec:  "Keep rate limiting enabled for all domains in [Rate limiting](/domains/ratelimit), and raise the limits only for domains that need it."}
		total, off := f.num("domains"), f.list("off")
		limits := fmt.Sprintf("by default %s requests per minute per IP address and %s per domain", thousands(f.num("per_ip")), thousands(f.num("per_site")))
		switch r.State {
		case "on":
			r.Now = "Enabled for all domains, " + limits + "."
			if total == 1 {
				r.Now = "Enabled for the domain, " + limits + "."
			}
		case "off":
			r.Now = "Rate limiting is turned off for all domains."
		default:
			r.Now = fmt.Sprintf("Turned off for %d of %d domains.", len(off), total)
			r.Act = "Off: " + secShortList(off) + "."
		}
		if !f.flag("alerts") {
			r.Act = strings.TrimSpace(r.Act + " Notifications about blocked visitors are disabled.")
		}
		if noSites {
			r.Optional = true
			r.Rec = secNoSitesRec + " " + r.Rec
		}
	})

	add("default_php", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "web", Name: "Default PHP version", Tool: "PHP " + f.str("current"),
			Does: "The PHP version used for new accounts and new websites.",
			Why:  "PHP versions past their end of life get no more fixes from php.net, and new websites should start on the latest version.",
			Rec:  "Set the default to the latest PHP version in [Defaults](/settings/defaults#default-php). Existing websites keep their own PHP version."}
		cur, latest := f.str("current"), f.str("latest")
		switch {
		case r.State == "unknown":
			r.Now = "PHP " + cur + " is the default. Its support status could not be checked."
		case f.flag("eol"):
			r.Now = "PHP " + cur + " is the default and has reached its end of life."
		case f.flag("patched"):
			r.Now = "PHP " + cur + " is the default. php.net ended its support, OpenPanel still adds security fixes to its image."
		case r.State == "partial":
			r.Now = "PHP " + cur + " is the default, the latest version is " + latest + "."
		case latest != "" && cur != latest:
			r.Now = "PHP " + cur + " is the default. The latest version, " + latest + ", is not available on this server yet."
		default:
			r.Now = "PHP " + cur + " is the default, the latest version."
		}
		if noSites {
			r.Optional = true
			r.Rec = secNoSitesRec + " " + r.Rec
		}
	})

	add("bot_control", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "web", Name: "Bot control", Optional: true,
			Does: "Allows, rate limits or blocks AI crawlers and bots per domain.",
			Why:  "AI crawlers can send thousands of requests per hour to a single website and increase server load.",
			Rec:  "Optional. In [AI & Bot Control](/security/bot-control), use rate limiting by default and block specific crawlers on domains where they cause high load."}
		switch r.State {
		case "on":
			r.Now = "Configured per domain."
			if b, l := f.num("blocked"), f.num("rate_limited"); b+l > 0 {
				r.Now = fmt.Sprintf("%s blocked, %s rate limited.", secPlural(b, "crawler", "crawlers"), secPlural(l, "crawler", "crawlers"))
			}
		default:
			r.Now = "Not configured."
		}
	})

	add("user_agents", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "users", Name: "Blocked user agents", Tool: "OpenPanel", Optional: true,
			Does: "Blocks requests to the OpenPanel user panel from known malicious bots and scanners, based on their user agent.",
			Why:  "Vulnerability scanners and bots identify themselves with known user agents. Blocking them keeps them away from the OpenPanel login page.",
			Rec:  "Optional. Enable the list in [Blocked user agents](/security/blacklist-useragents). It protects only the OpenPanel user panel, not the websites hosted on the server. To limit bots on websites, use [AI & Bot Control](/security/bot-control)."}
		if r.State == "on" {
			r.Now = "Enabled, " + secPlural(f.num("agents"), "user agent", "user agents") + " on the list."
		} else {
			r.Now = "Disabled."
		}
	})

	add("realtime_scan", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "inside", Name: "Real-time file scanning", Tool: "ImunifyAV, ClamAV or maldet",
			Does: "Scans new and modified PHP and JavaScript files as they are written, and quarantines malware.",
			Why:  "An uploaded web shell can be used within minutes, while a scheduled scan may not detect it for weeks.",
			Rec:  "Keep it enabled. Each new file adds a short scan."}
		switch r.State {
		case "on":
			r.Now = "Enabled, using " + f.str("scanner") + "."
			r.Act = fmt.Sprintf("%s checked, %s found, %s quarantined.", secPlural(f.num("scanned"), "file", "files"), thousands(f.num("detections")), thousands(f.num("quarantined")))
			r.Button = &SecButton{"/security/realtime", "disable", "Turn off"}
		case "off":
			r.Now = "Disabled. New files are only checked by scheduled scans."
			scanner := secRealtimeScanners[f.str("scanner")]
			_, known := f["available"]
			if known && len(f.list("available")) == 0 {
				r.Now += " No scanner is installed."
				r.Rec = "Install [ImunifyAV](/security/imunify/) first, then turn on real-time scanning here."
				break
			}
			r.Button = &SecButton{"/security/realtime", "enable", "Turn on"}
			r.Rec = "Turn it on with the button below."
			if scanner != "" {
				r.Rec = "Turn it on with the button below. It uses " + scanner + ", which is already installed."
			}
			r.Rec += " Each new file adds a short scan."
		default:
			r.Now = "Not supported by the installed opencli version."
		}
		if noSites {
			r.Optional = true
			r.Rec = secNoSitesRec + " " + r.Rec
		}
	})
	if row, ok := malwareScanRow(by); ok {
		cost(&row, row.MemoryMB)
		if noSites {
			row.Optional = true
			row.Rec = secNoSitesRec + " " + row.Rec
		}
		secStatus(&row)
		rows = append(rows, row)
	}

	add("smtp_block", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "mail", Name: "SMTP restrictions", Tool: "CSF",
			Does: "Prevents user accounts from sending email directly to remote mail servers on port 25.",
			Why:  "Spam scripts on compromised websites usually send email directly on port 25. Blocking it protects the server's IP reputation.",
			Rec:  "Enable [SMTP restrictions](/security/smtp-restrictions). Allow port 25 only for accounts that need it."}
		if noSites {
			r.Optional = true
			r.Rec = secNoSitesRec + " " + r.Rec
		}
		if r.State == "on" {
			r.Now = "Enabled."
			if n := f.num("allowed"); n > 0 {
				r.Now = "Enabled, " + secPlural(n, "account is", "accounts are") + " allowed to use port 25."
			}
		} else {
			r.Now = "Disabled. User accounts can connect to remote mail servers on port 25."
		}
		if r.State == "on" {
			if n := f.num("blocked_7d"); n > 0 {
				r.Act = fmt.Sprintf("At least %s blocked in the last 7 days, from %s. Scan the websites of these accounts for malware.", secPlural(n, "connection", "connections"), strings.Join(f.list("accounts_7d"), ", "))
			} else {
				r.Act = "No blocked connections in the last 7 days."
			}
			if !f.flag("alerts") {
				r.Act += " Notifications for blocked connections are disabled in [Notifications](/settings/notifications)."
			}
		}
	})

	add("flood", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "net", Name: "Traffic flood protection", Tool: "Sentinel",
			Does: "Temporarily blocks IP addresses that open too many connections to websites, and enables SYN cookies during a SYN flood.",
			Why:  "A single IP address opening hundreds of connections can make all websites on the server unresponsive.",
			Rec:  "Keep website traffic checks enabled in [Notifications](/settings/notifications). Lower the per-IP connection limit if the server hosts only small websites."}
		if r.State == "on" {
			r.Now = "Enabled, IP addresses with more than " + f.str("max_conn_per_ip") + " connections are blocked for 60 minutes."
		} else {
			r.Now = "Website traffic checks are disabled."
		}
		if noSites {
			r.Optional = true
			r.Rec = secNoSitesRec + " " + r.Rec
		}
	})

	add("login_alerts", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "server", Name: "Login notifications", Tool: "Sentinel",
			Does: "Sends a notification for OpenAdmin logins from a new IP address and for SSH logins.",
			Why:  "A notification for every new login lets you detect and block unauthorized access immediately.",
			Rec:  "Enable OpenAdmin and SSH login notifications in [Notifications](/settings/notifications), and add an email address or webhook so they reach you outside the panel."}
		var on []string
		if f.flag("login") {
			on = append(on, "OpenAdmin logins")
		}
		if f.flag("ssh") {
			on = append(on, "SSH logins")
		}
		switch {
		case len(on) == 0:
			r.Now = "Login notifications are disabled."
		default:
			r.Now = "Enabled for " + strings.Join(on, " and ") + "."
		}
		if len(on) > 0 && !f.flag("email") && !f.flag("webhook") {
			r.Now += " Shown only in OpenAdmin, no email address or webhook is set."
		}
	})

	add("mail_queue", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "mail", Name: "Mail queue monitoring", Tool: "Sentinel",
			Does: "Sends a notification when the mail queue grows too large, and puts mail from the top sending account on hold.",
			Why:  "A sudden spike in the mail queue usually means a stolen mailbox password or an abused website form is sending spam.",
			Rec:  "Keep the mail queue check and automatic hold enabled in [Notifications](/settings/notifications#mail-queue). Review held mail on the [Queue](/emails/queue) page."}
		switch r.State {
		case "on":
			r.Now = "Enabled, alerts above " + f.str("limit") + " queued emails and holds spam automatically."
		case "partial":
			r.Now = "Alerts above " + f.str("limit") + " queued emails, but mail is not put on hold automatically."
		default:
			r.Now = "The mail queue check is disabled."
		}
		if sender := f.str("held_sender"); sender != "" {
			r.State = "warn"
			r.Now = "Mail from " + sender + " is on hold and waiting for review."
			r.Act = "Release or delete the held mail on the Queue page."
		}
	})

	add("ptr", func(f secFacts, r *SecRow) {
		host := f.str("hostname")
		*r = SecRow{ID: r.ID, State: r.State, Stage: "mail", Name: "Reverse DNS (PTR)", Tool: "DNS",
			Does: "Maps the server's IP address back to the mail server's hostname.",
			Why:  "Most mail servers reject or mark as spam email from an IP address without a matching PTR record.",
			Rec:  "Ask your hosting provider or data center to set the PTR record of the server IP to the mail server hostname. The hostname is the panel domain set in [General settings](/settings/general)."}
		missing, wrong := f.list("missing"), f.list("wrong")
		// spell out the exact record so the admin can paste it to the provider
		if fix := f.list("fix"); host != "" && len(fix) > 0 {
			r.Rec = "Ask your hosting provider or data center to set the PTR record of " + strings.Join(fix, " and ") + " to " + host + ". That's the panel domain set in [General settings](/settings/general)."
		}
		switch {
		case r.State == "unknown":
			r.Now = "The PTR record could not be checked."
		case len(missing) > 0:
			r.Now = "No PTR record for " + strings.Join(missing, ", ") + "."
		case host == "":
			r.Now = "The mail server has no hostname, so the PTR record cannot match it."
		case len(wrong) > 0:
			r.Now = strings.Join(wrong, ", ") + ", not " + host + "."
		default:
			r.Now = "The server IP points to " + host + "."
		}
		if host != "" && r.State != "on" && r.State != "unknown" {
			r.Act = "Expected PTR record: " + host + "."
		}
	})

	add("mail_filter", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "mail", Name: "Spam and virus filtering", Tool: "Mail server",
			Does: "Checks incoming email for spam and, with ClamAV, for viruses.",
			Why:  "Without filtering, spam and phishing messages are delivered directly to users' inboxes.",
			Rec:  "Enable Rspamd, or Amavis with SpamAssassin, in [Email settings](/emails/settings). ClamAV virus scanning is optional and uses about 1 GB of memory."}
		var spam []string
		if f.flag("rspamd") {
			spam = append(spam, "Rspamd")
		}
		if f.flag("spamassassin") {
			spam = append(spam, "SpamAssassin")
		}
		switch {
		case len(spam) > 0 && f.flag("clamav"):
			r.Now = "Spam filtering with " + strings.Join(spam, " and ") + ", virus scanning with ClamAV."
		case len(spam) > 0:
			r.Now = "Spam filtering with " + strings.Join(spam, " and ") + "."
			r.Act = "Virus scanning with ClamAV is disabled (optional)."
		case f.flag("clamav"):
			r.Now = "Only virus scanning with ClamAV is enabled, incoming mail is not checked for spam."
		default:
			r.Now = "Incoming mail is not checked for spam or viruses."
		}
	})

	add("mail_fail2ban", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "mail", Name: "Mail login protection", Tool: "Fail2ban",
			Does: "Temporarily bans IP addresses after repeated failed logins to IMAP, POP3 and SMTP.",
			Why:  "Bots constantly try to guess mailbox passwords. A stolen mailbox is often used to send spam from the server.",
			Rec:  "Enable Fail2ban in [Email settings](/emails/settings)."}
		if r.State == "on" {
			r.Now = "Enabled, IP addresses are banned after repeated failed mail logins."
		} else {
			r.Now = "Disabled, failed mail logins are not limited."
		}
	})

	add("mail_auth", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "mail", Name: "DKIM and DMARC", Tool: "OpenDKIM, OpenDMARC",
			Does: "Signs outgoing email with DKIM and checks DMARC on incoming email.",
			Why:  "DKIM proves that email really comes from your domains, so it is less likely to be marked as spam, and DMARC checks help reject forged senders.",
			Rec:  "Enable the OpenDKIM and OpenDMARC services in [Email settings](/emails/settings)."}
		switch {
		case r.State == "on":
			r.Now = "Outgoing email is signed with DKIM and incoming email is checked with DMARC."
		case r.State == "off":
			r.Now = "Outgoing email is not signed and DMARC is not checked."
		case !f.flag("dkim"):
			r.Now = "DMARC is checked, but outgoing email is not signed with DKIM."
		default:
			r.Now = "Outgoing email is signed with DKIM, but DMARC is not checked on incoming email."
		}
	})

	imageRow := func(id, stage, name string) {
		add(id, func(f secFacts, r *SecRow) {
			image, tag := f.str("image"), f.str("tag")
			*r = SecRow{ID: r.ID, State: r.State, Stage: stage, Name: name + " image", Tool: image,
				Does: "The " + name + " container image, compared with the latest image in its registry.",
				Why:  "Container images get security fixes for the service and the packages inside it. An outdated image keeps known vulnerabilities.",
				Rec:  "In the [Terminal](/terminal), run: " + secImageUpdateCmd(id, image) + ". It downloads the new image and recreates the running container on it. Alternatively, pull the image on the [Podman](/services/podman#images) page and then restart " + name + " in [Services](/services). The restart recreates the container, the running one keeps the old image until then."}
			critical := f.num("critical_fixable") > 0
			switch {
			case r.State == "unknown":
				r.Now = "The registry could not be reached to check for a newer image."
			case f.flag("update") && critical:
				r.Now = "A newer image is available, and the current one has critical vulnerabilities with a fix available."
			case f.flag("update"):
				r.Now = "A newer image is available."
			case critical:
				r.Now = "The image has critical vulnerabilities with a fix available."
			case tag != "" && tag != "latest":
				r.Now = "Up to date for tag " + tag + ". Newer versions use a different tag."
			default:
				r.Now = "Up to date with the latest image."
			}
			if at := f.str("scanned"); at != "" {
				if n := f.num("fixable"); n > 0 {
					line := fmt.Sprintf("Vulnerability check on %s: %s with a fix available", at, secPlural(n, "vulnerability", "vulnerabilities"))
					if c := f.num("critical_fixable"); c > 0 {
						line += fmt.Sprintf(", %d critical", c)
					}
					r.ActLines = append(r.ActLines, line+".")
				} else {
					r.ActLines = append(r.ActLines, "Vulnerability check on "+at+": no vulnerabilities with a fix available.")
				}
			}
		})
	}
	imageRow("image_mailserver", "mail", "Mail server")
	imageRow("image_roundcube", "mail", "Roundcube")
	imageRow("image_phpmyadmin", "web", "phpMyAdmin")

	add("ftp", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "server", Name: "FTP server", Tool: "vsftpd",
			Does: "The FTP service for user accounts, checked while it is running.",
			Why:  "Anonymous logins let anyone connect, and without chroot an FTP user can browse files outside their own account.",
			Rec:  "In [FTP settings](/services/ftp/settings), set anonymous_enable=NO and chroot_local_user=YES. Stop the FTP service in [Services](/services) if no user needs it, SFTP over SSH is a safer alternative."}
		var now []string
		if f.flag("anonymous") {
			now = append(now, "Anonymous logins are allowed.")
		}
		if !f.flag("chroot") {
			now = append(now, "Users are not limited to their own home directory.")
		}
		if len(now) == 0 {
			now = append(now, "Anonymous logins are disabled and users are limited to their own home directory.")
		}
		r.Now = strings.Join(now, " ")
		if !f.flag("tls") {
			r.Act = "TLS is not enabled, so FTP passwords are sent unencrypted."
		}
	})

	add("rbl_server", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "mail", Name: "Server IP blacklist check", Tool: "Sentinel",
			Does: "Checks the server's IP address against public spam blacklists once a day.",
			Why:  "A blacklisted IP address causes outgoing email to be rejected or marked as spam. Early detection allows you to request delisting before users are affected.",
			Rec:  "Keep the check enabled in [Notifications](/settings/notifications). If the IP address is listed, request removal from the blacklist."}
		switch r.State {
		case "on":
			r.Now = fmt.Sprintf("Not listed on any of %d blacklists.", f.num("checked"))
		case "warn":
			r.Now = "Listed on " + strings.Join(f.list("listed"), ", ") + "."
		case "off":
			r.Now = "The daily check is disabled."
		default:
			r.Now = "No check has run yet. The check runs once a day."
		}
		if at := f.str("checked_at"); at != "" {
			r.Act = "Last check: " + at + "."
		}
	})

	add("user_passwords", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "users", Name: "User passwords", Tool: "OpenPanel",
			Does: "Password rules for OpenPanel user accounts: minimum strength and a check against leaked passwords.",
			Why:  "Weak and previously leaked passwords are the easiest way into a user account, and from there into the websites and email it hosts.",
			Rec:  fmt.Sprintf("In [Passwords & 2FA](/settings/open-panel#passwords), set the minimum password strength to at least %d and enable the Have I Been Pwned check. Enforcing two-factor authentication for users is optional.", secMinPasswordStrength)}
		n := f.num("strength")
		var now []string
		if n < secMinPasswordStrength {
			now = append(now, fmt.Sprintf("Minimum password strength is %d, below the recommended %d.", n, secMinPasswordStrength))
		} else {
			now = append(now, fmt.Sprintf("Minimum password strength is %d.", n))
		}
		if f.flag("password_breach_check") {
			now = append(now, "Passwords are checked against Have I Been Pwned.")
		} else {
			now = append(now, "Passwords are not checked against Have I Been Pwned.")
		}
		r.Now = strings.Join(now, " ")
		if f.flag("twofa") {
			r.Act = "Two-factor authentication is enforced for all users."
		} else {
			r.Act = "Two-factor authentication is not enforced for users (optional)."
		}
	})

	add("cluster", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "server", Name: "Cluster", Tool: "Multi-server"}
		if f.str("role") == "master" {
			r.Does = "This server is the master and manages the other servers in the cluster."
			r.Why = "A server that is offline, has a service down or runs an older version may serve users with outdated settings or known vulnerabilities."
			r.Rec = "Review the servers in [Multi-server](/server/cluster) and keep all of them online and up to date."
			switch probs := f.list("problems"); {
			case len(probs) > 0:
				r.Now = secPlural(len(probs), "server needs", "servers need") + " attention."
				r.ActLines = probs
				r.Act = strings.Join(probs, " ")
			default:
				r.Now = "All " + secPlural(f.num("servers"), "server is", "servers are") + " online with no problems."
				if f.num("servers") == 1 {
					r.Now = "The server is online with no problems."
				}
			}
			if n := f.num("behind"); n > 0 {
				line := secPlural(n, "server runs", "servers run") + " an older OpenPanel version."
				r.ActLines = append(r.ActLines, line)
				r.Act = strings.TrimSpace(r.Act + " " + line)
				if r.State == "on" {
					r.State = "partial"
				}
			}
			return
		}
		master := f.str("master")
		r.Does = "This server receives settings from the master server " + master + "."
		r.Why = "A server that does not follow the master can miss security settings and fixes applied on the master."
		r.Rec = "In [Multi-server](/server/cluster), set the mode to Follow master so changes from the master are applied automatically."
		switch {
		case f.str("error") != "":
			r.Now = "The master server " + master + " could not be reached."
			r.Act = f.str("error")
		case !f.flag("follow"):
			r.Now = "Manual mode, changes from the master are not applied automatically."
		case f.num("pending") > 0:
			r.Now = "Follows the master, but " + secPlural(f.num("pending"), "change is", "changes are") + " not applied yet."
		default:
			r.Now = "Follows the master and is up to date."
		}
		if !f.flag("follow") && f.num("pending") > 0 {
			r.Act = secPlural(f.num("pending"), "change from the master is", "changes from the master are") + " not applied."
		}
		if at := f.str("last_sync"); at != "" {
			r.ActLines = append(secSentences(r.Act), "Last sync on "+at+": "+f.str("last_sync_msg"))
		}
	})

	add("panel_updates", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "server", Name: "OpenPanel updates", Tool: "OpenPanel " + f.str("installed"),
			Does: "Keeps OpenPanel and OpenAdmin on the latest version with security fixes.",
			Why:  "Updates fix security issues in the panel. An outdated or failed update can leave known vulnerabilities open.",
			Rec:  "Keep OpenPanel up to date in [Updates](/settings/updates). Automatic minor updates are recommended, automatic major updates are optional."}
		installed, latest := f.str("installed"), f.str("latest")
		behind := latest != "" && latest != "0.0.0" && compareVersionTags(latest, installed) > 0
		switch {
		case f.str("notice") != "":
			r.Now = f.str("notice") + "."
		case behind:
			r.Now = "Version " + installed + " is installed, " + latest + " is available."
		case latest == "" || latest == "0.0.0":
			r.Now = "Version " + installed + " is installed. The latest version could not be checked."
		default:
			r.Now = "Up to date, version " + installed + "."
		}
		if log := f.str("failed_log"); log != "" {
			r.Now = "The last update did not complete successfully. " + r.Now
			r.Act = "See the update log " + log + " in Updates."
		}
		var act []string
		if !f.flag("autopatch") {
			act = append(act, "Automatic minor updates are disabled (recommended).")
		}
		if !f.flag("autoupdate") {
			act = append(act, "Automatic major updates are disabled (optional).")
		}
		if len(act) > 0 {
			r.Act = strings.TrimSpace(r.Act + " " + strings.Join(act, " "))
		}
	})

	add("os_updates", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "server", Name: "Security updates",
			Does: "Security updates for the operating system packages. Kernel updates are shown separately.",
			Why:  "Most server compromises exploit vulnerabilities for which an update is already available.",
			Rec:  "Install security updates weekly. In the [Terminal](/terminal), run: opencli update --system. It updates all packages and the kernel and checks whether a reboot is needed."}
		switch r.State {
		case "on":
			r.Now = "No security updates pending."
		case "warn":
			r.Now = secPlural(f.num("security_updates"), "package has", "packages have") + " a security update pending."
			if pk := f.list("packages"); len(pk) > 0 {
				more := ""
				if n := f.num("security_updates"); n > len(pk) {
					more = fmt.Sprintf(" and %d more", n-len(pk))
				}
				r.Act = "Pending: " + strings.Join(pk, ", ") + more + "."
			}
		default:
			r.Now = "Unable to check for updates."
		}
	})
	add("kernel", func(f secFacts, r *SecRow) {
		running := f.str("kernel_running")
		*r = SecRow{ID: r.ID, State: r.State, Stage: "server", Name: "Kernel", Tool: running,
			Does: "The Linux kernel the server is running.",
			Why:  "Kernel vulnerabilities can let any process on the server, including a hacked website, gain root access. A new kernel is only used after a reboot.",
			Rec:  "Install kernel security updates in the [Terminal](/terminal) with: opencli update --system. Then [reboot](/server/reboot) the server, preferably at a quiet time. A livepatch service like Canonical Livepatch or KernelCare applies kernel security fixes without a reboot."}
		lp := f.str("livepatch")
		switch {
		case running == "":
			r.Now = "The running kernel could not be read."
		case f.num("kernel_updates") > 0:
			r.Now = "A kernel security update is available but not installed."
			// metapackages like linux-generic only pull in the real kernel, show that one
			pk := f.list("kernel_packages")
			var main []string
			for _, p := range pk {
				if strings.HasPrefix(p, "linux-image-") && p != "linux-image-generic" || strings.HasPrefix(p, "kernel-core") || strings.HasPrefix(p, "kernel-6") || strings.HasPrefix(p, "kernel-5") {
					main = append(main, p)
				}
			}
			if len(main) == 0 {
				main = pk
			}
			r.Act = "Not installed: " + secShortList(main) + "."
		case f.flag("kernel_pending") && lp != "":
			r.Now = "Kernel " + f.str("kernel_newest") + " is installed and " + running + " is still running, " + lp + " keeps it patched. Reboot at a quiet time."
		case f.flag("kernel_pending"):
			r.Now = "Kernel " + f.str("kernel_newest") + " is installed, but " + running + " is still running. Reboot the server to use it."
		case f.flag("updates_unknown"):
			r.Now = "Kernel " + running + " is running. Unable to check for updates."
		case f.str("kernel_available") != "":
			// Ubuntu puts a kernel in -updates days before -security
			r.Now = "No kernel security update pending, kernel " + running + " is running. Kernel " + f.str("kernel_available") + " is available as a regular update."
		default:
			r.Now = "Up to date, kernel " + running + " is running."
		}
		if lp != "" {
			r.Tool = strings.TrimSpace(running + ", " + lp)
			if r.State == "on" && !f.flag("kernel_pending") {
				r.Now += " " + lp + " is on."
			}
		}
		if f.flag("reboot_needed") && !f.flag("kernel_pending") {
			r.Act = strings.TrimSpace(r.Act + " A reboot is needed to finish earlier updates.")
		}
	})

	add("os", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "server", Name: "Operating system", Tool: f.str("name"),
			Does: "The operating system release and how long it receives security updates.",
			Why:  "A release past its end of support no longer receives security updates.",
			Rec:  "Use a supported release. Before support ends, [migrate](/server/migrate) the accounts to a server with a current release."}
		var now []string
		eol, days := f.str("eol"), f.num("eol_days")
		// opencli also warns for a pending kernel, that has its own row here
		switch {
		case r.State == "unknown":
		case eol != "" && days < 0:
			r.State = "warn"
		case eol != "" && days < 183:
			r.State = "partial"
		default:
			r.State = "on"
		}
		switch {
		case eol == "":
			now = append(now, "The end-of-support date for this release is unknown.")
		case days < 0:
			now = append(now, "Security support ended on "+eol+".")
		case days < 183:
			now = append(now, fmt.Sprintf("Security support ends in %d days, on %s.", days, eol))
		default:
			now = append(now, "Supported until "+eol+".")
		}
		if eol != "" && days < 183 {
			if es := f.str("extended_support"); es != "" {
				r.Act = "Extended support, if purchased, runs until " + es + "."
			}
		}
		if r.State == "unknown" {
			now = []string{"Could not read /etc/os-release."}
		}
		r.Now = strings.Join(now, " ")
	})
	if admins > 0 {
		state := "on"
		now := fmt.Sprintf("Enabled for all %d administrators.", admins)
		switch {
		case admins2FA == 0:
			state, now = "warn", fmt.Sprintf("None of the %d administrators has two-factor authentication or a passkey.", admins)
		case admins2FA < admins:
			state, now = "partial", fmt.Sprintf("Enabled for %d of %d administrators.", admins2FA, admins)
		}
		rows = append(rows, SecRow{ID: "admin_2fa", State: state, Stage: "server", Name: "Admin two-factor authentication",
			Does: "Requires a one-time code from an authenticator app or a passkey in addition to the password.",
			Why:  "A compromised administrator password gives full control over the server and all accounts.",
			Rec:  "Every administrator should enable [two-factor authentication](/security/2fa) or add a [passkey](/security/passkeys).",
			Now:  now,
		})
		secStatus(&rows[len(rows)-1])
	}
	add("admin_access", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "server", Name: "Admin panel access", Tool: "OpenAdmin",
			Does: "Controls who can reach the OpenAdmin login page.",
			Why:  "A login page that is publicly reachable is exposed to password-guessing attacks and newly discovered vulnerabilities.",
			Rec:  "Restrict the OpenAdmin port to trusted IP addresses in the [firewall](/security/firewall), or enable [Basic Auth](/security/basic_auth). [Disable OpenAdmin](/security/disable-admin) when it is not in use."}
		port := f.num("port")
		var where []string
		if f.flag("port_open") {
			where = append(where, fmt.Sprintf("port %d", port))
		}
		if h := f.str("hostname"); h != "" {
			where = append(where, h)
		}
		switch {
		case f.flag("disabled"):
			r.Now = "OpenAdmin is disabled."
		case f.flag("basic_auth"):
			r.Now = "Basic Auth is required before the login page."
		case r.State == "on":
			r.Now = fmt.Sprintf("Port %d is closed in the firewall.", port)
			if n := f.num("allow_rules"); n > 0 {
				r.Now += " " + secPlural(n, "rule allows", "rules allow") + " specific IP addresses."
			}
		default:
			r.Now = "The login page is publicly reachable on " + strings.Join(where, " and ") + "."
		}
		var act []string
		if !f.flag("disabled") && !f.flag("basic_auth") {
			act = append(act, "Basic Auth is disabled.")
		}
		if f.flag("no_firewall") && !f.flag("disabled") {
			act = append(act, "No firewall is installed, so access cannot be restricted by IP address.")
		}
		r.Act = strings.Join(act, " ")
	})
	add("api_access", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "server", Name: "API access", Tool: "OpenAdmin API",
			Does: "Allows billing systems such as WHMCS to manage accounts with an API token.",
			Why:  "API requests are not protected by Basic Auth. If the API is enabled and the port is public, a leaked token gives full access to all accounts.",
			Rec:  "Disable the [API](/settings/api) if it is not used. Otherwise, allow the OpenAdmin port only from the billing server's IP address in the [firewall](/security/firewall)."}
		switch {
		case !f.flag("enabled"):
			r.Now = "The API is disabled."
		case f.flag("disabled"):
			r.Now = "The API is enabled, but OpenAdmin is disabled."
		case r.State == "warn":
			r.Now = fmt.Sprintf("The API is enabled and port %d is publicly reachable.", f.num("port"))
			if !f.flag("port_open") && f.str("hostname") != "" {
				r.Now = "The API is enabled and publicly reachable on " + f.str("hostname") + "."
			}
			r.Act = "If a billing system uses the API, allow the port only from that server's IP address in Firewall."
		default:
			r.Now = "The API is enabled and the OpenAdmin port is restricted in the firewall."
		}
	})
	add("ssh", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "server", Name: "SSH login",
			Does: "Authentication settings for SSH access to the server.",
			Why:  "Automated attacks constantly try to guess the root password on public servers.",
			Rec:  "Use SSH key authentication and disable password login in [SSH settings](/server/ssh)."}
		switch {
		case r.State == "warn":
			r.Now = "Root login with a password is allowed."
		case f.flag("password_login"):
			r.Now = "Password login is allowed, except for root."
		case r.State == "on":
			r.Now = "SSH key login only."
		default:
			r.Now = "Unable to read the SSH configuration."
		}
		if p := f.num("port"); p > 0 && r.State != "missing" {
			r.Now += fmt.Sprintf(" Port %d.", p)
		}
	})
	return rows
}
