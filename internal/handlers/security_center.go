// Security center: every protection layer on one page, read from opencli security status --json.
package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/admindb"
	"openadmin/internal/auth"
	"openadmin/internal/webtemplates"
)

// SecurityCenter serves /security/center.
type SecurityCenter struct {
	Sessions *auth.Manager
	DB       *admindb.DB
}

// the status command takes 5 to 20 seconds, so the page shows the last result and refreshes it in the background
const securityCenterTTL = 10 * time.Minute

var securityStatusRun = func(ctx context.Context) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, "opencli", "security", "status", "--json")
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
	err     string
}

// refreshSecurityStatus starts one background run, a second call while it runs does nothing
func refreshSecurityStatus() {
	secCache.Lock()
	if secCache.running {
		secCache.Unlock()
		return
	}
	secCache.running = true
	secCache.Unlock()
	go func() {
		out, err := securityStatusRun(context.Background())
		var rep secReport
		if err == nil && json.Unmarshal([]byte(out), &rep) != nil {
			err = fmt.Errorf("the answer is not JSON")
		}
		secCache.Lock()
		defer secCache.Unlock()
		secCache.running = false
		secCache.at = time.Now()
		if err != nil {
			secCache.err = secFailure(out, err)
			return
		}
		secCache.report, secCache.err = &rep, ""
	}()
}

// SecRow is one protection on the page
type SecRow struct {
	ID, Stage, Name, Tool, State string
	Does, Now, Why, Rec, Act     string
	Impact, CostShort            string
	Action, Link                 string
	Primary                      bool
	MemoryMB                     int
}

// SecStage groups rows by where in the request path they act
type SecStage struct {
	Key, Title, Sub string
	Rows            []SecRow
}

type securityCenterPageData struct {
	webtemplates.Chrome
	CSRFToken string
	Flashes   []auth.Flash
	Checking  bool
	Error     string
	CheckedAt string
	Stages    []SecStage
	Rows      []SecRow
	OnCount   int
	Attention int
	MemoryMB  int
}

// ServeSecurityCenter handles GET/POST /security/center.
func (s *SecurityCenter) ServeSecurityCenter(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		refreshSecurityStatus()
		http.Redirect(w, r, "/security/center", http.StatusSeeOther)
		return
	}
	secCache.Lock()
	rep, at, running, errText := secCache.report, secCache.at, secCache.running, secCache.err
	secCache.Unlock()
	if !running && (rep == nil && errText == "" || time.Since(at) > securityCenterTTL) {
		refreshSecurityStatus()
		running = true
	}
	data := securityCenterPageData{
		Chrome:    buildChrome(r, "Security center"),
		CSRFToken: csrf.Token(r),
		Flashes:   auth.PopFlashes(w, r, s.Sessions),
		Checking:  running,
		Error:     errText,
	}
	if rep != nil {
		with, total := s.admin2FA()
		rows := securityRows(rep, with, total)
		data.Rows = rows
		data.Stages = securityStages(rows)
		for _, row := range rows {
			data.MemoryMB += row.MemoryMB
			switch row.State {
			case "on":
				data.OnCount++
			case "off", "warn", "partial":
				data.Attention++
			}
		}
		if t, err := time.Parse(time.RFC3339, rep.CheckedAt); err == nil {
			data.CheckedAt = t.Local().Format("2 Jan 15:04")
		}
	}
	if err := webtemplates.Render(w, "security_center.html", data); err != nil {
		log.Printf("render security_center.html: %v", err)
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
		}
	}
	return with, total
}

var secStageInfo = []SecStage{
	{Key: "net", Title: "Before traffic reaches the server", Sub: "Known attackers are dropped at the door."},
	{Key: "web", Title: "At the website", Sub: "Every web request is checked before the site answers."},
	{Key: "inside", Title: "If something gets in", Sub: "Catches files and scripts that got past the first two layers."},
	{Key: "mail", Title: "Mail", Sub: "Tells you when the server gets a bad name for spam."},
	{Key: "server", Title: "The server itself", Sub: "Who can log in, and whether the system has its fixes."},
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

func (f secFacts) num(k string) int {
	if v, ok := f[k].(float64); ok {
		return int(v)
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
	raw, _ := f[k].([]any)
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		if s, ok := v.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

// thousands puts commas in big counts, 15231 reads better as 15,231
type secSession struct {
	User, IP string
	Count    int
}

type secLogin struct{ Time, User, IP, Method string }

// sessions reads a list of {user, ip, count} objects from the report
func (f secFacts) sessions(k string) []secSession {
	var out []secSession
	for _, o := range f.objects(k) {
		out = append(out, secSession{User: o.str("user"), IP: o.str("ip"), Count: o.num("count")})
	}
	return out
}

// logins reads a list of {time, user, ip, method} objects from the report
func (f secFacts) logins(k string) []secLogin {
	var out []secLogin
	for _, o := range f.objects(k) {
		out = append(out, secLogin{Time: o.str("time"), User: o.str("user"), IP: o.str("ip"), Method: o.str("method")})
	}
	return out
}

func (f secFacts) objects(k string) []secFacts {
	arr, _ := f[k].([]any)
	var out []secFacts
	for _, v := range arr {
		if m, ok := v.(map[string]any); ok {
			out = append(out, secFacts(m))
		}
	}
	return out
}

// secShortTime turns journal time 2026-12-07T11:11:45+00:00 into 7 Dec 11:11 in the server's zone
func secShortTime(s string) string {
	t, err := time.Parse("2006-01-02T15:04:05-07:00", s)
	if err != nil {
		return s
	}
	return t.Local().Format("2 Jan 15:04")
}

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
		return tool + " did not answer in time. Try Check again."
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
		Does:   "Scans every account's files for malware on a schedule, and lets users scan their own folders.",
		Why:    "Catches malware that was already there, or slipped past the real-time scan.",
		Rec:    "One working scanner is enough. Keep the ImunifyAV scan monthly and run it at night. ClamAV needs about 1 GB while it scans, so leave it off on servers with less than 4 GB of memory.",
		Impact: "medium", Action: "Open", Link: "/security/imunify/"}
	var tools, now []string
	if imu.State == "on" {
		tools = append(tools, "ImunifyAV")
		now = append(now, "ImunifyAV scans every account each "+fi.str("interval")+".")
	}
	if clam.State == "on" {
		tools = append(tools, "ClamAV")
		now = append(now, "Users can scan their own folders with ClamAV.")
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
		r.State, r.Primary = "off", true
		if imu.State == "off" {
			tools = append(tools, "ImunifyAV")
			now = append(now, "ImunifyAV is installed but no scan schedule is set.")
		}
		if clam.State == "off" {
			tools = append(tools, "ClamAV")
			now = append(now, "The ClamAV container is "+fc.str("container")+".")
		}
	default:
		r.State, r.Action, r.Primary = "missing", "Install", true
		now = append(now, "No malware scanner is installed.")
	}
	if !hasImu || imu.State == "missing" {
		r.Action, r.Link = "Modules", "/settings/modules"
		if r.State == "missing" {
			r.Action, r.Link = "Install", "/security/imunify/"
		}
	}
	r.Tool, r.Now = strings.Join(tools, " + "), strings.Join(now, " ")
	var act []string
	if d := fi.str("last_scan"); imu.State == "on" && d != "" {
		act = append(act, fmt.Sprintf("Last scan %s: %s checked, %s found.", d, secPlural(fi.num("last_scan_files"), "file", "files"), secPlural(fi.num("last_scan_malicious"), "infected file", "infected files")))
	}
	switch {
	case imu.State != "on":
	case repair.State == "on":
		act = append(act, "Infected files are repaired in place ("+secFacts(repair.Facts).str("license")+" license).")
	case repair.State == "off":
		act = append(act, "Infected files are only reported. Repairing them needs a paid ImunifyAV+ license.")
	}
	r.Act = strings.Join(act, " ")
	return r, true
}

// securityRows turns the layer report into the page rows, in page order
func securityRows(rep *secReport, admins2FA, admins int) []SecRow {
	by := map[string]secLayer{}
	for _, l := range rep.Layers {
		by[l.ID] = l
	}
	var rows []SecRow
	cost := func(row *SecRow, mem int) {
		row.MemoryMB = mem
		if row.CostShort == "" && mem > 0 {
			row.CostShort = fmt.Sprintf("%d MB memory", mem)
			// the measured figure wins over the label the row was written with
			switch {
			case mem >= 800:
				row.Impact = "high"
			case mem >= 300 && row.Impact != "high":
				row.Impact = "medium"
			}
		}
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
		rows = append(rows, row)
	}

	add("firewall", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "net", Name: "Firewall", Tool: "CSF",
			Does:   "Lets in only the ports the panel needs and drops everything else.",
			Why:    "Without it, every service on the server is reachable from the internet, including ones meant to be private.",
			Rec:    "Keep on. Open a port only when a service needs it.",
			Impact: "none", CostShort: "Runs in the kernel", Action: "Manage", Link: "/security/firewall"}
		switch r.State {
		case "on":
			r.Now = "Running. " + secPlural(f.num("deny_count"), "IP is", "IPs are") + " on the deny list."
		case "warn":
			r.Now = "In testing mode, so CSF removes its own rules every few minutes."
			r.Rec = "Set TESTING to 0 once the allowed ports are right."
		case "off":
			r.Now = "CSF is installed but not running."
		default:
			r.Now = notThere(r.State, "CSF")
		}
	})
	add("brute_force", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "net", Name: "Brute-force blocking", Tool: "lfd",
			Does:   "Blocks an IP that keeps guessing passwords for SSH, FTP or mail.",
			Why:    "Password guessing on SSH and mail never stops. This cuts each attacker off after a few tries.",
			Rec:    "Keep the defaults. Lower SSH to 3 tries if only admins use it.",
			Impact: "none", Action: "Manage", Link: "/security/firewall"}
		switch r.State {
		case "on":
			r.Now = fmt.Sprintf("Blocks after %d failed SSH logins, %d FTP or %d mail.", f.num("ssh_tries"), f.num("ftp_tries"), f.num("mail_tries"))
			r.Act = fmt.Sprintf("%s in the last 24 hours, %s since the log started.", secPlural(f.num("blocks_24h"), "IP blocked", "IPs blocked"), thousands(f.num("blocks_total")))
			if f.flag("blocks_total_capped") {
				// only the end of a big log is read
				r.Act = fmt.Sprintf("%s in the last 24 hours, at least %s in total.", secPlural(f.num("blocks_24h"), "IP blocked", "IPs blocked"), thousands(f.num("blocks_total")))
			}
		case "off":
			r.Now = "lfd is not running, or SSH blocking is set to 0."
		default:
			r.Now = notThere(r.State, "lfd")
		}
	})
	add("blocklists", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "net", Name: "Spam and botnet lists", Tool: "CSF blocklists",
			Does:   "Blocks whole networks that are known for spam and attacks, such as Spamhaus DROP.",
			Why:    "These networks are run by spammers and botnets. Nothing good comes from them.",
			Rec:    "Turn on Spamhaus DROP and DShield. Leave the large lists off on small servers.",
			Impact: "low", CostShort: "A few MB per list", Action: "Choose lists", Link: "/security/firewall"}
		switch r.State {
		case "on":
			r.Now = "On: " + strings.Join(f.list("enabled"), ", ") + "."
		case "off":
			r.Now = "No list is turned on."
		default:
			r.Now = notThere(r.State, "CSF")
		}
	})

	add("waf", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "web", Name: "Web application firewall", Tool: "Coraza + OWASP rules",
			Does:   "Reads each request and blocks known attacks such as SQL injection or plugin exploits.",
			Why:    "Most hacked sites get in through a vulnerable plugin. The WAF blocks the request before the plugin sees it.",
			Rec:    "Turn on for every domain. If a site breaks, switch off the one rule, not the WAF.",
			Impact: "medium", CostShort: "+ a few ms per request", Action: "Manage", Link: "/security/waf"}
		total, on := f.num("domains"), f.num("domains_on")
		switch r.State {
		case "on":
			r.Now = fmt.Sprintf("On for all %s.", secPlural(total, "domain", "domains"))
		case "partial":
			off, mon := len(f.list("domains_off")), len(f.list("domains_monitor"))
			switch {
			case mon > 0 && off > 0:
				r.Now = fmt.Sprintf("%d of %d domains are not protected, %d more only log attacks.", off, total, mon)
			case mon > 0:
				r.Now = fmt.Sprintf("%s only %s attacks and let them through.", secPlural(mon, "domain", "domains"), map[bool]string{true: "logs", false: "log"}[mon == 1])
			default:
				r.Now = fmt.Sprintf("%d of %d domains are not protected.", total-on, total)
			}
			r.Action, r.Link, r.Primary = "Review domains", "/security/waf/domains", true
		case "off":
			if !f.flag("module") || !f.flag("image") {
				r.Now = "The WAF module or the Coraza web server image is not in use."
			} else {
				r.Now = "Off on every domain."
			}
			r.Primary = true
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
			r.Act = "Not protected: " + strings.Join(off, ", ") + ". " + r.Act
		}
		if mon := f.list("domains_monitor"); r.State == "partial" && len(mon) > 0 && len(mon) <= 5 {
			r.Act = "Monitor only: " + strings.Join(mon, ", ") + ". " + r.Act
		}
	})
	add("waf_rules", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "web", Name: "WAF rule updates", Tool: "OWASP CRS",
			Does:   "Keeps the attack rules the WAF uses up to date.",
			Why:    "New plugin exploits show up every week. Old rules miss them.",
			Rec:    "Update at least every two months.",
			Impact: "none", CostShort: "Download only", Action: "Rules", Link: "/security/waf/rules"}
		switch r.State {
		case "on", "warn":
			r.Now = fmt.Sprintf("Version %s, updated %s.", f.str("version"), f.str("updated"))
			if r.State == "warn" {
				r.Now = fmt.Sprintf("Version %s is %d days old.", f.str("version"), f.num("age_days"))
			}
		default:
			r.Now = "The rule set is not installed."
		}
	})
	add("ssl", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "web", Name: "SSL certificates", Tool: "Caddy + Let's Encrypt",
			Does:   "Encrypts the traffic between visitors and every site, and renews the certificates on its own.",
			Why:    "Browsers block sites with an expired or self-signed certificate, and logins over plain HTTP can be read on the way.",
			Rec:    "Point each domain to this server so Let's Encrypt can issue its certificate. Replace custom certificates before they run out.",
			Impact: "none", CostShort: "Renews on its own", Action: "Domains", Link: "/domains"}
		total, valid := f.num("domains"), f.num("valid")
		noCert, self, soon, expired := f.list("no_cert"), f.list("self_signed"), f.list("expiring"), f.list("expired")
		var now []string
		switch {
		case r.State == "missing":
			now = append(now, "No domains yet.")
		case valid == total:
			now = append(now, fmt.Sprintf("All %s have a valid certificate.", secPlural(total, "domain", "domains")))
		default:
			now = append(now, fmt.Sprintf("%d of %d domains have a valid certificate.", valid, total))
		}
		if len(expired) > 0 {
			now = append(now, secPlural(len(expired), "certificate has", "certificates have")+" expired.")
			r.Primary = true
		}
		if len(soon) > 0 {
			now = append(now, secPlural(len(soon), "certificate runs", "certificates run")+" out within 14 days and didn't renew.")
			r.Primary = true
		}
		if n := len(noCert) + len(self); n > 0 && r.State != "missing" {
			now = append(now, fmt.Sprintf("%s still %s a self-signed or no certificate, usually because %s point to this server.", secPlural(n, "domain", "domains"), map[bool]string{true: "has", false: "have"}[n == 1], map[bool]string{true: "it doesn't", false: "they don't"}[n == 1]))
		}
		if f.flag("rate_limited") {
			now = append(now, "Let's Encrypt is rate limiting new certificates.")
			r.Primary = true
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
		short("Running out", soon)
		short("Failed to get a certificate in the last 24 hours", f.list("acme_failed_24h"))
		if c := f.num("custom"); c > 0 {
			act = append(act, secPlural(c, "domain uses", "domains use")+" a custom certificate, which doesn't renew on its own.")
		}
		r.Act = strings.Join(act, " ")
	})
	add("bot_control", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "web", Name: "Bot control",
			Does:   "Lets you allow, slow down or block AI crawlers per site.",
			Why:    "AI crawlers can send thousands of requests an hour to one site.",
			Rec:    "Rate limit by default. Block per site if a crawler is heavy.",
			Impact: "none", CostShort: "Usually lowers load", Action: "Manage", Link: "/security/bot-control"}
		switch r.State {
		case "on":
			r.Now = "Set per domain."
			if b, l := f.num("blocked"), f.num("rate_limited"); b+l > 0 {
				r.Now = fmt.Sprintf("%s blocked, %s rate limited.", secPlural(b, "crawler", "crawlers"), secPlural(l, "crawler", "crawlers"))
			}
		default:
			r.Now = "Not set up."
		}
	})

	add("realtime_scan", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "inside", Name: "Real-time file scanning", Tool: "ImunifyAV, ClamAV or maldet",
			Does:   "Checks each new PHP or JS file within seconds of upload and quarantines malware.",
			Why:    "An uploaded web shell can be used within minutes. The monthly scan can miss it for weeks.",
			Rec:    "Turn on with ImunifyAV. Use ClamAV only on servers with 4 GB of memory or more.",
			Impact: "low", CostShort: "Short scan per new file"}
		switch r.State {
		case "on":
			r.Now = "On, scanning with " + f.str("scanner") + "."
			r.Act = fmt.Sprintf("%s checked, %s found, %s quarantined.", secPlural(f.num("scanned"), "file", "files"), thousands(f.num("detections")), thousands(f.num("quarantined")))
		case "off":
			r.Now = "Off. New files wait for the scheduled scan."
			r.Rec += " Turn on from the terminal: opencli malware-realtime enable"
			r.Primary = true
		default:
			r.Now = "The malware-realtime command is not in this opencli version."
		}
	})
	if row, ok := malwareScanRow(by); ok {
		cost(&row, row.MemoryMB)
		rows = append(rows, row)
	}

	add("rbl_server", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "mail", Name: "Server IP blacklist check", Tool: "Sentinel",
			Does:   "Checks once a day whether the server IP is on a spam blacklist and tells you.",
			Why:    "You hear about a blacklisting from the check, not from angry customers.",
			Rec:    "Keep on.",
			Impact: "none", CostShort: "A few DNS lookups a day", Action: "Notifications", Link: "/settings/notifications"}
		switch r.State {
		case "on":
			r.Now = fmt.Sprintf("Not listed on any of %d lists.", f.num("checked"))
		case "warn":
			r.Now = "Listed on " + strings.Join(f.list("listed"), ", ") + "."
			r.Primary = true
		case "off":
			r.Now = "The daily check is turned off."
			r.Action = "Turn on"
		default:
			r.Now = "No check has run yet. Sentinel checks once a day."
		}
		if at := f.str("checked_at"); at != "" {
			r.Act = "Last check: " + at + "."
		}
	})

	add("os_updates", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "server", Name: "Security updates",
			Does:   "Installs fixes for known holes in the system software.",
			Why:    "Most break-ins use holes that already have a fix.",
			Rec:    "Install weekly from the terminal. Reboot when the kernel updates.",
			Impact: "none", CostShort: "Some need a reboot", Action: "Terminal", Link: "/terminal"}
		switch r.State {
		case "on":
			r.Now = "Up to date."
		case "warn":
			r.Now = secPlural(f.num("security_updates"), "security update is", "security updates are") + " waiting."
			r.Primary = true
		default:
			r.Now = "Could not check for updates."
		}
		if f.flag("reboot_needed") {
			r.Now += " A reboot is needed to finish earlier updates."
		}
	})
	add("os", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "server", Name: "Operating system", Tool: f.str("name"),
			Does:   "The system release the server runs, and the kernel it booted.",
			Why:    "A release past its end of support gets no more security fixes, and a new kernel only protects the server after a reboot.",
			Rec:    "Stay on a supported release and reboot after kernel updates. OpenPanel isn't tied to one OS, so you can move everything to a new server with a current one.",
			Impact: "none", CostShort: "A reboot now and then", Action: "Reboot", Link: "/server/reboot"}
		var now []string
		eol, days := f.str("eol"), f.num("eol_days")
		switch {
		case eol == "":
			now = append(now, "Support end date is not known for this release.")
		case days < 0:
			now = append(now, "Security support ended on "+eol+".")
		case days < 183:
			now = append(now, fmt.Sprintf("Security support ends in %d days, on %s.", days, eol))
		default:
			now = append(now, "Supported until "+eol+".")
		}
		if f.flag("kernel_pending") {
			now = append(now, "Kernel "+f.str("kernel_newest")+" is installed, but "+f.str("kernel_running")+" is still running.")
			r.Primary = true
		}
		if eol != "" && days < 183 {
			r.Action, r.Link, r.Primary = "Migrate", "/server/migrate", true
			if es := f.str("extended_support"); es != "" {
				r.Act = "Paid extended support runs until " + es + ", if the server has it."
			}
		}
		if k := f.str("kernel_running"); k != "" && !f.flag("kernel_pending") {
			r.Act = strings.TrimSpace(r.Act + " Running kernel " + k + ".")
		}
		if r.State == "unknown" {
			now = []string{"Could not read /etc/os-release."}
		}
		r.Now = strings.Join(now, " ")
	})
	if admins > 0 {
		state := "on"
		now := fmt.Sprintf("All %d admins use it.", admins)
		switch {
		case admins2FA == 0:
			state, now = "warn", fmt.Sprintf("None of the %d admins has it set up.", admins)
		case admins2FA < admins:
			state, now = "partial", fmt.Sprintf("%d of %d admins use it.", admins2FA, admins)
		}
		rows = append(rows, SecRow{ID: "admin_2fa", State: state, Stage: "server", Name: "Admin two-factor login",
			Does:   "Asks for a code from a phone app as well as the password.",
			Why:    "A leaked admin password gives full control of every account.",
			Rec:    "Turn on for every admin.",
			Now:    now,
			Impact: "none", Action: "Set up 2FA", Link: "/security/2fa", Primary: state != "on"})
	}
	add("ssh_sessions", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "server", Name: "SSH sessions",
			Does:   "Shows who is logged in to the server right now, and who logged in this week.",
			Why:    "A login you don't recognize is the first sign that a password or key leaked.",
			Rec:    "Check the list now and then. Log in with keys, and close sessions you no longer use.",
			Impact: "none", Action: "SSH settings", Link: "/server/ssh"}
		var who []string
		for _, s := range f.sessions("active") {
			w := s.User + " from " + s.IP
			if s.Count > 1 {
				w += fmt.Sprintf(" (%d sessions)", s.Count)
			}
			who = append(who, w)
		}
		switch {
		case len(who) == 0:
			r.Now = "Nobody is logged in over SSH."
		default:
			r.Now = "Logged in now: " + strings.Join(who, ", ") + "."
		}
		if n := len(openWebTerminals("host")); n > 0 {
			r.Now += " " + secPlural(n, "root web terminal is", "root web terminals are") + " open in OpenAdmin."
		}
		if n := f.num("root_password_logins_7d"); n > 0 {
			r.Now += fmt.Sprintf(" Root logged in with a password %s this week.", secPlural(n, "time", "times"))
			r.Primary = true
		}
		var act []string
		if n := f.num("logins_7d"); n > 0 {
			a := fmt.Sprintf("%s from %s in the last 7 days", secPlural(n, "login", "logins"), secPlural(f.num("ips_7d"), "IP", "IPs"))
			if p := f.num("password_logins_7d"); p > 0 {
				a += fmt.Sprintf(", %d with a password", p)
			}
			act = append(act, a+".")
		}
		if rec := f.logins("recent"); len(rec) > 0 {
			var parts []string
			for _, x := range rec {
				parts = append(parts, fmt.Sprintf("%s from %s with %s at %s", x.User, x.IP, x.Method, secShortTime(x.Time)))
			}
			act = append(act, "Recent: "+strings.Join(parts, "; ")+".")
		}
		if n := f.num("failed_24h"); n > 0 {
			act = append(act, thousands(n)+" failed attempts in the last 24 hours.")
		}
		r.Act = strings.Join(act, " ")
	})
	add("admin_access", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "server", Name: "Admin panel access", Tool: "OpenAdmin",
			Does:   "Decides who can even reach the OpenAdmin login page.",
			Why:    "A login page open to the whole internet gets password guessing and every new exploit first. Hiding it stops that before the password matters.",
			Rec:    "Allow the admin port only from your own IPs in the firewall, or turn on Basic Auth. Turn OpenAdmin off when you don't use it.",
			Impact: "none", Action: "Basic auth", Link: "/security/basic_auth"}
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
			r.Now = "OpenAdmin is turned off."
		case f.flag("basic_auth"):
			r.Now = "Basic Auth asks for a second password before the login page."
		case r.State == "on":
			r.Now = fmt.Sprintf("Port %d is closed in the firewall.", port)
			if n := f.num("allow_rules"); n > 0 {
				r.Now += " " + secPlural(n, "allow rule opens", "allow rules open") + " it for some IPs."
			}
		default:
			r.Now = "Anyone can reach the login page on " + strings.Join(where, " and ") + "."
			r.Primary = true
		}
		if f.flag("no_firewall") && !f.flag("disabled") {
			r.Act = "No firewall is installed, so the port can't be limited to your IPs."
		} else if r.State == "partial" {
			r.Act = "Other options: limit the port to your IPs in Firewall, or turn OpenAdmin off on Disable OpenAdmin."
		}
	})
	add("api_access", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "server", Name: "API access", Tool: "OpenAdmin API",
			Does:   "Lets billing systems like WHMCS manage accounts with an API token.",
			Why:    "The API skips Basic Auth, so when it is on and the port is open, anyone who gets a token can manage every account.",
			Rec:    "Turn the API off if no billing system uses it. If one does, allow the admin port only from the billing server's IP.",
			Impact: "none", Action: "API settings", Link: "/settings/api"}
		switch {
		case !f.flag("enabled"):
			r.Now = "The API is off."
		case f.flag("disabled"):
			r.Now = "The API is on, but OpenAdmin is turned off."
		case r.State == "warn":
			r.Now = fmt.Sprintf("The API is on and port %d is open to everyone.", f.num("port"))
			if !f.flag("port_open") && f.str("hostname") != "" {
				r.Now = "The API is on and answers everyone on " + f.str("hostname") + "."
			}
			r.Primary = true
			r.Act = "If a billing system uses it, keep it on and allow the port only from that server in Firewall."
		default:
			r.Now = "The API is on, and the admin port is closed to everyone else."
		}
	})
	add("ssh", func(f secFacts, r *SecRow) {
		*r = SecRow{ID: r.ID, State: r.State, Stage: "server", Name: "SSH login",
			Does:   "Controls who can log in to the server's command line.",
			Why:    "Bots try root passwords on every server, all day.",
			Rec:    "Use SSH keys and turn off password login.",
			Impact: "none", Action: "SSH settings", Link: "/server/ssh"}
		switch {
		case r.State == "warn":
			r.Now = "Root can log in with a password."
		case f.flag("password_login"):
			r.Now = "Password login is on, but not for root."
		case r.State == "on":
			r.Now = "Key login only."
		default:
			r.Now = "Could not read the SSH settings."
		}
		if p := f.num("port"); p > 0 && r.State != "missing" {
			r.Now += fmt.Sprintf(" Port %d.", p)
		}
	})
	return rows
}
