package handlers

import (
	"database/sql"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/activity"
	"openadmin/internal/auth"
	"openadmin/internal/extdata"
	"openadmin/internal/paneldb"
	"openadmin/internal/webtemplates"
)

// Domains bundles the /domains handlers.
type Domains struct {
	MySQL    *sql.DB
	Sessions *auth.Manager
}

// dir with each domain's Caddy conf
var CaddyDomainsConfDir = "/etc/openpanel/caddy/domains"

// domainConf is everything the /domains list reads from a domain's caddy conf, from a single read
type domainConf struct {
	SSL, Status, WAF, HSTS string
	Cloudflare             bool
	RateLimit              string
	Suspension             domainSuspension
}

func readDomainConf(domainURL string) domainConf {
	content, err := os.ReadFile(CaddyDomainsConfDir + "/" + domainURL + ".conf")
	if err != nil {
		status := "suspended"
		if isOnionDomain(domainURL) {
			// Tor goes straight to the account's webserver, these have no Caddy file
			status = "active"
		}
		return domainConf{SSL: "none", Status: status, WAF: "none", HSTS: "off", RateLimit: "off"}
	}
	s := string(content)
	c := domainConf{RateLimit: parseRateLimitMode(s), Suspension: parseDomainSuspension(s)}
	c.SSL, c.Status, c.WAF, c.HSTS, c.Cloudflare = parseCaddyFlags(s)
	return c
}

func parseCaddyFlags(s string) (ssl, status, waf, hsts string, cloudflare bool) {
	ssl, status, waf, hsts = "none", "suspended", "none", "off"

	switch {
	case strings.Contains(s, "on_demand"):
		ssl = "automatic"
	case strings.Contains(s, "fullchain.pem"):
		ssl = "custom"
	}

	switch {
	case strings.Contains(s, "reverse_proxy"):
		status = "active"
	case strings.Contains(s, "file_server"):
		status = "suspended"
	}

	switch {
	case strings.Contains(s, "SecRuleEngine On"):
		waf = "on"
	case strings.Contains(s, "SecRuleEngine Off"):
		waf = "off"
	}

	if strings.Contains(s, "Strict-Transport-Security") {
		hsts = "on"
	}

	return ssl, status, waf, hsts, cloudflareOnlyRe.MatchString(s)
}

// cloudflareOff is the reason Cloudflare-only can't be enabled, empty when it can
func cloudflareOff() string {
	if extdata.Off("cloudflare_ranges") {
		return "Cloudflare IP ranges are turned off in Settings > OpenPanel > Privacy, turn them on to restrict domains to Cloudflare."
	}
	return ""
}

// cloudflareRun is a var so tests can skip the real opencli call
var cloudflareRun = func(args ...string) (string, error) {
	out, err := exec.Command("opencli", append([]string{"domains-cloudflare"}, args...)...).CombinedOutput()
	return string(out), err
}

// cloudflareBulk enables or disables several domains in one opencli call, opencli prints an Enabled:/Disabled: line per domain it changed
func cloudflareBulk(action string, items []string) []BulkResult {
	results := make([]BulkResult, len(items))
	if why := cloudflareOff(); why != "" && action == "enable" {
		for i, item := range items {
			results[i] = BulkResult{Item: item, Message: why}
		}
		return results
	}
	var domains []string
	for i, item := range items {
		results[i].Item = item
		if isDomain(item) {
			domains = append(domains, item)
		} else {
			results[i].Message = "Invalid domain."
		}
	}
	if len(domains) == 0 {
		return results
	}

	out, _ := cloudflareRun(append([]string{action}, domains...)...)
	changed := map[string]bool{}
	notFound := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		name := strings.TrimSuffix(line[strings.LastIndex(line, "/")+1:], ".conf")
		switch {
		case strings.HasPrefix(line, "Enabled: "), strings.HasPrefix(line, "Disabled: "):
			changed[name] = true
		case strings.HasPrefix(line, "ERROR: Domain config not found"):
			notFound[name] = true
		}
	}
	reloadFailed := strings.Contains(out, "Failed to reload Caddy")

	done := "Restricted to Cloudflare."
	if action == "disable" {
		done = "Cloudflare restriction removed."
	}
	for i := range results {
		d := results[i].Item
		if results[i].Message != "" {
			continue
		}
		switch {
		case changed[d] && !reloadFailed:
			results[i].OK, results[i].Message = true, done
		case changed[d]:
			results[i].Message = "Caddy reload failed."
		case notFound[d]:
			results[i].Message = "Domain config not found."
		default:
			results[i].Message = "opencli failed: " + firstLine(strings.TrimSpace(out))
		}
	}
	return results
}

// same check opencli domains-cloudflare status does
var cloudflareOnlyRe = regexp.MustCompile(`(?m)^[ \t]*import[ \t]+cloudflare-only([ \t]|$)`)

// sets webserver and varnish per domain from the owner's .env like /users/<username>, looked up once per owner since it's per user
func annotateDomainsWithWebserverInfo(db *sql.DB, domains []paneldb.RowMap) {
	type webserverInfo struct {
		webserver string
		varnish   string
	}
	cache := map[string]webserverInfo{}
	var contexts map[string]string

	for _, dom := range domains {
		username, _ := dom["username"].(string)
		info, ok := cache[username]
		if !ok {
			if contexts == nil {
				contexts = paneldb.UserContexts(db)
			}
			context := contexts[username]
			env := readEnvFile(context)
			info.webserver = env["WEB_SERVER"]
			if _, hasVarnish := env["PROXY_HTTP_PORT"]; hasVarnish {
				info.varnish = "on"
			} else {
				info.varnish = "off"
			}
			cache[username] = info
		}
		dom["webserver"] = info.webserver
		dom["varnish"] = info.varnish
	}
}

type domainsListPageData struct {
	webtemplates.Chrome
	Pager         *listPager
	Domains       []paneldb.RowMap
	Traffic       map[string]*trafficSpark
	PHPVersions   map[string]interface{}
	MySQLIsDown   bool
	Reasons       []suspensionTemplate
	SortCol       string
	SortDirection string
	CSRFToken     string
	Flashes       []auth.Flash
}

// ServeList handles GET /domains, /domains/.
func (d *Domains) ServeList(w http.ResponseWriter, r *http.Request) {
	domains, err := paneldb.GetAllDomains(d.MySQL)
	mysqlIsDown := err != nil
	if mysqlIsDown {
		domains = nil
	}
	scope := scopeFor(r, d.MySQL)
	domains = filterRows(scope, domains, func(row paneldb.RowMap) bool {
		u, _ := row["domain_url"].(string)
		return scope.AllowsDomain(u)
	})

	tlsIndex := getCaddyTLSIndex()
	traffic, now := loadDomainTraffic(), time.Now()
	sparks := map[string]*trafficSpark{}
	for _, dom := range domains {
		domainURL, _ := dom["domain_url"].(string)
		if t := traffic.Domains[domainURL]; t != nil {
			sparks[domainURL] = t.spark(now)
			dom["requests_24h"] = int64(sparks[domainURL].Total)
		}
		conf := readDomainConf(domainURL)
		dom["ssl"] = conf.SSL
		dom["status"] = conf.Status
		dom["waf"] = conf.WAF
		dom["hsts"] = conf.HSTS
		dom["cloudflare"] = conf.Cloudflare
		dom["ratelimit"] = conf.RateLimit
		if conf.Status == "suspended" {
			s := conf.Suspension
			dom["suspended_by"], dom["suspend_reason"], dom["suspend_comment"] = s.By, s.Reason, s.Comment
		}

		if services, comment := suspendedServices(domainURL); services != "" {
			dom["suspended_services"], dom["services_comment"] = services, comment
		}

		health := checkDomainSSLHealth(domainURL, conf.SSL, tlsIndex)
		dom["ssl_problem"] = health.Status
		dom["hsts_blocker"] = hstsBlocker(domainURL, conf.SSL, health)
		if !health.NotAfter.IsZero() {
			dom["ssl_expires"] = health.NotAfter.Format("2006-01-02")
		}
	}
	annotateDomainsWithWebserverInfo(d.MySQL, domains)

	columnKeyMap := map[string]string{
		"id": "domain_id", "name": "domain_url", "docroot": "docroot",
		"status": "status", "php": "php_version", "waf": "waf",
		"ssl": "ssl", "hsts": "hsts", "owner": "username",
		"webserver": "webserver", "requests": "requests_24h",
	}
	if sortCol := r.URL.Query().Get("sort"); sortCol != "" {
		if key, ok := columnKeyMap[sortCol]; ok {
			desc := strings.EqualFold(r.URL.Query().Get("direction"), "desc")
			sortRowMaps(domains, key, desc)
		}
	}

	if r.URL.Query().Get("output") == "json" {
		writeJSON(w, map[string]interface{}{"domains": domains})
		return
	}

	ssl, owner := r.URL.Query().Get("ssl"), r.URL.Query().Get("owner")
	domains, pager := pageRows(r, domains, func(row paneldb.RowMap) string { return rowText(row, "domain_url", "username") }, func(row paneldb.RowMap) bool {
		return sslFilterMatches(row, ssl) && (owner == "" || strings.Contains(rowText(row, "username"), owner))
	})
	chrome := buildChrome(r, "Domains")
	chrome.BulkActions = DomainsBulkActions(d.ownerPHPVersions(domains))
	renderGzip(w, r, "domains_list.html", domainsListPageData{
		Chrome:        chrome,
		Domains:       domains,
		Pager:         pager,
		Traffic:       sparks,
		PHPVersions:   phpVersionsEOL(),
		MySQLIsDown:   mysqlIsDown,
		Reasons:       listSuspensionTemplates(),
		SortCol:       r.URL.Query().Get("sort"),
		SortDirection: r.URL.Query().Get("direction"),
		CSRFToken:     csrf.Token(r),
		Flashes:       auth.PopFlashes(w, r, d.Sessions),
	})
}

// sslFilterMatches is the SSL filter of the page, same as sslRowMatches there
func sslFilterMatches(row paneldb.RowMap, filter string) bool {
	problem, _ := row["ssl_problem"].(string)
	switch filter {
	case "problems":
		return problem != ""
	case "expired", "expiring":
		return problem == filter
	case "none":
		kind, _ := row["ssl"].(string)
		return kind != "automatic" && kind != "custom"
	}
	return true
}

// HandleAdd handles POST /domains/add.
func (d *Domains) HandleAdd(w http.ResponseWriter, r *http.Request) {
	domain := r.FormValue("domain")
	username := r.FormValue("username")

	if domain == "" || username == "" {
		auth.AddFlash(w, r, d.Sessions, "Domain and username are required.", "error")
		http.Redirect(w, r, "/domains", http.StatusSeeOther)
		return
	}
	// opencli would read these as flags
	if strings.HasPrefix(domain, "-") || strings.HasPrefix(username, "-") {
		auth.AddFlash(w, r, d.Sessions, "Invalid domain or username.", "error")
		http.Redirect(w, r, "/domains", http.StatusSeeOther)
		return
	}
	if !scopeFor(r, d.MySQL).AllowsUser(username) {
		activity.Fail(r.Context())
		auth.AddFlash(w, r, d.Sessions, "User \""+username+"\" is not one of your users.", "error")
		http.Redirect(w, r, "/domains", http.StatusSeeOther)
		return
	}

	args := []string{"opencli", "domains-add", domain, username}
	// custom docroot is an Enterprise feature, Community always gets /var/www/html/<domain>
	docroot := strings.TrimSpace(r.FormValue("docroot"))
	if domain == newOnionDomain && docroot == docrootPrefix {
		// the folder gets the name of the address, nobody knows it before it's made
		docroot = ""
	}
	if docroot != "" && licenseType() == "Enterprise" {
		if errMsg := validateDocroot(docroot); errMsg != "" {
			activity.Fail(r.Context())
			auth.AddFlash(w, r, d.Sessions, errMsg, "error")
			http.Redirect(w, r, "/domains#add", http.StatusSeeOther)
			return
		}
		args = append(args, "--docroot", docroot)
	}

	success, output := runOpenCLI("", args...)
	if success {
		if domain == newOnionDomain {
			domain = addedDomain(output)
		}
		auth.AddFlash(w, r, d.Sessions, "Domain \""+domain+"\" added for user \""+username+"\".", "info")
	} else {
		activity.Fail(r.Context())
		auth.AddFlash(w, r, d.Sessions, "Failed to add domain: "+output, "error")
	}
	http.Redirect(w, r, "/domains", http.StatusSeeOther)
}

const docrootPrefix = "/var/www/html/"

// opencli makes a new Tor address when this is the domain
const newOnionDomain = ".onion"

func isOnionDomain(domain string) bool { return strings.HasSuffix(domain, ".onion") }

// addedDomain is the domain in "Domain X added successfully"
func addedDomain(output string) string {
	if f := strings.Fields(output); len(f) > 1 && f[0] == "Domain" {
		return f[1]
	}
	return newOnionDomain
}

var docrootRe = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)

// validateDocroot returns an error message, empty when the docroot is ok
func validateDocroot(docroot string) string {
	if !strings.HasPrefix(docroot, docrootPrefix) || len(docroot) == len(docrootPrefix) {
		return "Docroot must start with " + docrootPrefix + " followed by a folder name."
	}
	if !docrootRe.MatchString(docroot) {
		return "Docroot can only contain letters, numbers, dots, dashes, underscores and slashes."
	}
	for _, part := range strings.Split(docroot, "/") {
		if part == ".." {
			return "Docroot can't contain '..'."
		}
	}
	return ""
}

var dnsAllowedActions = map[string]bool{
	"check": true, "reload": true, "create": true, "delete": true, "default": true,
}

// hstsBlocker says why HSTS can't be turned on yet, once a browser has it cached a broken certificate blocks the whole site
func hstsBlocker(domain, sslType string, cert domainSSLHealth) string {
	switch {
	case isOnionDomain(domain):
		return "Not available for .onion domains."
	case sslType != "automatic" && sslType != "custom":
		return "HSTS needs SSL on the domain first."
	case cert.Status == "missing":
		return "HSTS needs a valid SSL certificate, the certificate is not issued yet."
	case cert.Status == "expired":
		return "HSTS needs a valid SSL certificate, the certificate has expired."
	case cert.Status == "unreadable":
		return "HSTS needs a valid SSL certificate, the certificate could not be read."
	}
	return ""
}

func (d *Domains) HandleToggleFeature(w http.ResponseWriter, r *http.Request) {
	feature := strings.ToLower(r.PathValue("feature"))
	domainName := r.FormValue("domain_name")
	domain := strings.SplitN(domainName, "/", 2)[0]
	if !scopeFor(r, d.MySQL).AllowsDomain(domain) {
		activity.Fail(r.Context())
		auth.AddFlash(w, r, d.Sessions, "Error: domain "+domain+" is not owned by one of your users.", "error")
		http.Redirect(w, r, "/domains", http.StatusSeeOther)
		return
	}

	var cliArgs []string
	var action, fallbackErr string

	switch feature {
	case "waf":
		action = "disable"
		if r.FormValue("modsec_action") == "On" {
			action = "enable"
		}
		cliArgs = []string{"opencli", "waf", "domain", domain, action}

	case "hsts":
		action = "disable"
		if r.FormValue("hsts_action") == "On" {
			action = "enable"
			sslType := readDomainConf(domain).SSL
			if why := hstsBlocker(domain, sslType, checkDomainSSLHealth(domain, sslType, getCaddyTLSIndex())); why != "" {
				activity.Fail(r.Context())
				auth.AddFlash(w, r, d.Sessions, "Error: HSTS not enabled for "+domain+": "+why, "error")
				http.Redirect(w, r, "/domains", http.StatusSeeOther)
				return
			}
		}
		cliArgs = []string{"opencli", "domains-hsts", domain, action}

	case "cloudflare":
		action = "disable"
		if r.FormValue("cloudflare_action") == "enable" {
			action = "enable"
			if why := cloudflareOff(); why != "" {
				activity.Fail(r.Context())
				_ = auth.AddFlash(w, r, d.Sessions, "Error: "+why, "error")
				http.Redirect(w, r, "/domains", http.StatusSeeOther)
				return
			}
		}
		cliArgs = []string{"opencli", "domains-cloudflare", action, domain}
		// the script prints errors to stdout, so stderr is usually empty
		fallbackErr = "Caddy reload failed, run 'opencli domains-cloudflare " + action + " " + domain + "' for details."

	case "dns":
		newStatus := r.FormValue("dns_action")
		if !dnsAllowedActions[newStatus] {
			auth.AddFlash(w, r, d.Sessions, "Error: '"+newStatus+"' is not a valid DNS action", "error")
			http.Redirect(w, r, "/domains", http.StatusSeeOther)
			return
		}
		cliArgs = []string{"opencli", "domains-dns", newStatus, domain}
		// these two ask y/n on the terminal, without -y they timed out and nothing happened
		if newStatus == "delete" || newStatus == "default" {
			cliArgs = append(cliArgs, "-y")
		}
		switch {
		case strings.HasSuffix(newStatus, "e"):
			action = newStatus + "d"
		case newStatus == "check":
			action = "checked"
		default:
			action = newStatus + "ed"
		}

	case "suspend":
		cliArgs = []string{"opencli", "domains-suspend", domain, "--by=admin"}
		if tpl := r.FormValue("template"); tpl != "" && tpl != "default" {
			if !suspensionTemplateExists(tpl) {
				auth.AddFlash(w, r, d.Sessions, "Error: suspension reason '"+tpl+"' does not exist", "error")
				http.Redirect(w, r, "/domains", http.StatusSeeOther)
				return
			}
			cliArgs = append(cliArgs, "--template="+tpl)
		}
		if comment := strings.TrimSpace(r.FormValue("comment")); comment != "" {
			cliArgs = append(cliArgs, "--comment="+comment)
		}
		// only the dialog has the checkboxes, bulk suspends the website
		if r.FormValue("services_shown") != "" {
			only, err := onlyArg(r.Form["services"])
			if err != nil {
				_ = auth.AddFlash(w, r, d.Sessions, "Error: "+err.Error(), "error")
				http.Redirect(w, r, "/domains", http.StatusSeeOther)
				return
			}
			if only != "" {
				cliArgs = append(cliArgs, only)
			}
		}
		action = "executed"
	case "unsuspend":
		cliArgs = []string{"opencli", "domains-unsuspend", domain, "--by=admin"}
		action = "executed"
	case "delete":
		cliArgs = []string{"opencli", "domains-delete", domain}
		action = "executed"

	default:
		auth.AddFlash(w, r, d.Sessions, "Unknown feature: "+feature, "error")
		http.Redirect(w, r, "/domains", http.StatusSeeOther)
		return
	}

	success, output := runOpenCLI(fallbackErr, cliArgs...)
	if success {
		auth.AddFlash(w, r, d.Sessions, "Successfully "+action+" "+strings.ToUpper(feature)+" for domain "+domain, "info")
	} else {
		auth.AddFlash(w, r, d.Sessions, "Failed to "+action+" "+strings.ToUpper(feature)+" for domain: "+output, "error")
	}
	http.Redirect(w, r, "/domains", http.StatusSeeOther)
}

// phpVersionsEOL is the shared php.watch cache keyed by version, in the shape domains_list.html indexes
func phpVersionsEOL() map[string]interface{} {
	statuses, _ := phpWatchStatuses()
	out := make(map[string]interface{}, len(statuses))
	for name, v := range statuses {
		out[name] = map[string]interface{}{
			"statusLabel":     v.StatusLabel,
			"isEOLVersion":    v.IsEOLVersion,
			"isSecureVersion": v.IsSecureVersion,
			"isLatestVersion": v.IsLatestVersion,
			"isFutureVersion": v.IsFutureVersion,
			"isNextVersion":   v.IsNextVersion,
		}
	}
	return out
}
