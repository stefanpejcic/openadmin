package handlers

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"openadmin/internal/auth"
	"openadmin/internal/paneldb"
	"openadmin/internal/webtemplates"
)

// BulkRoutes registers every page's POST .../bulk endpoint, each one replays the selected rows through the page's own single-row routes on mux
func BulkRoutes(mux *http.ServeMux, sessions *auth.Manager, opts auth.Options, users *Users, domains *Domains) {
	mux.HandleFunc("POST /users/bulk", auth.RequireLogin(sessions, opts, func(w http.ResponseWriter, r *http.Request) {
		serveBulkDispatchOrdered(sessions, mux, w, r, users.bulkActions(r), usersBulkRoute, nil, nil, usersBulkParallel)
	}))
	mux.HandleFunc("POST /users/message", auth.RequireLogin(sessions, opts, users.HandleMessage))
	mux.HandleFunc("GET /bulk-jobs/{id}", auth.RequireLogin(sessions, opts, ServeBulkJob(sessions)))
	admin := func(pattern string, actions func() []webtemplates.BulkAction, route BulkRoute) {
		mux.HandleFunc(pattern, auth.RequireAdmin(sessions, opts, func(w http.ResponseWriter, r *http.Request) {
			ServeBulkDispatch(sessions, mux, w, r, actions(), route)
		}))
	}
	// resellers too, the replayed row routes check ownership and the batch is filtered here
	mux.HandleFunc("POST /domains/bulk", auth.RequireLogin(sessions, opts, func(w http.ResponseWriter, r *http.Request) {
		s := scopeFor(r, domains.MySQL)
		serveBulkDispatchOrdered(sessions, mux, w, r, DomainsBulkActions(domains.ownerPHPVersions(nil)), domainsBulkRoute, nil, scopedBatch(s, s.AllowsDomain, domainsBulkBatch), domainsBulkParallel(domains))
	}))
	// postfwd reloads once for the whole selection
	mux.HandleFunc("POST /emails/domain-limits/bulk", auth.RequireAdmin(sessions, opts, func(w http.ResponseWriter, r *http.Request) {
		serveBulkDispatchOrdered(sessions, mux, w, r, EmailDomainLimitsBulkActions(), emailDomainLimitsBulkRoute, nil, emailDomainLimitsBulkBatch, nil)
	}))
	// one opencli call for the whole selection, so caddy reloads once
	mux.HandleFunc("POST /domains/ratelimit/bulk", auth.RequireLogin(sessions, opts, func(w http.ResponseWriter, r *http.Request) {
		s := scopeFor(r, domains.MySQL)
		serveBulkDispatchOrdered(sessions, mux, w, r, RateLimitBulkActions(), rateLimitBulkRoute, nil, scopedBatch(s, s.AllowsDomain, rateLimitBulkBatch), nil)
	}))
	// one at a time, they all change the same named.conf.local
	mux.HandleFunc("POST /domains/dns/bulk", auth.RequireLogin(sessions, opts, func(w http.ResponseWriter, r *http.Request) {
		s := scopeFor(r, domains.MySQL)
		serveBulkDispatchOrdered(sessions, mux, w, r, DNSZonesBulkActions(), dnsZonesBulkRoute, nil, scopedBatch(s, s.AllowsDomain, dnsZonesBulkBatch), nil)
	}))
	mux.HandleFunc("POST /domains/log/bulk", auth.RequireAdmin(sessions, opts, func(w http.ResponseWriter, r *http.Request) {
		serveBulkDispatchOrdered(sessions, mux, w, r, AccessLogsBulkActions(), accessLogsBulkRoute, nil, accessLogsBulkBatch, nil)
	}))
	admin("POST /services/bulk", ServicesBulkActions, servicesBulkRoute)
	admin("POST /server/processes/bulk", ProcessesBulkActions, processesBulkRoute)
	admin("POST /tasks/bulk", ProcessesBulkActions, processesBulkRoute)
	admin("POST /administrators/bulk", func() []webtemplates.BulkAction { return AccountsBulkActions("administrators") }, accountsBulkRoute("/administrators"))
	mux.HandleFunc("POST /notifications/bulk", auth.RequireLogin(sessions, opts, func(w http.ResponseWriter, r *http.Request) {
		serveBulkDispatchOrdered(sessions, mux, w, r, NotificationsBulkActions(), notificationsBulkRoute, nil, notificationsBulkBatch(notificationsLogFor(r)), nil)
	}))
	admin("POST /backups/system/bulk", SystemBackupsBulkActions, systemBackupsBulkRoute)
	admin("POST /security/waf/rules/bulk", WAFRulesBulkActions, wafRulesBulkRoute)
	mux.HandleFunc("POST /settings/locales/bulk", auth.RequireAdmin(sessions, opts, func(w http.ResponseWriter, r *http.Request) {
		serveBulkDispatchOrdered(sessions, mux, w, r, LocalesBulkActions(), localesBulkRoute, nil, localesBulkBatch, nil)
	}))
	mux.HandleFunc("POST /plans/bulk", auth.RequireLogin(sessions, opts, func(w http.ResponseWriter, r *http.Request) {
		// the plans this admin or reseller sees, read once for the whole run
		var list struct {
			Plans []paneldb.RowMap `json:"plans"`
		}
		loaded := false
		plans := func() []paneldb.RowMap {
			if !loaded {
				loaded = true
				_ = bulkGetJSON(mux, r, "/plans?output=json", &list)
			}
			return list.Plans
		}
		ServeBulkDispatch(sessions, mux, w, r, PlansBulkActions(fetchFeatureSets(auth.CurrentUser(r))), plansBulkRoute(plans))
	}))
	// the replayed /containers routes check the user is owned by whoever is logged in
	mux.HandleFunc("POST /containers/{username}/bulk", auth.RequireLogin(sessions, opts, func(w http.ResponseWriter, r *http.Request) {
		serveBulkDispatchOrdered(sessions, mux, w, r, UserContainersBulkActions(), userContainersBulkRoute(r.PathValue("username")), nil, nil, containersBulkParallel)
	}))
	mux.HandleFunc("POST /server/crons/bulk", auth.RequireAdmin(sessions, opts, func(w http.ResponseWriter, r *http.Request) {
		// the jobs as they are now, read once, a job keeps its schedule or logging while the other one changes
		var jobs []CronJob
		loaded := false
		current := func() []CronJob {
			if !loaded {
				loaded = true
				_ = bulkGetJSON(mux, r, "/server/crons?output=json", &jobs)
			}
			return jobs
		}
		ServeBulkDispatch(sessions, mux, w, r, CronsBulkActions(), cronsBulkRoute(current))
	}))
	mux.HandleFunc("POST /emails/bulk", auth.RequireLogin(sessions, opts, func(w http.ResponseWriter, r *http.Request) {
		s := scopeFor(r, domains.MySQL)
		serveBulkDispatchOrdered(sessions, mux, w, r, EmailAccountsBulkActions(), emailAccountsBulkRoute, nil, scopedBatch(s, s.AllowsEmail, emailAccountsBulkBatch), nil)
	}))
	// the replayed quota route checks the account is on one of the reseller's domains
	mux.HandleFunc("POST /services/ftp/bulk", auth.RequireLogin(sessions, opts, func(w http.ResponseWriter, r *http.Request) {
		serveBulkDispatchOrdered(sessions, mux, w, r, FTPBulkActions(), ftpBulkRoute, nil, nil, ftpBulkParallel(domains))
	}))
	mux.HandleFunc("POST /resellers/bulk", auth.RequireLogin(sessions, opts, func(w http.ResponseWriter, r *http.Request) {
		ServeBulkDispatch(sessions, mux, w, r, AccountsBulkActions("resellers"), accountsBulkRoute("/resellers"))
	}))
}

// UsersBulkActions offers plans this admin or reseller may assign and the server's public IPs
func UsersBulkActions(plans []paneldb.RowMap, ips []string) []webtemplates.BulkAction {
	planOpts := make([]webtemplates.BulkOption, 0, len(plans))
	for _, p := range plans {
		name, _ := p["name"].(string)
		planOpts = append(planOpts, webtemplates.BulkOption{Value: fmt.Sprint(p["id"]), Label: name})
	}
	// "delete" is opencli user-ip's way back to the shared IP, the shared IP itself can't be a dedicated one
	ipOpts := []webtemplates.BulkOption{{Value: "delete", Label: strings.TrimSpace("Shared IP " + chromeSite.PublicIP)}}
	for _, ip := range ips {
		if ip != chromeSite.PublicIP {
			ipOpts = append(ipOpts, webtemplates.BulkOption{Value: ip, Label: ip + " (dedicated)"})
		}
	}
	return []webtemplates.BulkAction{
		{Key: "suspend", Icon: "pause", Label: "Suspend", Confirm: "Suspend the selected users? Their websites stop working until they are unsuspended."},
		{Key: "unsuspend", Icon: "play", Label: "Unsuspend", Confirm: "Unsuspend the selected users?"},
		{Key: "plan", Icon: "package", Label: "Plan", Confirm: "Move the selected users to this plan:",
			Input: &webtemplates.BulkInput{Type: "select", Options: planOpts}},
		{Key: "password", Icon: "key-round", Label: "Password", Confirm: "Set this password for the selected users:",
			Input: &webtemplates.BulkInput{Type: "password", Placeholder: "New password", Pattern: ".{8,}", Hint: "at least 8 characters"}},
		{Key: "email", Icon: "mail", Label: "Email", Confirm: "Set this email address for the selected users:",
			Input: &webtemplates.BulkInput{Type: "email", Placeholder: "user@example.com"}},
		{Key: "ip", Icon: "network", Label: "IP", Confirm: "Move the selected users to this IP address, their domains follow:",
			Input: &webtemplates.BulkInput{Type: "select", Options: ipOpts}},
		{Key: "twofa", Icon: "shield-off", Label: "Disable 2FA", Confirm: "Turn off two-factor authentication for the selected users? They can log in with just their password until they set it up again."},
		{Key: "passkeys", Icon: "fingerprint", Label: "Delete Passkeys", Confirm: "Delete all passkeys of the selected users? They have to register them again to log in with a passkey."},
		{Key: "backup", Icon: "archive", Label: "Generate backup", Confirm: "Start a full account backup for each selected user? They run in the background, two at a time.", Background: true, BackgroundNote: "at most two run at a time, each one shows on the Export tab of its user when it's done"},
		{Key: "delete", Icon: "trash", Label: "Delete", Confirm: "Permanently delete the selected users with all their websites, databases, emails and files? This cannot be undone.", Danger: true},
	}
}

// bulkActions lists the plans the admin or reseller behind r may assign, same as the /users page
func (u *Users) bulkActions(r *http.Request) []webtemplates.BulkAction {
	plans, _ := paneldb.GetAllPlans(u.MySQL, resellerPlanScope(u.resellerScope(r)))
	actions := UsersBulkActions(plans, serverPublicIPs())
	if u.resellerScope(r) != "" {
		actions = slices.DeleteFunc(actions, func(a webtemplates.BulkAction) bool { return a.Key == "ip" })
	}
	return u.withImunifyScan(r, actions)
}

// usersImunifyScanAction replays POST /security/imunify/{user}, which is admin only
var usersImunifyScanAction = webtemplates.BulkAction{Key: "imunify", Icon: "scan-search", Label: "Scan with ImunifyAV", Confirm: "Queue an ImunifyAV malware scan of each selected user's files? Scans run in the background, results show on the Websites page.", Background: true, BackgroundNote: "the results show on the Websites page"}

// withImunifyScan adds the ImunifyAV scan for admins when the agent is installed
func (u *Users) withImunifyScan(r *http.Request, actions []webtemplates.BulkAction) []webtemplates.BulkAction {
	if u.resellerScope(r) != "" || !imunifyInstalled() {
		return actions
	}
	return append(actions, usersImunifyScanAction)
}

// usersMessageAction opens its own dialog, it posts to /users/message
var usersMessageAction = webtemplates.BulkAction{Key: "message", Icon: "mail", Label: "Send message", Modal: "open-bulk-message"}

// usersEditFields are the /user/edit form fields the one-value actions fill in
var usersEditFields = map[string]string{"password": "new_password", "email": "new_email", "ip": "new_ip", "plan": "plan_id"}

// usersBulkRoute items are plain usernames, without the SUSPENDED_ prefix
func usersBulkRoute(action, value, username string) (*BulkCall, BulkResult) {
	if username == "" || strings.ContainsAny(username, "/?#") {
		return BulkSkip("Invalid username.")
	}
	path := "/user/" + action + "/" + url.PathEscape(username)
	switch action {
	case "suspend", "unsuspend":
		return BulkDo(BulkCall{Method: http.MethodPost, Path: path})
	case "delete":
		// the same confirmation the Delete dialog on the user page asks for
		return BulkDo(BulkCall{Method: http.MethodPost, Path: path, Form: url.Values{"confirmation": {username}}})
	case "password", "email", "ip", "plan":
		// the Edit tab's form with only this one field filled in
		return BulkDo(BulkCall{Method: http.MethodPost, Path: "/user/edit/" + url.PathEscape(username), Form: url.Values{usersEditFields[action]: {value}}})
	case "backup":
		return BulkDo(BulkCall{Method: http.MethodPost, Path: "/user/export/create/" + url.PathEscape(username)})
	case "imunify":
		return BulkDo(BulkCall{Method: http.MethodPost, Path: "/security/imunify/" + url.PathEscape(username)})
	case "twofa", "passkeys":
		return BulkDo(BulkCall{Method: http.MethodPost, Path: "/users/" + url.PathEscape(username) + "/account-setting/" + action})
	}
	return BulkSkip("Unknown bulk action.")
}

// DomainsBulkActions offers the PHP versions installed for any of the domain owners
func DomainsBulkActions(phpVersions []string) []webtemplates.BulkAction {
	phpOpts := make([]webtemplates.BulkOption, 0, len(phpVersions))
	for _, v := range phpVersions {
		phpOpts = append(phpOpts, webtemplates.BulkOption{Value: v, Label: "PHP " + v})
	}
	cfOpts := onOffOptions("Restrict to Cloudflare", "Unrestrict")
	if cloudflareOff() != "" {
		cfOpts = cfOpts[1:]
	}
	return []webtemplates.BulkAction{
		{Key: "php", Icon: "code", Label: "Change PHP version", Confirm: "Set the PHP version for the selected domains:",
			Input: &webtemplates.BulkInput{Type: "select", Options: phpOpts}},
		{Key: "hsts", Icon: "lock", Label: "HSTS", Confirm: "Set HSTS for the selected domains:",
			Input: &webtemplates.BulkInput{Type: "select", Options: onOffOptions("Enable", "Disable")}},
		{Key: "waf", Icon: "shield-check", Label: "WAF", Confirm: "Set the WAF for the selected domains:",
			Input: &webtemplates.BulkInput{Type: "select", Options: onOffOptions("Enable", "Disable")}},
		{Key: "ratelimit", Icon: "clock", Label: "Rate limit", Confirm: "Rate limit for the selected domains, custom limits are set on the Rate limiting page:",
			Input: &webtemplates.BulkInput{Type: "select", Options: []webtemplates.BulkOption{{Value: "default", Label: "Server default"}, {Value: "off", Label: "No limits"}}}},
		{Key: "cloudflare", Icon: "cloud", Label: "Cloudflare", Confirm: "Cloudflare-only access for the selected domains, restricted domains not proxied through Cloudflare return 403 to visitors:",
			Input: &webtemplates.BulkInput{Type: "select", Options: cfOpts}},
		{Key: "suspend", Icon: "pause", Label: "Suspend", Modal: "open-bulk-suspend"},
		{Key: "unsuspend", Icon: "play", Label: "Unsuspend", Confirm: "Unsuspend the selected domains?"},
		{Key: "delete", Icon: "trash", Label: "Delete", Confirm: "Permanently delete the selected domains? Their files are kept, but DNS zones, SSL and web server config are removed.", Danger: true},
	}
}

// ownerPHPVersions merges the installed PHP versions of these domain rows' owners, newest first, nil rows means every domain
func (d *Domains) ownerPHPVersions(rows []paneldb.RowMap) []string {
	if rows == nil {
		var err error
		if rows, err = paneldb.GetAllDomains(d.MySQL); err != nil {
			return nil
		}
	}
	contexts := paneldb.UserContexts(d.MySQL)
	seenOwner, seen := map[string]bool{}, map[string]bool{}
	var versions []string
	for _, row := range rows {
		owner, _ := row["username"].(string)
		if owner == "" || seenOwner[owner] {
			continue
		}
		seenOwner[owner] = true
		context := contexts[owner]
		if context == "" {
			continue
		}
		list, _ := cachedAvailablePHPVersions(context)
		for _, v := range list {
			if !seen[v] {
				seen[v] = true
				versions = append(versions, v)
			}
		}
	}
	sort.Slice(versions, func(i, j int) bool { return phpVersionLess(versions[j], versions[i]) })
	return versions
}

// phpVersionLess compares "8.10" after "8.9"
func phpVersionLess(a, b string) bool {
	am, an, _ := strings.Cut(a, ".")
	bm, bn, _ := strings.Cut(b, ".")
	ai, _ := strconv.Atoi(am)
	bi, _ := strconv.Atoi(bm)
	if ai != bi {
		return ai < bi
	}
	ci, _ := strconv.Atoi(an)
	di, _ := strconv.Atoi(bn)
	return ci < di
}

func onOffOptions(on, off string) []webtemplates.BulkOption {
	return []webtemplates.BulkOption{{Value: "on", Label: on}, {Value: "off", Label: off}}
}

// domainsBulkBatch sends every selected domain to one opencli call so caddy only reloads once
func domainsBulkBatch(action, value string, items []string) ([]BulkResult, bool) {
	switch action {
	case "cloudflare":
		return cloudflareBulk(bulkOnOff(value, "enable", "disable"), items), true
	case "ratelimit":
		if value != "default" && value != "off" {
			return nil, false
		}
		return rateLimitApply(items, value, 0, 0), true
	case "waf":
		return wafDomainsBulk(bulkOnOff(value, "enable", "disable"), items)
	}
	return nil, false
}

// wafDomainsRun is swapped in tests
var wafDomainsRun = func(args ...string) string {
	out, _ := exec.Command("opencli", append([]string{"waf", "domain"}, args...)...).CombinedOutput()
	return string(out)
}

var wafDomainSetRe = regexp.MustCompile(`(?m)^SecRuleEngine \S+ is now set for domain (\S+)$`)

// wafDomainsBulk switches all of them with one Caddy reload, ok is false for an opencli that takes one domain at a time
func wafDomainsBulk(action string, items []string) ([]BulkResult, bool) {
	results := make([]BulkResult, len(items))
	var domains []string
	for i, d := range items {
		results[i].Item = d
		switch {
		case !isDomain(d):
			results[i].Message = "Invalid domain."
		case isOnionDomain(d):
			results[i].Message = "Not available for .onion domains."
		default:
			domains = append(domains, d)
		}
	}
	if len(domains) == 0 {
		return results, true
	}
	out := wafDomainsRun(append(slices.Clone(domains), action)...)
	if strings.Contains(out, "Invalid action for domain") {
		return nil, false
	}
	set := map[string]bool{}
	for _, m := range wafDomainSetRe.FindAllStringSubmatch(out, -1) {
		set[m[1]] = true
	}
	for i, d := range items {
		switch {
		case results[i].Message != "":
		case set[d]:
			results[i].OK, results[i].Message = true, "WAF "+action+"d."
		case strings.Contains(out, "nothing was changed"):
			results[i].Message = "Caddy did not accept the configuration, nothing was changed."
		default:
			results[i].Message = "Domain config not found."
		}
	}
	return results, true
}

// usersBulkParallel: opencli locks each account by itself, the IP change edits shared DNS files and the rest only starts something
func usersBulkParallel(action string) (int, func(string) string) {
	itself := func(user string) string { return user }
	switch action {
	case "suspend", "unsuspend", "password", "email", "plan", "twofa":
		return bulkWorkers(6), itself
	case "delete":
		return bulkWorkers(4), itself
	}
	return 1, nil
}

// domainsBulkParallel keeps domains of one account in order, they share its webserver and its files
func domainsBulkParallel(d *Domains) bulkParallel {
	return func(action string) (int, func(string) string) {
		switch action {
		case "php", "hsts", "suspend", "unsuspend", "delete":
			return bulkWorkers(6), domainOwnerGroup(d)
		}
		return 1, nil
	}
}

func ftpBulkParallel(d *Domains) bulkParallel {
	return func(string) (int, func(string) string) {
		owner := domainOwnerGroup(d)
		return bulkWorkers(4), func(user string) string { return owner(user[strings.LastIndex(user, "@")+1:]) }
	}
}

// domainOwnerGroup is the owner of a domain, unknown ones all go into one group
func domainOwnerGroup(d *Domains) func(string) string {
	owners := map[string]string{}
	rows, _ := paneldb.GetAllDomains(d.MySQL)
	for _, row := range rows {
		name, _ := row["domain_url"].(string)
		owner, _ := row["username"].(string)
		owners[strings.ToLower(name)] = owner
	}
	return func(domain string) string { return owners[strings.ToLower(domain)] }
}

// containersBulkParallel: starting goes in order, services can depend on each other
func containersBulkParallel(action string) (int, func(string) string) {
	if action == "stop" || action == "restart" {
		return bulkWorkers(4), func(service string) string { return service }
	}
	return 1, nil
}

func bulkOnOff(value, on, off string) string {
	if value == "on" {
		return on
	}
	return off
}

var bulkPHPVersionRE = regexp.MustCompile(`^\d+\.\d+$`)

func domainsBulkRoute(action, value, domain string) (*BulkCall, BulkResult) {
	if !isDomain(domain) {
		return BulkSkip("Invalid domain.")
	}
	toggle := func(feature string, form url.Values) (*BulkCall, BulkResult) {
		form.Set("domain_name", domain)
		return BulkDo(BulkCall{Method: http.MethodPost, Path: "/domains/" + feature + "/toggle", Form: form})
	}
	if isOnionDomain(domain) && (action == "hsts" || action == "waf" || action == "suspend") {
		return BulkSkip("Not available for .onion domains.")
	}
	switch action {
	case "php":
		if !bulkPHPVersionRE.MatchString(value) {
			return BulkSkip("Invalid PHP version.")
		}
		return BulkDo(BulkCall{Method: http.MethodPost, Path: "/php/" + domain, Form: url.Values{"version": {value}}})
	case "hsts":
		return toggle("hsts", url.Values{"hsts_action": {bulkOnOff(value, "On", "Off")}})
	case "waf":
		return toggle("waf", url.Values{"modsec_action": {bulkOnOff(value, "On", "Off")}})
	case "suspend":
		// the dialog sends its form, just a reason suspends the website
		form := url.Values{"template": {value}}
		if strings.Contains(value, "=") {
			f, err := url.ParseQuery(value)
			if err != nil {
				return BulkSkip("Invalid value.")
			}
			if _, err := onlyArg(f["services"]); err != nil {
				return BulkSkip("Error: " + err.Error() + ".")
			}
			form = url.Values{"template": {f.Get("template")}, "comment": {f.Get("comment")}, "services": f["services"], "services_shown": {"1"}}
		}
		if t := form.Get("template"); t != "" && t != "default" && !suspensionTemplateExists(t) {
			return BulkSkip("Unknown suspension reason.")
		}
		return toggle(action, form)
	case "unsuspend", "delete":
		return toggle(action, url.Values{})
	}
	return BulkSkip("Unknown bulk action.")
}

func ServicesBulkActions() []webtemplates.BulkAction {
	return []webtemplates.BulkAction{
		{Key: "start", Icon: "play", Label: "Start", Confirm: "Start the selected services?"},
		{Key: "stop", Icon: "square", Label: "Stop", Confirm: "Stop the selected services? Websites or features that depend on them stop working."},
		{Key: "restart", Icon: "rotate-cw", Label: "Restart", Confirm: "Restart the selected services?"},
	}
}

// servicesBulkRoute items are type:real_name, the same pair the row's own buttons post
func servicesBulkRoute(action, _, item string) (*BulkCall, BulkResult) {
	container, realName, ok := strings.Cut(item, ":")
	if !ok || realName == "" {
		return BulkSkip("Invalid service.")
	}
	form := url.Values{"real_name": {realName}, "container": {container}, "action": {action}}
	return BulkDo(BulkCall{Label: realName, Method: http.MethodPost, Path: "/services", Form: form})
}

func ProcessesBulkActions() []webtemplates.BulkAction {
	return []webtemplates.BulkAction{
		{Key: "kill", Icon: "octagon-x", Label: "Kill", Confirm: "Kill the selected processes?", Danger: true},
	}
}

func processesBulkRoute(_, _, pid string) (*BulkCall, BulkResult) {
	if n, err := strconv.Atoi(pid); err != nil || n <= 1 {
		return BulkSkip("Invalid PID.")
	}
	return BulkDo(BulkCall{Method: http.MethodPost, Path: "/server/processes/" + pid + "/kill"})
}

func AccountsBulkActions(kind string) []webtemplates.BulkAction {
	return []webtemplates.BulkAction{
		{Key: "suspend", Icon: "pause", Label: "Suspend", Confirm: "Suspend the selected " + kind + "? They can't log in until unsuspended."},
		{Key: "unsuspend", Icon: "play", Label: "Unsuspend", Confirm: "Unsuspend the selected " + kind + "?"},
		{Key: "delete", Icon: "trash", Label: "Delete", Confirm: "Permanently delete the selected " + kind + "? This cannot be undone.", Danger: true},
	}
}

// accountsBulkRoute posts the same action/username form as the row menus on /resellers and /administrators
func accountsBulkRoute(path string) BulkRoute {
	return func(action, _, username string) (*BulkCall, BulkResult) {
		if !adminUsernameRe.MatchString(username) {
			return BulkSkip("Invalid username.")
		}
		return BulkDo(BulkCall{Method: http.MethodPost, Path: path, Form: url.Values{"action": {action}, "username": {username}}})
	}
}

// cronNeverSchedule is Feb 31st, the same never-fires schedule System backups uses for disabled
const cronNeverSchedule = "59 23 31 2 *"

func CronsBulkActions() []webtemplates.BulkAction {
	return []webtemplates.BulkAction{
		{Key: "schedule", Icon: "clock", Label: "Change schedule", Confirm: "Set this schedule for the selected cron jobs:",
			Input: &webtemplates.BulkInput{Type: "text", Pattern: `[0-9*/,\-]+( [0-9*/,\-]+){4}`, Placeholder: "0 3 * * *", Hint: "minute hour day month weekday"}},
		{Key: "disable", Icon: "ban", Label: "Disable", Confirm: "Disable the selected cron jobs? Their schedule is set to Feb 31st (" + cronNeverSchedule + "), so they never run until you set a new one."},
		{Key: "log_on", Icon: "file-text", Label: "Logging on", Confirm: "Log each run of the selected cron jobs to /var/log/openpanel-cron.log?"},
		{Key: "log_off", Icon: "file-x", Label: "Logging off", Confirm: "Stop logging the runs of the selected cron jobs?"},
	}
}

// cronsBulkRoute items are line numbers in /etc/cron.d/openpanel, it posts the page's own form with only that job's fields
func cronsBulkRoute(jobs func() []CronJob) BulkRoute {
	return func(action, value, line string) (*BulkCall, BulkResult) {
		for _, j := range jobs() {
			if strconv.Itoa(j.LineNumber) != line {
				continue
			}
			// easy to catch with select all, and no user's cron job would run after it
			if isUserCronsJob(j.Command) && (action == "schedule" || action == "disable") {
				return BulkSkip("It runs the cron jobs of all users and has to stay on every minute.")
			}
			schedule, logging := j.Schedule, j.Log
			switch action {
			case "schedule":
				schedule = value
			case "disable":
				schedule = cronNeverSchedule
			case "log_on", "log_off":
				logging = action == "log_on"
			}
			form := url.Values{}
			for i, part := range strings.Fields(schedule) {
				form.Set(line+"_schedule_"+strconv.Itoa(i), part)
			}
			if logging {
				form.Set(line+"_logging", "on")
			}
			return BulkDo(BulkCall{Label: j.Command, Method: http.MethodPost, Path: "/server/crons", Form: form})
		}
		return BulkSkip("Cron job not found, reload the page.")
	}
}

func EmailAccountsBulkActions() []webtemplates.BulkAction {
	return []webtemplates.BulkAction{
		{Key: "password", Icon: "key-round", Label: "Change password", Confirm: "Set this password for the selected email accounts:",
			Input: &webtemplates.BulkInput{Type: "password", Placeholder: "New password"}},
		{Key: "quota", Icon: "hard-drive", Label: "Set quota", Confirm: "Set the mailbox quota for the selected email accounts:",
			Input: &webtemplates.BulkInput{Type: "text", Pattern: "[0-9]+[KMGT]", Placeholder: "2G", Hint: "a number with K, M, G or T, e.g. 512M or 2G"}},
		{Key: "quota_del", Icon: "infinity", Label: "Remove quota", Confirm: "Remove the mailbox quota limit from the selected email accounts?"},
		{Key: "restrict_send", Icon: "send-off", Label: "Restrict sending", Confirm: "Block the selected email accounts from sending email?"},
		{Key: "restrict_receive", Icon: "inbox-off", Label: "Restrict receiving", Confirm: "Block the selected email accounts from receiving email?"},
		{Key: "allow_send", Icon: "send", Label: "Allow sending", Confirm: "Remove the sending restriction from the selected email accounts?"},
		{Key: "allow_receive", Icon: "inbox", Label: "Allow receiving", Confirm: "Remove the receiving restriction from the selected email accounts?"},
		fixPermissionsBulkAction,
		{Key: "delete", Icon: "trash", Label: "Delete", Confirm: "Delete the selected email accounts?", Danger: true,
			Input: &webtemplates.BulkInput{Type: "checkbox", Default: "0", Placeholder: "Also permanently delete their stored emails"}},
	}
}

func FTPBulkActions() []webtemplates.BulkAction {
	return []webtemplates.BulkAction{
		{Key: "quota", Icon: "hard-drive", Label: "Set quota", Confirm: "Set the disk quota for the selected FTP accounts:",
			Input: &webtemplates.BulkInput{Type: "text", Pattern: "[0-9]+[MmGg]?", Placeholder: "500M", Hint: "a number of MB, or with M or G, e.g. 500M or 2G"}},
		{Key: "quota_remove", Icon: "infinity", Label: "Remove quota", Confirm: "Remove the disk quota from the selected FTP accounts?"},
	}
}

// ftpBulkRoute replays the quota form on /services/ftp
func ftpBulkRoute(action, value, user string) (*BulkCall, BulkResult) {
	switch action {
	case "quota":
		return BulkDo(BulkCall{Method: http.MethodPost, Path: "/services/ftp/quota", Form: url.Values{"user": {user}, "quota": {value}}})
	case "quota_remove":
		return BulkDo(BulkCall{Method: http.MethodPost, Path: "/services/ftp/quota", Form: url.Values{"user": {user}, "quota": {"unlimited"}}})
	}
	return BulkSkip("Unknown bulk action.")
}

// emailAccountsBulkRoute replays the JSON calls the row menu on /emails/accounts makes
func emailAccountsBulkRoute(action, value, email string) (*BulkCall, BulkResult) {
	if !strings.Contains(email, "@") || strings.ContainsAny(email, " /") {
		return BulkSkip("Invalid email address.")
	}
	call := func(path string, body map[string]any) (*BulkCall, BulkResult) {
		return BulkDo(BulkCall{Method: http.MethodPost, Path: path, JSON: body})
	}
	restrict := map[string][2]string{"restrict_send": {"add", "send"}, "restrict_receive": {"add", "receive"}, "allow_send": {"del", "send"}, "allow_receive": {"del", "receive"}}
	switch action {
	case "password":
		return call("/emails/api/update-password", map[string]any{"email": email, "password": value})
	case "quota":
		return call("/emails/api/quota-set", map[string]any{"email": email, "quota": value})
	case "quota_del":
		return call("/emails/api/quota-del", map[string]any{"email": email})
	case "restrict_send", "restrict_receive", "allow_send", "allow_receive":
		return call("/emails/api/restrict", map[string]any{"email": email, "action": restrict[action][0], "type": restrict[action][1]})
	case "delete":
		return call("/emails/api/delete", map[string]any{"emails": []string{email}, "delete_emails": value == "1"})
	}
	return BulkSkip("Unknown bulk action.")
}

// PlansBulkActions: Update picks one limit of the edit form and sets it on every selected plan
func PlansBulkActions(featureSets []string) []webtemplates.BulkAction {
	count := func(key, label string) webtemplates.BulkField {
		return webtemplates.BulkField{Key: key, Label: label, Input: webtemplates.BulkInput{Type: "number", Min: "0", Step: "1", Hint: "0 = unlimited"}}
	}
	amount := func(key, label, unit string) webtemplates.BulkField {
		return webtemplates.BulkField{Key: key, Label: label, Input: webtemplates.BulkInput{Type: "number", Min: "0", Step: "1", Placeholder: unit}}
	}
	fsOpts := make([]webtemplates.BulkOption, 0, len(featureSets))
	for _, f := range featureSets {
		fsOpts = append(fsOpts, webtemplates.BulkOption{Value: f, Label: f})
	}
	fields := []webtemplates.BulkField{
		amount("disk_limit", "Disk (GB)", "GB"),
		amount("inodes_limit", "Inodes", "inodes"),
		amount("cpu", "CPU (cores)", "cores"),
		amount("ram", "Memory (GB)", "GB"),
		amount("bandwidth", "Port speed (Mbit/s)", "Mbit/s"),
		count("domains_limit", "Domains"),
		count("websites_limit", "Websites"),
		count("db_limit", "Databases"),
		count("email_limit", "Email accounts"),
		{Key: "max_email_quota", Label: "Max email quota", Input: webtemplates.BulkInput{Type: "text", Pattern: "[0-9]+[KMGT]?", Placeholder: "1G", Hint: "a number with K, M, G or T, e.g. 1G"}},
		amount("max_hourly_email", "Max emails per hour", "emails"),
		count("ftp_limit", "FTP accounts"),
	}
	if len(fsOpts) > 0 {
		fields = append(fields, webtemplates.BulkField{Key: "feature_set", Label: "Feature set", Input: webtemplates.BulkInput{Type: "select", Options: fsOpts}})
	}
	return []webtemplates.BulkAction{
		{Key: "update", Icon: "pencil", Label: "Update", Confirm: "Set this limit on the selected plans, users on them get it too:", Input: &webtemplates.BulkInput{Fields: fields}},
		{Key: "delete", Icon: "trash", Label: "Delete", Confirm: "Delete the selected plans? Plans that still have users can't be deleted.", Danger: true},
	}
}

// plansBulkRoute items are plan names, Update posts the plan's whole edit form with the one field changed
func plansBulkRoute(plans func() []paneldb.RowMap) BulkRoute {
	return func(action, value, name string) (*BulkCall, BulkResult) {
		if name == "" || strings.ContainsAny(name, "/?#") {
			return BulkSkip("Invalid plan name.")
		}
		if action == "delete" {
			return BulkDo(BulkCall{Method: http.MethodPost, Path: "/plan/delete/" + url.PathEscape(name)})
		}
		field, val, _ := strings.Cut(value, "=")
		for _, p := range plans() {
			if p["name"] != name {
				continue
			}
			form := planEditForm(p)
			form.Set(field, val)
			return BulkDo(BulkCall{Label: name, Method: http.MethodPost, Path: "/plans/" + fmt.Sprint(p["id"]), Form: form})
		}
		return BulkSkip("Plan not found.")
	}
}

// planEditForm is what the Edit plan page would post for p unchanged
func planEditForm(p paneldb.RowMap) url.Values {
	str := func(k string) string {
		if p[k] == nil {
			return ""
		}
		return fmt.Sprint(p[k])
	}
	form := url.Values{}
	for _, k := range []string{"name", "description", "inodes_limit", "cpu", "bandwidth", "domains_limit", "websites_limit", "db_limit", "email_limit", "max_email_quota", "max_hourly_email", "ftp_limit", "feature_set", "upsell_plan_id", "upsell_url"} {
		form.Set(k, str(k))
	}
	form.Set("disk_limit", strings.TrimSuffix(str("disk_limit"), " GB"))
	form.Set("ram", strings.TrimSuffix(str("ram"), "g"))
	return form
}

func NotificationsBulkActions() []webtemplates.BulkAction {
	return []webtemplates.BulkAction{
		{Key: "mark_as_read", Icon: "check-check", Label: "Mark as read", Confirm: "Mark the selected notifications as read?", CountOnly: true},
		{Key: "delete", Icon: "trash", Label: "Delete", Confirm: "Delete the selected notifications?", Danger: true, CountOnly: true},
	}
}

// notificationsBulkRoute never runs, the batch takes both actions
func notificationsBulkRoute(string, string, string) (*BulkCall, BulkResult) {
	return BulkSkip("Unknown bulk action.")
}

// notificationIDPrefix marks a row key with the notification's id, line numbers move when a new notification comes in
const notificationIDPrefix = "id:"

// notificationsBulkBatch changes the log once, items are ids or for old entries without one the line number from the newest
func notificationsBulkBatch(logPath string) BulkBatch {
	return func(action, _ string, items []string) ([]BulkResult, bool) {
		return changeNotifications(logPath, action, items), true
	}
}

func changeNotifications(logPath, action string, items []string) []BulkResult {
	results := make([]BulkResult, len(items))
	unlock := lockNotifications(logPath)
	defer unlock()
	lines, err := readNotificationLines(logPath)
	byID := map[string]int{}
	for i, l := range lines {
		if id := parseNotification(l).ID; id != "" {
			byID[id] = i
		}
	}
	drop := map[int]bool{}
	for i, it := range items {
		results[i] = BulkResult{Item: it, Message: "Notification not found, reload the page."}
		idx, found := -1, false
		if id, ok := strings.CutPrefix(it, notificationIDPrefix); ok {
			idx, found = byID[id]
		} else if n, err := strconv.Atoi(it); err == nil && n >= 1 && n <= len(lines) {
			idx, found = len(lines)-n, true
		}
		if !found {
			continue
		}
		results[i].OK, results[i].Message = true, "Done."
		if action == "delete" {
			drop[idx] = true
		} else {
			lines[idx] = markNotificationLineRead(lines[idx])
		}
	}
	if err == nil {
		kept := lines[:0]
		for i, l := range lines {
			if !drop[i] {
				kept = append(kept, l)
			}
		}
		err = writeNotificationLines(logPath, kept)
	}
	if err != nil {
		for i := range results {
			results[i].OK, results[i].Message = false, "The notifications could not be saved."
		}
	}
	return results
}

func SystemBackupsBulkActions() []webtemplates.BulkAction {
	return []webtemplates.BulkAction{
		{Key: "delete", Icon: "trash", Label: "Delete", Confirm: "Permanently delete the selected backups? This cannot be undone.", Danger: true},
	}
}

func systemBackupsBulkRoute(_, _, name string) (*BulkCall, BulkResult) {
	if name == "" || name != filepath.Base(name) {
		return BulkSkip("Invalid backup name.")
	}
	return BulkDo(BulkCall{Method: http.MethodPost, Path: "/backups/system/delete/" + url.PathEscape(name)})
}

func WAFRulesBulkActions() []webtemplates.BulkAction {
	return []webtemplates.BulkAction{
		{Key: "on", Icon: "shield-check", Label: "Enable", Confirm: "Enable the selected rule sets? Restart Caddy afterwards to apply."},
		{Key: "off", Icon: "shield-off", Label: "Disable", Confirm: "Disable the selected rule sets? Restart Caddy afterwards to apply."},
	}
}

func wafRulesBulkRoute(action, _, name string) (*BulkCall, BulkResult) {
	return BulkDo(BulkCall{Method: http.MethodPost, Path: "/security/waf/rules", Form: url.Values{"rule_name": {name}, "action": {action}}})
}

func LocalesBulkActions() []webtemplates.BulkAction {
	return []webtemplates.BulkAction{
		{Key: "locale", Icon: "download", Label: "Install", Confirm: "Install the selected locales?"},
		{Key: "update", Icon: "refresh-cw", Label: "Update", Confirm: "Update the selected locales to the latest translations?"},
		{Key: "delete", Icon: "trash", Label: "Delete", Confirm: "Delete the selected locales? Users who picked them fall back to the default locale.", Danger: true},
	}
}

// localesBulkRoute posts the same field the row's own install/update/delete buttons do, the action key is that field's name
func localesBulkRoute(action, _, locale string) (*BulkCall, BulkResult) {
	return BulkDo(BulkCall{Method: http.MethodPost, Path: "/settings/locales", Form: url.Values{action: {locale}}})
}

// localesBulkBatch installs or updates the whole selection with one opencli call, anything unusual goes one by one so each row gets its own reason
func localesBulkBatch(action, _ string, items []string) ([]BulkResult, bool) {
	if (action != "locale" && action != "update") || len(items) < 2 {
		return nil, false
	}
	results := make([]BulkResult, len(items))
	for i, locale := range items {
		if !localeFormatRe.MatchString(locale) {
			return nil, false
		}
		if _, err := os.Stat(localePoPath(locale)); action == "update" && err != nil {
			return nil, false
		}
		results[i] = BulkResult{Item: locale, OK: true, Message: "Done."}
	}
	if localesInstallAllRun(items) != nil {
		return nil, false
	}
	localesFlushCacheRun()
	return results, true
}

func UserContainersBulkActions() []webtemplates.BulkAction {
	return []webtemplates.BulkAction{
		{Key: "start", Icon: "play", Label: "Start", Confirm: "Start the selected services?"},
		{Key: "stop", Icon: "square", Label: "Stop", Confirm: "Stop the selected services?"},
		{Key: "restart", Icon: "rotate-cw", Label: "Restart", Confirm: "Restart the selected services?"},
		{Key: "cpu", Icon: "cpu", Label: "Edit CPU", Confirm: "Set the CPU limit for the selected services:",
			Input: &webtemplates.BulkInput{Type: "number", Min: "0", Step: ".01", Placeholder: "cores", Hint: "0 = unlimited"}},
		{Key: "ram", Icon: "memory-stick", Label: "Edit RAM", Confirm: "Set the memory limit (GB) for the selected services:",
			Input: &webtemplates.BulkInput{Type: "number", Min: "0", Step: ".01", Placeholder: "GB", Hint: "0 = unlimited"}},
		{Key: "pids", Icon: "list", Label: "Edit PIDs", Confirm: "Set the max processes for the selected services:",
			Input: &webtemplates.BulkInput{Type: "number", Min: "0", Step: "1", Placeholder: "PIDs", Hint: "0 = unlimited"}},
	}
}

// userContainersBulkRoute replays the per-service forms on /users/<name>, items are compose service names
func userContainersBulkRoute(username string) BulkRoute {
	return func(action, value, service string) (*BulkCall, BulkResult) {
		if service == "" || strings.ContainsAny(service, "/?#") {
			return BulkSkip("Invalid service.")
		}
		call := BulkCall{Method: http.MethodPost, Path: "/containers/" + url.PathEscape(username) + "/" + action + "/" + url.PathEscape(service)}
		switch action {
		case "cpu", "ram", "pids":
			if f, err := strconv.ParseFloat(value, 64); err != nil || f < 0 {
				return BulkSkip("Limit must be 0 or a positive number.")
			}
			call.Form = url.Values{"value": {value}}
		}
		return BulkDo(call)
	}
}
