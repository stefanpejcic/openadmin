package handlers

import (
	"database/sql"
	"fmt"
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
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/admindb"
	"openadmin/internal/auth"
	"openadmin/internal/license"
	"openadmin/internal/paneldb"
	"openadmin/internal/webtemplates"
)

// Plans bundles the /plans handlers.
type Plans struct {
	MySQL          *sql.DB
	Sessions       *auth.Manager
	LicenseChecker *license.Checker // nil on Community
}

// mayAccessPlan lets admins and users do anything, resellers see only allowed_plans and change one only if they made it and every account on it is theirs since edit and delete hit all of them
func mayAccessPlan(db *sql.DB, user *admindb.User, planID string, modify bool) bool {
	if user == nil {
		return false
	}
	if user.Role != "reseller" {
		return true
	}
	id, err := strconv.Atoi(strings.TrimSpace(planID))
	if err != nil {
		return false
	}
	allowed, ok := paneldb.AllowedPlansForReseller(user.Username)
	if !ok || !slices.Contains(allowed, id) {
		return false
	}
	if !modify {
		return true
	}
	if !slices.Contains(paneldb.OwnPlansForReseller(user.Username), id) {
		return false
	}
	foreign, err := paneldb.PlanHasUsersNotOwnedBy(db, strconv.Itoa(id), user.Username)
	return err == nil && !foreign
}

// an active Enterprise license is needed to set a plan's upsell target
func (p *Plans) hasEnterpriseAccess() bool {
	return p.LicenseChecker != nil && p.LicenseChecker.Valid()
}

var featureSetsDir = "/etc/openpanel/openpanel/features/"

func fetchFeatureSets(currentUser *admindb.User) []string {
	dir := featureSetsDir
	if currentUser.Role == "reseller" {
		dir = "/etc/openpanel/openpanel/features/" + currentUser.Username + "/"
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var sets []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".txt") {
			sets = append(sets, strings.TrimSuffix(e.Name(), ".txt"))
		}
	}
	return sets
}

type plansListPageData struct {
	webtemplates.Chrome
	Plans         []paneldb.RowMap
	FeatureSets   map[string]bool // sets this login can open in the Feature manager
	MySQLIsDown   bool
	SortCol       string
	SortDirection string
	HasEnterprise bool
	CSRFToken     string
	Flashes       []auth.Flash
}

// ServeList handles GET /plans.
func (p *Plans) ServeList(w http.ResponseWriter, r *http.Request) {
	currentUser := auth.CurrentUser(r)

	var allowed []int
	if currentUser.Role == "reseller" {
		ids, ok := paneldb.AllowedPlansForReseller(currentUser.Username)
		if !ok {
			p.renderList(w, r, nil, false)
			return
		}
		allowed = ids
	}

	plans, err := paneldb.GetAllPlansAndUserCount(p.MySQL, allowed)
	mysqlIsDown := err != nil
	if mysqlIsDown {
		plans = nil
	}

	if sortCol := r.URL.Query().Get("sort"); sortCol != "" {
		desc := strings.EqualFold(r.URL.Query().Get("direction"), "desc")
		sortRowMaps(plans, sortCol, desc)
	}

	if currentUser.Role == "reseller" {
		own := paneldb.OwnPlansForReseller(currentUser.Username)
		for _, plan := range plans {
			plan["read_only"] = !slices.ContainsFunc(own, func(id int) bool { return sqlIDMatches(plan["id"], strconv.Itoa(id)) })
		}
	}
	p.renderList(w, r, plans, mysqlIsDown)
}

func (p *Plans) renderList(w http.ResponseWriter, r *http.Request, plans []paneldb.RowMap, mysqlIsDown bool) {
	annotateUpsellPlanNames(plans)
	if r.URL.Query().Get("output") == "json" {
		writeJSON(w, map[string]interface{}{"plans": plans})
		return
	}
	chrome := buildChrome(r, "Plans")
	sets := fetchFeatureSets(auth.CurrentUser(r))
	chrome.BulkActions = PlansBulkActions(sets)
	openable := make(map[string]bool, len(sets))
	for _, s := range sets {
		openable[s] = true
	}
	renderGzip(w, r, "plans.html", plansListPageData{
		FeatureSets:   openable,
		Chrome:        chrome,
		Plans:         plans,
		MySQLIsDown:   mysqlIsDown,
		SortCol:       r.URL.Query().Get("sort"),
		SortDirection: r.URL.Query().Get("direction"),
		HasEnterprise: p.hasEnterpriseAccess(),
		CSRFToken:     csrf.Token(r),
		Flashes:       auth.PopFlashes(w, r, p.Sessions),
	})
}

// sets upsell_plan_name from upsell_plan_id within the same result
func annotateUpsellPlanNames(plans []paneldb.RowMap) {
	names := make(map[string]interface{}, len(plans))
	for _, plan := range plans {
		id := fmt.Sprintf("%v", plan["id"])
		names[id] = plan["name"]
	}
	for _, plan := range plans {
		upsellID := plan["upsell_plan_id"]
		if upsellID == nil {
			continue
		}
		id := fmt.Sprintf("%v", upsellID)
		plan["upsell_plan_name"] = names[id]
	}
}

func sortRowMaps(rows []paneldb.RowMap, col string, desc bool) {
	sort.SliceStable(rows, func(i, j int) bool {
		vi, vj := rows[i][col], rows[j][col]
		if vi == nil {
			return !desc // nils first ascending, last descending
		}
		if vj == nil {
			return desc
		}
		less := compareAny(vi, vj)
		if desc {
			return !less && vi != vj
		}
		return less
	})
}

func compareAny(a, b interface{}) bool {
	switch av := a.(type) {
	case int64:
		if bv, ok := b.(int64); ok {
			return av < bv
		}
	case string:
		if bv, ok := b.(string); ok {
			return av < bv
		}
	case float64:
		if bv, ok := b.(float64); ok {
			return av < bv
		}
	case time.Time:
		if bv, ok := b.(time.Time); ok {
			return av.Before(bv)
		}
	}
	return false
}

// plans the user may see for the Upsell dropdown, minus excludeID since a plan can't upsell to itself
func upsellCandidatePlans(db *sql.DB, currentUser *admindb.User, excludeID string) []paneldb.RowMap {
	if db == nil {
		return nil
	}
	var allowed []int
	if currentUser.Role == "reseller" {
		ids, ok := paneldb.AllowedPlansForReseller(currentUser.Username)
		if !ok {
			return nil
		}
		allowed = ids
	}
	plans, err := paneldb.GetAllPlans(db, allowed)
	if err != nil {
		return nil
	}
	if excludeID == "" {
		return plans
	}
	filtered := plans[:0]
	for _, plan := range plans {
		if sqlIDMatches(plan["id"], excludeID) {
			continue
		}
		filtered = append(filtered, plan)
	}
	return filtered
}

// sqlIDMatches compares a driver id, int64 or []byte, with a string id from a form
func sqlIDMatches(rowID interface{}, id string) bool {
	switch v := rowID.(type) {
	case int64:
		return strconv.FormatInt(v, 10) == id
	case []byte:
		return string(v) == id
	case string:
		return v == id
	default:
		return false
	}
}

// ServeNewForm handles GET /plans/new.
func (p *Plans) ServeNewForm(w http.ResponseWriter, r *http.Request) {
	p.renderNew(w, r, map[string]string{"feature_set": "default", "max_email_quota_unit": "G"}, auth.PopFlashes(w, r, p.Sessions))
}

func (p *Plans) renderNew(w http.ResponseWriter, r *http.Request, values map[string]string, flashes []auth.Flash) {
	data := p.planForm(r, "New plan", "", values)
	data.Flashes = flashes
	data.CopyFrom = map[string]map[string]string{}
	user := auth.CurrentUser(r)
	own := paneldb.OwnPlansForReseller(user.Username)
	for _, plan := range data.OtherPlans {
		// a reseller copies only plans they made, not the ones the admin gave them
		if user.Role == "reseller" && !slices.ContainsFunc(own, func(id int) bool { return sqlIDMatches(plan["id"], strconv.Itoa(id)) }) {
			continue
		}
		data.CopyPlans = append(data.CopyPlans, plan)
		copied := planValues(plan)
		for _, k := range []string{"name", "description", "upsell_plan_id", "upsell_url"} {
			delete(copied, k)
		}
		data.CopyFrom[fmt.Sprint(plan["id"])] = copied
	}
	webtemplates.Render(w, "plan_new.html", data)
}

// HandleCreate handles POST /plans/new.
func (p *Plans) HandleCreate(w http.ResponseWriter, r *http.Request) {
	currentUser := auth.CurrentUser(r)

	fields := []string{"name", "description", "email_limit", "max_email_quota", "max_hourly_email",
		"ftp_limit", "domains_limit", "websites_limit", "disk_limit", "inodes_limit", "db_limit",
		"cpu", "ram", "bandwidth", "feature_set"}
	openCLIKeys := map[string]string{
		"email_limit": "emails", "ftp_limit": "ftp", "domains_limit": "domains",
		"websites_limit": "websites", "disk_limit": "disk", "inodes_limit": "inodes", "db_limit": "databases",
	}

	args := []string{"opencli", "plan-create"}
	for _, f := range fields {
		key := f
		if mapped, ok := openCLIKeys[f]; ok {
			key = mapped
		}
		value := r.FormValue(f)
		if f == "max_email_quota" {
			value = quotaFromForm(r)
		}
		args = append(args, key+"="+value)
	}
	if currentUser.Role == "reseller" {
		args = append(args, "reseller="+currentUser.Username)
	}

	success, output := runOpenCLI("Error creating plan.", args...)
	if success {
		if p.hasEnterpriseAccess() {
			if planID, err := paneldb.GetPlanIDByName(p.MySQL, r.FormValue("name")); err == nil {
				_ = paneldb.SetPlanUpsell(p.MySQL, planID, r.FormValue("upsell_plan_id"), r.FormValue("upsell_url"))
			}
		}
		if output == "" {
			output = "Plan created successfully."
		}
		auth.AddFlash(w, r, p.Sessions, output, "success")
		http.Redirect(w, r, "/plans", http.StatusSeeOther)
		return
	}
	// back to the form with everything that was typed in
	w.WriteHeader(http.StatusUnprocessableEntity)
	p.renderNew(w, r, planValuesFromForm(r), []auth.Flash{{Category: "error", Message: output}})
}

// HandleDelete handles POST /plan/delete/{plan_name}.
func (p *Plans) HandleDelete(w http.ResponseWriter, r *http.Request) {
	planName := r.PathValue("plan_name")
	if currentUser := auth.CurrentUser(r); currentUser == nil || currentUser.Role == "reseller" {
		planID, err := paneldb.GetPlanIDByName(p.MySQL, planName)
		if err != nil || !mayAccessPlan(p.MySQL, currentUser, planID, true) {
			auth.AddFlash(w, r, p.Sessions, "You can't delete plan "+planName+", you can only delete plans you created, and only while no other owner's accounts use them.", "error")
			http.Redirect(w, r, "/plans", http.StatusSeeOther)
			return
		}
	}
	success, _ := runOpenCLI("", "opencli", "plan-delete", planName, "--json")
	if success {
		auth.AddFlash(w, r, p.Sessions, "Plan deleted successfully.", "success")
	} else {
		auth.AddFlash(w, r, p.Sessions, "Error deleting plan: "+planName, "error")
	}
	http.Redirect(w, r, "/plans", http.StatusSeeOther)
}

// ServeEdit handles GET/POST /plans/{plan_id}.
func (p *Plans) ServeEdit(w http.ResponseWriter, r *http.Request) {
	planID := r.PathValue("plan_id")

	currentUser := auth.CurrentUser(r)
	if !mayAccessPlan(p.MySQL, currentUser, planID, false) {
		if r.URL.Query().Get("output") == "json" {
			writeJSONError(w, http.StatusNotFound, "Plan not found")
			return
		}
		auth.AddFlash(w, r, p.Sessions, "Plan not found.", "error")
		http.Redirect(w, r, "/plans", http.StatusSeeOther)
		return
	}

	if r.Method == http.MethodPost {
		if !mayAccessPlan(p.MySQL, currentUser, planID, true) {
			auth.AddFlash(w, r, p.Sessions, "You can't edit this plan, you can only edit plans you created, and only while no other owner's accounts use them.", "error")
			http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
			return
		}
		p.handleEditPost(w, r, planID)
		return
	}

	plan, err := paneldb.GetPlanByID(p.MySQL, planID)
	if err != nil {
		plan = paneldb.RowMap{}
	}

	if r.URL.Query().Get("output") == "json" {
		writeJSON(w, map[string]interface{}{"plan": plan})
		return
	}

	p.renderEdit(w, r, planID, plan, nil, auth.PopFlashes(w, r, p.Sessions))
}

// renderEdit shows the saved plan, or what was typed over it when a save failed
func (p *Plans) renderEdit(w http.ResponseWriter, r *http.Request, planID string, plan paneldb.RowMap, typed map[string]string, flashes []auth.Flash) {
	saved := planValues(plan)
	values := saved
	if typed != nil {
		values = typed
	}
	data := p.planForm(r, "Edit plan", planID, values)
	data.Saved, data.Unsaved, data.Flashes = saved, typed != nil, flashes
	data.UserCount, _ = paneldb.PlanUserCount(p.MySQL, planID)
	// a reseller can open a plan with accounts of others on it, those names aren't theirs to see
	if data.UserCount > 0 && data.UserCount <= maxPlanUsersListed && mayAccessPlan(p.MySQL, auth.CurrentUser(r), planID, true) {
		names, _ := paneldb.PlanUsernames(p.MySQL, planID, maxPlanUsersListed)
		for _, name := range names {
			data.Usernames = append(data.Usernames, stripSuspendedPrefix(name))
		}
	}
	webtemplates.Render(w, "plan_edit.html", data)
}

func (p *Plans) handleEditPost(w http.ResponseWriter, r *http.Request, planID string) {
	numericOrDefault := func(field, fallback string) string {
		if v := r.FormValue(field); v != "" {
			return v
		}
		return fallback
	}

	args := []string{
		"opencli", "plan-edit",
		"id=" + planID,
		"name=" + r.FormValue("name"),
		"description=" + r.FormValue("description"),
		"emails=" + numericOrDefault("email_limit", "0"),
		"max_email_quota=" + quotaFromForm(r),
		"max_hourly_email=" + numericOrDefault("max_hourly_email", "0"),
		"ftp=" + numericOrDefault("ftp_limit", "0"),
		"domains=" + numericOrDefault("domains_limit", "0"),
		"websites=" + numericOrDefault("websites_limit", "0"),
		"disk=" + numericOrDefault("disk_limit", "0"),
		"inodes=" + numericOrDefault("inodes_limit", "0"),
		"databases=" + numericOrDefault("db_limit", "0"),
		"cpu=" + numericOrDefault("cpu", "1"),
		"ram=" + numericOrDefault("ram", "1"),
		"bandwidth=" + numericOrDefault("bandwidth", "100"),
		"feature_set=" + numericOrDefault("feature_set", "default"),
	}
	// the page asks this when a limit changes on a plan that has users
	if r.FormValue("apply_existing") == "0" {
		args = append(args, "--no-apply")
	}

	success, output := runOpenCLI("", args...)
	if success {
		if p.hasEnterpriseAccess() {
			_ = paneldb.SetPlanUpsell(p.MySQL, planID, r.FormValue("upsell_plan_id"), r.FormValue("upsell_url"))
		}
		dropOpenpanelFeaturesCache()
		auth.AddFlash(w, r, p.Sessions, output, "success")
		http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
		return
	}
	plan, err := paneldb.GetPlanByID(p.MySQL, planID)
	if err != nil {
		auth.AddFlash(w, r, p.Sessions, output, "error")
		http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
		return
	}
	w.WriteHeader(http.StatusUnprocessableEntity)
	p.renderEdit(w, r, planID, plan, planValuesFromForm(r), []auth.Flash{{Category: "error", Message: output}})
}

// planApplyLogRe is the only name opencli plan-edit gives its log, /tmp holds plenty of other root files
var planApplyLogRe = regexp.MustCompile(`^opencli_plan_apply_[0-9]{8}_[0-9]{6}\.log$`)

// ServeApplyLog handles GET /plan/apply/{filename}, admins only, the log lists every account on the plan
func (p *Plans) ServeApplyLog(w http.ResponseWriter, r *http.Request) {
	if denyReseller(w, r) {
		return
	}
	filename := r.PathValue("filename")
	if !planApplyLogRe.MatchString(filename) {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}
	http.ServeFile(w, r, filepath.Join(os.TempDir(), filename))
}

// IsPrivate doesn't cover loopback and link-local so check those too
func isPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	return !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast()
}

// swapped in tests so hostname -I never runs
var planIPAddressesRun = func() (string, error) {
	out, err := exec.Command("hostname", "-I").Output()
	return string(out), err
}

// everyone but resellers is allowed, a reseller must own the account
func (p *Plans) ServeIPAddresses(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	currentUser := auth.CurrentUser(r)
	if currentUser == nil || !paneldb.CheckIfOwnerForUser(p.MySQL, username, currentUser.Username, currentUser.Role) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	out, err := planIPAddressesRun()
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}

	writeJSON(w, map[string]interface{}{"ip_addresses": publicIPsIn(out)})
}

func publicIPsIn(out string) []string {
	publicIPs := []string{}
	for _, ip := range strings.Fields(out) {
		if parsed := net.ParseIP(ip); parsed != nil && isPublicIP(parsed) {
			publicIPs = append(publicIPs, ip)
		}
	}
	return publicIPs
}

// serverPublicIPs is nil when hostname -I fails
func serverPublicIPs() []string {
	out, err := planIPAddressesRun()
	if err != nil {
		return nil
	}
	return publicIPsIn(out)
}
