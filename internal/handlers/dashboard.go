package handlers

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"openadmin/internal/admindb"
	"openadmin/internal/auth"
	"openadmin/internal/config"
	"openadmin/internal/extdata"
	"openadmin/internal/paneldb"
	"openadmin/internal/webtemplates"
)

// Dashboard bundles the dashboard handlers and their dependencies.
type Dashboard struct {
	MySQL    *sql.DB
	Sessions *auth.Manager
	AdminDB  *admindb.DB
}

type dashboardAdminData struct {
	ForceDomain       string
	UserCount         int
	PlanCount         int
	SiteCount         int
	DomainCount       int
	RunningContainers int
	MailCount         int
}

type dashboardResellerData struct {
	Username        string
	LastIP          string
	LastLogin       string
	MaxAccounts     string
	CurrentAccounts string
	AccountsPercent string
	AccountsMeter   string `json:"-"`
	CurrentDiskGB   string
	MaxDiskGB       string
	DiskPercent     string
	DiskMeter       string `json:"-"`
	AllowedPlans    []string
}

// dashboardPageData is chrome plus every field the admin or reseller branch uses, the other half stays zero
type dashboardPageData struct {
	webtemplates.Chrome
	dashboardAdminData
	dashboardResellerData
	Flashes []auth.Flash
	// nil when the summary module is off or no account has a saved summary yet
	Summary *serverSummary
	// resource peaks, alerts and mail on the summary's day, one per server on a cluster master, admins only
	SummaryDays []summaryServerDay
	// slowest websites by that day's PageSpeed checks, every server on a master
	Slowest []summarySpeed
	// the saved day when it had no account summaries, the day picker still needs it
	StoredDate string
	// what the web firewall blocked that day, every server on a master
	WAF *summaryWAF
	// requests per hour that day, every server on a master, admins only
	Traffic *summaryTrafficView
	// top of the last 24 hours on the dashboard, admins only
	BusiestDomains []busyDomain
	// Urgent takes the place of the message under Welcome, nil when nothing is wrong
	Urgent *urgentProblem
	// day picker: the shown day, previous/next and the days that have a summary
	Nav *summaryNav
	// the admin's saved widget order, sizes, collapsed widgets and header buttons, "null" when never changed
	Layout template.JS
	// set when sentinel stopped writing usage snapshots, the usage widget would otherwise show old data as the last hour
	UsageStale *usageStaleNote
	// an outdated OS can point to moving the server, not on a cluster master or with more than 10 accounts
	OSMoveHint bool
	// sharing usage totals is on and no administrator has answered the notice yet
	UsageNotice *usageNotice
	// Enterprise is offered on the Community edition after a week of uptime, until an administrator closes it
	UpgradeNotice bool
}

// onboardingPageData is the 3-step wizard shown after login until it's dismissed
type onboardingPageData struct {
	webtemplates.Chrome
	Flashes []auth.Flash
	// where Skip and the final dismiss go when onboarding came from a deep-link login, empty means /dashboard
	Next string

	OnboardingServices []onboardingServiceItem
	ConfigSteps        []quickStartStep
	UserPlanSteps      []quickStartStep
}

// blocksToGB turns 1024-byte blocks into GiB with 2 decimals, N/A if it's not a number
func blocksToGB(blocks interface{}) string {
	var f float64
	switch v := blocks.(type) {
	case float64:
		f = v
	case string:
		parsed, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return "N/A"
		}
		f = parsed
	default:
		return "N/A"
	}
	gb := (f * 1024) / (1024 * 1024 * 1024)
	return strconv.FormatFloat(gb, 'f', 2, 64)
}

// meterFillClass colors a usage meter, blue below 70%, yellow from 70%, red from 90%
func meterFillClass(pct string) string {
	p, _ := strconv.ParseFloat(pct, 64)
	switch {
	case p >= 90:
		return "bg-red-500"
	case p >= 70:
		return "bg-yellow-500"
	default:
		return "bg-blue-500"
	}
}

// dashboardPercent is current/max*100 with 1 decimal, 0 if either is zero or not a number like unlimited
func dashboardPercent(current, max string) string {
	c, cerr := strconv.ParseFloat(current, 64)
	m, merr := strconv.ParseFloat(max, 64)
	if cerr != nil || merr != nil || c == 0 || m == 0 {
		return "0"
	}
	pct := math.Round((c/m)*100*10) / 10
	return strconv.FormatFloat(pct, 'f', -1, 64)
}

// admin summary for admin and user roles, the reseller scoped one for resellers
func (d *Dashboard) ServeDashboard(w http.ResponseWriter, r *http.Request) {
	user := auth.CurrentUser(r)
	wantJSON := r.URL.Query().Get("output") == "json"

	if user.Role == "reseller" {
		d.serveResellerDashboard(w, r, user, wantJSON)
		return
	}
	d.serveAdminDashboard(w, r, wantJSON)
}

func (d *Dashboard) serveAdminDashboard(w http.ResponseWriter, r *http.Request, wantJSON bool) {
	forceDomain := config.Openpanel().Get("DEFAULT", "force_domain", "")

	// podman can take a few seconds, so it runs alongside the database counts
	containers := make(chan int, 1)
	go func() { containers <- containerCountCache.get(localContainerCount) }()

	counts, err := paneldb.GetCounts(d.MySQL)
	if err != nil {
		d.serveAdminDashboardError(w, r, wantJSON)
		return
	}
	isMaster := ClusterManager != nil && ClusterManager.IsMaster()
	osMoveHint := !isMaster && counts.UserCount <= 10
	data := dashboardAdminData{
		ForceDomain:       forceDomain,
		UserCount:         counts.UserCount,
		PlanCount:         counts.PlanCount,
		SiteCount:         counts.SiteCount,
		DomainCount:       counts.DomainCount,
		RunningContainers: <-containers,
		MailCount:         emailCount(),
	}
	if isMaster {
		other := clusterCountsCache.get(otherMembersCounts)
		data.UserCount += other.UserCount
		data.PlanCount += other.PlanCount
		data.SiteCount += other.SiteCount
		data.DomainCount += other.DomainCount
		data.RunningContainers += other.RunningContainers
		data.MailCount += other.MailCount
	}

	if wantJSON {
		writeJSON(w, data)
		return
	}
	chrome := buildChrome(r, "Dashboard")
	webtemplates.Render(w, "dashboard.html", dashboardPageData{
		Chrome:             chrome,
		dashboardAdminData: data,
		Flashes:            auth.PopFlashes(w, r, d.Sessions),
		Layout:             d.layout(r),
		UsageStale:         resourceUsageStale(time.Now()),
		OSMoveHint:         osMoveHint,
		Urgent:             urgentNotification(time.Now()),
		BusiestDomains:     busiestDomains(d.MySQL, 5, time.Now()),
		UsageNotice:        usageNoticeFor(!chrome.IsReseller && !chrome.TourShow),
		// TODO: upgrade nag, not used yet, uncomment this and POST /dashboard/upgrade-dismiss in main.go to offer Enterprise on Community
		// UpgradeNotice: !chrome.IsReseller && !chrome.TourShow && showUpgradeNotice(),
	})
}

// pageSummary is the daily summary this admin or reseller sees
func (d *Dashboard) pageSummary(r *http.Request) *serverSummary {
	u := auth.CurrentUser(r)
	if u != nil && u.Role == "reseller" {
		return d.summary(u.Username)
	}
	return d.adminSummary(r)
}

// ServeSummary handles GET /dashboard/summary, the daily summary on a tab of its own
func (d *Dashboard) ServeSummary(w http.ResponseWriter, r *http.Request) {
	picked := r.URL.Query().Get("date")
	if !summaryDayRe.MatchString(picked) {
		picked = ""
	}
	u := auth.CurrentUser(r)
	data := dashboardPageData{
		Chrome:  buildChrome(r, "Daily summary"),
		Flashes: auth.PopFlashes(w, r, d.Sessions),
	}
	reseller := u != nil && u.Role == "reseller"
	var dates []string
	if !reseller {
		// admins get the file openadmin daily-summary saved, nothing is worked out on open
		if summaryEnabled() && u != nil {
			if st := loadStoredDailySummary(picked, u.ID); st != nil {
				data.Summary, data.SummaryDays, data.Slowest, data.WAF = st.Summary, st.Days, st.Slowest, st.WAF
				data.Traffic = combinedTraffic(st.Days, st.Date, time.Now())
				if data.Summary == nil {
					data.StoredDate = st.Date
				}
			}
		}
		dates = storedDailySummaryDates()
	} else {
		if picked == "" {
			data.Summary = d.pageSummary(r)
		} else {
			data.Summary = d.pageSummaryDay(r, picked)
		}
		if users, err := paneldb.ListUsernames(d.MySQL, u.Username); err == nil {
			dates = summaryDates(users)
		}
	}
	// opening it clears the tab's mark until a newer day's summary comes in
	if picked == "" && u != nil && data.Summary != nil && d.AdminDB != nil {
		_ = d.AdminDB.SetPref(u.ID, summarySeenPref, data.Summary.Date)
	}
	if summaryEnabled() {
		shown := data.StoredDate
		if data.Summary != nil {
			shown = data.Summary.Date
		}
		data.Nav = buildSummaryNav(dates, shown, picked)
		// the day picker sits at the right of the tab bar
		if data.Nav != nil {
			if picker, err := webtemplates.RenderToString("summary_day_picker", data.Nav); err == nil {
				data.TabExtra = template.HTML(picker)
			}
		}
	}
	webtemplates.Render(w, "dashboard_summary.html", data)
}

const summarySeenPref = "summary_seen"

// SummaryNeedsAttention puts the orange dot on the Daily summary tab
func (d *Dashboard) SummaryNeedsAttention(r *http.Request) bool {
	if !summaryEnabled() {
		return false
	}
	s := d.pageSummary(r)
	if s == nil || s.AttentionTotal == 0 {
		return false
	}
	if u := auth.CurrentUser(r); u != nil && d.AdminDB != nil {
		if seen, _ := d.AdminDB.Pref(u.ID, summarySeenPref); seen == s.Date {
			return false
		}
	}
	return true
}

const layoutPref = "dashboard_layout"

// layout is the saved dashboard layout, it was checked to be a json object when saved
func (d *Dashboard) layout(r *http.Request) template.JS {
	u := auth.CurrentUser(r)
	if u == nil {
		return "null"
	}
	return template.JS(DashboardLayoutJSON(d.AdminDB, u.ID))
}

// DashboardLayoutJSON is an admin's saved layout, a cluster master also puts it into the dashboards of its other servers
func DashboardLayoutJSON(db *admindb.DB, userID int64) string {
	if db == nil {
		return "null"
	}
	v, err := db.Pref(userID, layoutPref)
	if err != nil || v == "" {
		return "null"
	}
	return v
}

// HandleLayout handles POST /dashboard/layout, an empty object resets to the default layout
func (d *Dashboard) HandleLayout(w http.ResponseWriter, r *http.Request) {
	u := auth.CurrentUser(r)
	if u == nil || d.AdminDB == nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var layout map[string]any
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&layout); err != nil {
		http.Error(w, "bad layout", http.StatusBadRequest)
		return
	}
	value := ""
	if len(layout) > 0 {
		// stored re-encoded so only clean json ever reaches the page
		raw, err := json.Marshal(layout)
		if err != nil {
			http.Error(w, "bad layout", http.StatusBadRequest)
			return
		}
		value = string(raw)
	}
	if err := d.AdminDB.SetPref(u.ID, layoutPref, value); err != nil {
		http.Error(w, "could not save the layout", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

var clusterCountsCache = &ttlCache[dashboardAdminData]{ttl: 30 * time.Second}

// otherMembersCounts is what the other servers add to a master's dashboard numbers
func otherMembersCounts() dashboardAdminData {
	var total dashboardAdminData
	ClusterManager.CallAll("dash_counts", func(_, _ string, raw json.RawMessage) {
		var c dashboardAdminData
		if json.Unmarshal(raw, &c) != nil {
			return
		}
		total.UserCount += c.UserCount
		total.PlanCount += c.PlanCount
		total.SiteCount += c.SiteCount
		total.DomainCount += c.DomainCount
		total.RunningContainers += c.RunningContainers
		total.MailCount += c.MailCount
	})
	return total
}

// ClusterDashCounts is this server's part of a master's dashboard numbers
func ClusterDashCounts(db *sql.DB) func() any {
	return func() any {
		counts, err := paneldb.GetCounts(db)
		if err != nil {
			return dashboardAdminData{}
		}
		return dashboardAdminData{
			UserCount: counts.UserCount, PlanCount: counts.PlanCount, SiteCount: counts.SiteCount, DomainCount: counts.DomainCount,
			RunningContainers: containerCountCache.get(localContainerCount), MailCount: emailCount(),
		}
	}
}

// pageSummaryDay is a reseller's summary for a day they picked, admins read the saved files
func (d *Dashboard) pageSummaryDay(r *http.Request, day string) *serverSummary {
	if !summaryEnabled() {
		return nil
	}
	if u := auth.CurrentUser(r); u != nil && u.Role == "reseller" {
		return cachedServerSummaryDay(d.MySQL, u.Username, day)
	}
	return nil
}

// adminSummary is the newest day openadmin daily-summary saved, every member added up on a master
func (d *Dashboard) adminSummary(r *http.Request) *serverSummary {
	u := auth.CurrentUser(r)
	if u == nil || !summaryEnabled() {
		return nil
	}
	if st := loadStoredDailySummary("", u.ID); st != nil {
		return st.Summary
	}
	return nil
}

// summary is the combined daily summary for the widget, owner scopes it to a reseller's accounts
func (d *Dashboard) summary(owner string) *serverSummary {
	if !summaryEnabled() {
		return nil
	}
	return cachedServerSummary(d.MySQL, owner)
}

func (d *Dashboard) serveAdminDashboardError(w http.ResponseWriter, r *http.Request, wantJSON bool) {
	data := dashboardAdminData{}
	if wantJSON {
		writeJSON(w, data)
		return
	}
	webtemplates.Render(w, "dashboard.html", dashboardPageData{
		Chrome:             buildChrome(r, "Dashboard"),
		dashboardAdminData: data,
		Flashes:            auth.PopFlashes(w, r, d.Sessions),
	})
}

// safeNextPath is next when it stays on this panel, else "", browsers read /\ and /<tab>/ as // too
func safeNextPath(next string) string {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.ContainsAny(next, "\\\t\r\n") {
		return ""
	}
	return next
}

// the 3-step wizard that's the landing page after login until dismissed, resellers go straight to /dashboard
func (d *Dashboard) ServeOnboardingPage(w http.ResponseWriter, r *http.Request) {
	user := auth.CurrentUser(r)
	if user == nil || user.Role == "reseller" {
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}

	data := dashboardAdminData{}
	if counts, err := paneldb.GetCounts(d.MySQL); err == nil {
		data.UserCount = counts.UserCount
		data.DomainCount = counts.DomainCount
	}

	// each list shells out to podman, systemctl or the db on its own, so build them side by side
	lt := licenseType()
	var (
		services               []onboardingServiceItem
		configSteps, planSteps []quickStartStep
		wg                     sync.WaitGroup
	)
	wg.Go(func() { services = onboardingServiceItems(lt, data.UserCount) })
	wg.Go(func() { configSteps = onboardingConfigSteps(lt, user.TOTPEnabled) })
	wg.Go(func() { planSteps = onboardingUserPlanSteps(lt, data, d.MySQL) })
	wg.Wait()

	webtemplates.Render(w, "onboarding.html", onboardingPageData{
		Chrome:             buildChrome(r, "Onboarding"),
		Flashes:            auth.PopFlashes(w, r, d.Sessions),
		Next:               safeNextPath(r.URL.Query().Get("next")),
		OnboardingServices: services,
		ConfigSteps:        configSteps,
		UserPlanSteps:      planSteps,
	})
}

func (d *Dashboard) serveResellerDashboard(w http.ResponseWriter, r *http.Request, user *admindb.User, wantJSON bool) {
	resellerFile := "/etc/openpanel/openadmin/resellers/" + user.Username + ".json"
	maxAccounts, currentAccounts, allowedPlans := "unlimited", "0", []string{}
	var currentDiskBlocks, maxDiskBlocks interface{} = float64(0), "unlimited"

	if raw, err := os.ReadFile(resellerFile); err == nil {
		var parsed struct {
			MaxAccounts       interface{}     `json:"max_accounts"`
			CurrentAccounts   interface{}     `json:"current_accounts"`
			AllowedPlans      paneldb.PlanIDs `json:"allowed_plans"`
			CurrentDiskBlocks interface{}     `json:"current_disk_blocks"`
			MaxDiskBlocks     interface{}     `json:"max_disk_blocks"`
		}
		if json.Unmarshal(raw, &parsed) == nil {
			if parsed.MaxAccounts != nil {
				maxAccounts = toDisplayString(parsed.MaxAccounts)
			}
			if parsed.CurrentAccounts != nil {
				currentAccounts = toDisplayString(parsed.CurrentAccounts)
			}
			for _, id := range parsed.AllowedPlans {
				allowedPlans = append(allowedPlans, strconv.Itoa(id))
			}
			if parsed.CurrentDiskBlocks != nil {
				currentDiskBlocks = parsed.CurrentDiskBlocks
			}
			if parsed.MaxDiskBlocks != nil {
				maxDiskBlocks = parsed.MaxDiskBlocks
			}
		}
	}

	// 0 is no limit, same as in opencli
	if maxAccounts == "0" {
		maxAccounts = "unlimited"
	}
	if toDisplayString(maxDiskBlocks) == "0" {
		maxDiskBlocks = "unlimited"
	}

	maxDiskGB := "unlimited"
	if toDisplayString(maxDiskBlocks) != "unlimited" {
		maxDiskGB = blocksToGB(maxDiskBlocks)
	}

	lastIP, lastLogin := lastLoginFor(user.Username)

	currentDiskGB := blocksToGB(currentDiskBlocks)
	data := dashboardResellerData{
		Username:        user.Username,
		LastIP:          lastIP,
		LastLogin:       lastLogin,
		MaxAccounts:     maxAccounts,
		CurrentAccounts: currentAccounts,
		AccountsPercent: dashboardPercent(currentAccounts, maxAccounts),
		CurrentDiskGB:   currentDiskGB,
		MaxDiskGB:       maxDiskGB,
		DiskPercent:     dashboardPercent(currentDiskGB, maxDiskGB),
		AllowedPlans:    allowedPlans,
	}
	data.AccountsMeter = meterFillClass(data.AccountsPercent)
	data.DiskMeter = meterFillClass(data.DiskPercent)

	if wantJSON {
		writeJSON(w, data)
		return
	}
	webtemplates.Render(w, "dashboard.html", dashboardPageData{
		Chrome:                buildChrome(r, "Reseller Dashboard"),
		dashboardResellerData: data,
		Layout:                d.layout(r),
		Flashes:               auth.PopFlashes(w, r, d.Sessions),
	})
}

// lastLoginFor scans login.log for a reseller's most recent IP/timestamp.
func lastLoginFor(username string) (ip, login string) {
	f, err := os.Open(LoginLogPath)
	if err != nil {
		return "N/A", "N/A"
	}
	defer f.Close()

	var lastMatch []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		parts := strings.Fields(scanner.Text())
		if len(parts) == 4 && parts[2] == username {
			lastMatch = parts
		}
	}
	if lastMatch == nil {
		return "N/A", "N/A"
	}
	return lastMatch[3], lastMatch[0] + " " + lastMatch[1]
}

func toDisplayString(v interface{}) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		return ""
	}
}

// these shell out to slow commands, the dashboard asks for them on every load
var (
	containerCountCache = &ttlCache[int]{ttl: time.Minute}
	cpuModelCache       = &ttlCache[string]{ttl: 24 * time.Hour}
	packageUpdatesCache = &ttlCache[string]{ttl: time.Hour}
)

// WarmSystemInfo fills the slow system info caches in the background at startup so the first dashboard isn't kept waiting on apt
func WarmSystemInfo() {
	go func() {
		cpuModelCache.get(cpuModelName)
		packageUpdatesCache.get(packageUpdatesCount)
	}()
}

// processCount counts the numeric dirs in /proc, same number ps -e lists without forking it
func processCount() string {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return "Unavailable"
	}
	n := 0
	for _, e := range entries {
		if name := e.Name(); e.IsDir() && name[0] >= '0' && name[0] <= '9' {
			n++
		}
	}
	return strconv.Itoa(n)
}

// localContainerCount is every running container, root's from podman and each account's rootless ones by their conmon since root's podman can't see those
func localContainerCount() int {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	count := 0
	if out, err := exec.CommandContext(ctx, "podman", "ps", "-q").Output(); err == nil {
		count = len(strings.Fields(string(out)))
	}
	if out, err := exec.CommandContext(ctx, "ps", "-C", "conmon", "-o", "user=,args=").Output(); err == nil {
		count += countAccountConmons(string(out))
	}
	return count
}

// countAccountConmons counts conmon lines of non-root users, a podman exec session runs its own conmon and isn't a container
func countAccountConmons(psOut string) int {
	n := 0
	for _, line := range strings.Split(psOut, "\n") {
		user, args, ok := strings.Cut(strings.TrimSpace(line), " ")
		if !ok || user == "root" || strings.Contains(args, " --exec ") {
			continue
		}
		n++
	}
	return n
}

// emailCount counts postfix-accounts.cf, the opencli list asks the mailserver for every account's quota which is far too slow for a counter
func emailCount() int {
	return emailAccountsCount()
}

// creates ChromeQuickStartSkipFilePath so Quick Start never shows again
func (d *Dashboard) HandleQuickStartDismiss(w http.ResponseWriter, r *http.Request) {
	if _, err := os.Stat(ChromeQuickStartSkipFilePath); os.IsNotExist(err) {
		if err := os.MkdirAll(filepath.Dir(ChromeQuickStartSkipFilePath), 0755); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "Could not save quick start state.")
			return
		}
		if err := os.WriteFile(ChromeQuickStartSkipFilePath, nil, 0644); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "Could not save quick start state.")
			return
		}
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// UpgradeDismissedFile exists once an administrator closed the Enterprise offer on the dashboard, it never shows again then
var UpgradeDismissedFile = "/etc/openpanel/openadmin/config/upgrade_notice.dismissed"

// replaced in tests
var upgradeNoticeBootTime = systemBootTime

// showUpgradeNotice: only without a license key, an expired one is renewed and not upgraded, after a week of uptime and while nothing is wrong
func showUpgradeNotice() bool {
	if chromeSite.LicenseType != "Community" {
		return false
	}
	if boot, ok := upgradeNoticeBootTime(); !ok || time.Since(boot) < 7*24*time.Hour {
		return false
	}
	if _, err := os.Stat(UpgradeDismissedFile); !os.IsNotExist(err) {
		return false
	}
	return urgentNotification(time.Now()) == nil && calmLastHour()
}

// calmLastHour says if CPU and RAM stayed under 80% on average over the last hour, false when sentinel doesn't record them
func calmLastHour() bool {
	if resourceUsageStale(time.Now()) != nil {
		return false
	}
	var cpu, ram, n float64
	for _, raw := range loadResourceUsageSnapshots(60) {
		var row struct {
			CPU float64 `json:"cpu_pct"`
			Mem struct {
				Pct float64 `json:"pct"`
			} `json:"mem"`
		}
		if json.Unmarshal(raw, &row) == nil {
			cpu, ram, n = cpu+row.CPU, ram+row.Mem.Pct, n+1
		}
	}
	return n > 0 && cpu/n < 80 && ram/n < 80
}

// HandleUpgradeDismiss handles POST /dashboard/upgrade-dismiss
func (d *Dashboard) HandleUpgradeDismiss(w http.ResponseWriter, r *http.Request) {
	if err := os.WriteFile(UpgradeDismissedFile, nil, 0o644); err != nil {
		log.Printf("upgrade notice: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "Could not save that.")
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// --- /json/system ---

type systemInfo struct {
	Hostname         string `json:"hostname"`
	OS               string `json:"os"`
	Time             string `json:"time"`
	Kernel           string `json:"kernel"`
	CPU              string `json:"cpu"`
	OpenpanelVersion string `json:"openpanel_version"`
	Uptime           string `json:"uptime"`
	RunningProcesses string `json:"running_processes"`
	PackageUpdates   string `json:"package_updates"`
}

// osPrettyName is PRETTY_NAME from /etc/os-release, every distro has it
func osPrettyName() string {
	raw, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "Unavailable"
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if name, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			return strings.Trim(strings.TrimSpace(name), `"`)
		}
	}
	return "Unavailable"
}

// cpuModelName runs lscpu with LC_ALL=C since on sr_RS and such the labels are translated and Model name never matches
func cpuModelName() string {
	cmd := exec.Command("lscpu")
	cmd.Env = append(os.Environ(), "LC_ALL=C", "LANG=C")
	out, err := cmd.Output()
	if err != nil {
		return "Unavailable"
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "Model name:") {
			parts := strings.SplitN(line, ":", 2)
			if len(parts) == 2 {
				return strings.TrimSpace(parts[1])
			}
		}
	}
	return "Unavailable"
}

// packageUpdatesCount asks apt, then dnf, then yum
func packageUpdatesCount() string {
	if _, err := exec.LookPath("apt"); err == nil {
		out, err := exec.Command("apt", "list", "--upgradable").Output()
		if err != nil {
			return "Unavailable"
		}
		count := strings.Count(string(out), "\n") - 1
		if count < 0 {
			count = 0
		}
		return strconv.Itoa(count)
	}
	if _, err := exec.LookPath("dnf"); err == nil {
		out, err := exec.Command("dnf", "check-update").Output()
		if err != nil && !isExitCode(err, 100) {
			return "Unavailable"
		}
		return strconv.Itoa(countUpdateLines(string(out), "Last metadata"))
	}
	if _, err := exec.LookPath("yum"); err == nil {
		out, err := exec.Command("yum", "check-update").Output()
		if err != nil && !isExitCode(err, 100) {
			return "Unavailable"
		}
		return strconv.Itoa(countUpdateLines(string(out), "Loaded plugins"))
	}
	return "Unavailable"
}

// dnf and yum check-update exit 100 when updates are available
func isExitCode(err error, code int) bool {
	var ee *exec.ExitError
	return errors.As(err, &ee) && ee.ExitCode() == code
}

func countUpdateLines(output, skipPrefix string) int {
	n := 0
	for _, line := range strings.Split(output, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, skipPrefix) || strings.HasPrefix(trimmed, "Obsoleting") {
			continue
		}
		n++
	}
	return n
}

var osEOLCache = ttlCache[extdata.EOL]{ttl: 10 * time.Minute}

// ServeOSEOL handles GET /json/os-eol, when this server's OS stops getting security updates, empty when it isn't known
func (d *Dashboard) ServeOSEOL(w http.ResponseWriter, r *http.Request) {
	if isResellerSession(r) {
		writeJSONError(w, http.StatusForbidden, "Forbidden: administrator role required")
		return
	}
	writeJSON(w, osEOLCache.get(func() extdata.EOL { return extdata.OSEOL(context.Background(), osPrettyName()) }))
}

// ServeSystemInfo handles GET /json/system.
func (d *Dashboard) ServeSystemInfo(w http.ResponseWriter, r *http.Request) {
	info := systemInfo{
		CPU: "Unavailable", Uptime: "Unavailable", RunningProcesses: "Unavailable",
		OS: osPrettyName(), Time: time.Now().Format("2006-01-02 15:04:05"),
		OpenpanelVersion: chromeSite.PanelVersion, PackageUpdates: packageUpdatesCache.get(packageUpdatesCount),
	}

	if hostname, err := os.Hostname(); err == nil {
		info.Hostname = hostname
	}
	if release, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		info.Kernel = strings.TrimSpace(string(release))
	}
	info.CPU = cpuModelCache.get(cpuModelName)
	if uptime, err := os.ReadFile("/proc/uptime"); err == nil {
		fields := strings.Fields(string(uptime))
		if len(fields) > 0 {
			if secs, err := strconv.ParseFloat(fields[0], 64); err == nil {
				info.Uptime = strconv.Itoa(int(secs))
			}
		}
	}
	info.RunningProcesses = processCount()

	if isResellerSession(r) {
		writeJSON(w, info.forReseller())
		return
	}
	writeJSON(w, info)
}

// --- /json/user_activity_status ---

// always computed fresh, no cache
func (d *Dashboard) ServeUserActivityStatus(w http.ResponseWriter, r *http.Request) {
	status, err := activeSessionUsernamesRun()
	if err != nil {
		status = map[string]string{}
	}
	// resellers only see who of their own users is online
	if scope := scopeFor(r, d.MySQL); scope != nil {
		for u := range status {
			if !scope.AllowsUser(u) {
				delete(status, u)
			}
		}
	}
	writeJSON(w, status)
}

// --- /json/combined_activity ---

// a raw activity.log line plus its time so lines from all users can be sorted together
type combinedActivityEntry struct {
	timestamp time.Time
	line      string
}

// var so tests can point it at a temp dir
var CombinedActivityLogsDir = "/etc/openpanel/openpanel/core/users"

// resellers see only their own accounts' activity, admins see everyone's
func (d *Dashboard) ServeCombinedActivity(w http.ResponseWriter, r *http.Request) {
	logsDir := CombinedActivityLogsDir

	entries, err := os.ReadDir(logsDir)
	if err != nil {
		writeJSON(w, map[string][]string{"combined_logs": {}})
		return
	}

	var ownedUsers map[string]bool
	if user := auth.CurrentUser(r); user != nil && user.Role == "reseller" {
		ownedUsers = map[string]bool{}
		rows, err := paneldb.GetAllUsers(d.MySQL, user.Username)
		if err != nil {
			writeJSON(w, map[string][]string{"combined_logs": {}})
			return
		}
		for _, row := range rows {
			if username, ok := row["username"].(string); ok {
				ownedUsers[username] = true
			}
		}
	}

	activityConf := userLogConfigs["activity"]
	var candidates []combinedActivityEntry
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if ownedUsers != nil && !ownedUsers[e.Name()] {
			continue
		}
		logPath := logsDir + "/" + e.Name() + "/activity.log"
		// a user's last 20 lines cover anything of theirs that can end up in the global top 20, so tailing per file first is fine
		for _, line := range tailLines(logPath, 20) {
			parsed := parseGenericUserLogLine(line, activityConf)
			if parsed == nil {
				// missing or broken date, IP or action
				continue
			}
			ts, err := time.Parse("2006-01-02 15:04:05", parsed["timestamp"])
			if err != nil {
				continue
			}
			candidates = append(candidates, combinedActivityEntry{timestamp: ts, line: line})
		}
	}

	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].timestamp.After(candidates[j].timestamp)
	})
	if len(candidates) > 20 {
		candidates = candidates[:20]
	}

	logs := make([]string, len(candidates))
	for i, c := range candidates {
		logs[i] = c.line
	}

	writeJSON(w, map[string][]string{"combined_logs": logs})
}

// --- /json/{resource} ---

// live cpu, memory, load and disk for the dashboard widget, io and network aren't done since no page here calls them
func (d *Dashboard) ServeResourceUsage(w http.ResponseWriter, r *http.Request) {
	resource := r.PathValue("resource")
	if isResellerSession(r) {
		switch resource {
		case "disk":
			writeJSON(w, resellerDisk(diskUsageSnapshot()))
		case "memory":
			writeJSON(w, resellerMemory(ramUsageSnapshot()))
		case "load":
			writeJSON(w, resellerLoad(loadUsageSnapshot()))
		case "cpu":
			writeJSON(w, resellerCPU(cpuUsageSnapshot()))
		default:
			writeJSONError(w, http.StatusForbidden, "Forbidden: administrator role required")
		}
		return
	}
	switch resource {
	case "disk":
		writeJSON(w, diskUsageSnapshot())
	case "memory":
		writeJSON(w, ramUsageSnapshot())
	case "load":
		writeJSON(w, loadUsageSnapshot())
	case "cpu":
		writeJSON(w, cpuUsageSnapshot())
	case "io":
		writeJSON(w, ioUsageSnapshot())
	case "network":
		writeJSON(w, networkUsageSnapshot())
	default:
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("Invalid resource '%s' requested", resource))
	}
}

// one /proc/stat line, idle is idle+iowait and total is all the time fields
type cpuStatSample struct {
	idle, total uint64
}

func readCPUStatPerCore() map[string]cpuStatSample {
	raw, err := os.ReadFile("/proc/stat")
	if err != nil {
		return nil
	}
	out := map[string]cpuStatSample{}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 || fields[0] == "cpu" || !strings.HasPrefix(fields[0], "cpu") {
			continue
		}
		var sum uint64
		vals := make([]uint64, 0, len(fields)-1)
		for _, f := range fields[1:] {
			v, _ := strconv.ParseUint(f, 10, 64)
			vals = append(vals, v)
			sum += v
		}
		idle := vals[3]
		if len(vals) > 4 {
			idle += vals[4] // iowait
		}
		out[fields[0]] = cpuStatSample{idle: idle, total: sum}
	}
	return out
}

// last /proc/stat read and what it gave, shared by every poller
var cpuSampler struct {
	mu     sync.Mutex
	at     time.Time
	sample map[string]cpuStatSample
	result map[string]float64
}

// cpuUsageSnapshot is per-core percent since the previous read, only the first poll or one after a long gap sleeps a second to get a baseline
func cpuUsageSnapshot() map[string]float64 {
	cpuSampler.mu.Lock()
	defer cpuSampler.mu.Unlock()
	age := time.Since(cpuSampler.at)
	if cpuSampler.result != nil && age < 500*time.Millisecond {
		return cpuSampler.result
	}
	first := cpuSampler.sample
	if first == nil || age > time.Minute {
		first = readCPUStatPerCore()
		time.Sleep(1 * time.Second)
	}
	second := readCPUStatPerCore()
	result := cpuPercentPerCore(first, second)
	if second != nil {
		cpuSampler.at, cpuSampler.sample, cpuSampler.result = time.Now(), second, result
	}
	return result
}

func cpuPercentPerCore(first, second map[string]cpuStatSample) map[string]float64 {
	result := map[string]float64{}
	if first == nil || second == nil {
		return result
	}

	names := make([]string, 0, len(first))
	for name := range first {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		ni, _ := strconv.Atoi(strings.TrimPrefix(names[i], "cpu"))
		nj, _ := strconv.Atoi(strings.TrimPrefix(names[j], "cpu"))
		return ni < nj
	})

	for i, name := range names {
		s2, ok := second[name]
		if !ok {
			continue
		}
		s1 := first[name]
		totalDelta := float64(s2.total - s1.total)
		idleDelta := float64(s2.idle - s1.idle)
		percent := 0.0
		if totalDelta > 0 {
			percent = (1 - idleDelta/totalDelta) * 100
		}
		result[fmt.Sprintf("core_%d", i)] = math.Round(percent*10) / 10
	}
	return result
}

// ioUsageSnapshot reads /proc/diskstats per device, sectors x512 per iostats.rst, loop and ram skipped, partitions kept
func ioUsageSnapshot() map[string]interface{} {
	raw, err := os.ReadFile("/proc/diskstats")
	if err != nil {
		return map[string]interface{}{}
	}
	const sectorSize = 512

	result := map[string]interface{}{}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 14 {
			continue
		}
		name := fields[2]
		if strings.HasPrefix(name, "loop") || strings.HasPrefix(name, "ram") {
			continue
		}
		get := func(i int) uint64 {
			v, _ := strconv.ParseUint(fields[i], 10, 64)
			return v
		}
		result[name] = map[string]interface{}{
			"read_count":  get(3),
			"write_count": get(7),
			"read_bytes":  get(5) * sectorSize,
			"write_bytes": get(9) * sectorSize,
			"read_time":   get(6),
			"write_time":  get(10),
			"busy_time":   get(12),
		}
	}
	return result
}

// networkUsageSnapshot reads /proc/net/dev, 8 receive counters then 8 transmit counters
func networkUsageSnapshot() map[string]interface{} {
	raw, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return map[string]interface{}{}
	}

	result := map[string]interface{}{}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.Contains(line, ":") {
			continue
		}
		parts := strings.SplitN(line, ":", 2)
		iface := strings.TrimSpace(parts[0])
		if iface == "" {
			continue
		}
		fields := strings.Fields(parts[1])
		if len(fields) < 16 {
			continue
		}
		get := func(i int) uint64 {
			v, _ := strconv.ParseUint(fields[i], 10, 64)
			return v
		}
		result[iface] = map[string]interface{}{
			"bytes_recv":   get(0),
			"packets_recv": get(1),
			"errin":        get(2),
			"dropin":       get(3),
			"bytes_sent":   get(8),
			"packets_sent": get(9),
			"errout":       get(10),
			"dropout":      get(11),
		}
	}
	return result
}

// loadUsageSnapshot reads the 1/5/15-minute load averages, and how much of the last minute went to waiting for the disk and memory.
func loadUsageSnapshot() map[string]float64 {
	raw, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return map[string]float64{"load1min": 0, "load5min": 0, "load15min": 0}
	}
	fields := strings.Fields(string(raw))
	get := func(i int) float64 {
		if i >= len(fields) {
			return 0
		}
		v, _ := strconv.ParseFloat(fields[i], 64)
		return v
	}
	return map[string]float64{"load1min": get(0), "load5min": get(1), "load15min": get(2),
		"io_wait": pressureAvg60("/proc/pressure/io"), "memory_wait": pressureAvg60("/proc/pressure/memory")}
}

// pressureAvg60 is the share of the last minute in which something waited for this resource, 0 on kernels without it
func pressureAvg60(path string) float64 {
	raw, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if f := strings.Fields(line); len(f) > 2 && f[0] == "some" {
			v, _ := strconv.ParseFloat(strings.TrimPrefix(f[2], "avg60="), 64)
			return v
		}
	}
	return 0
}

func readMemInfo() map[string]uint64 {
	raw, err := os.ReadFile("/proc/meminfo")
	out := map[string]uint64{}
	if err != nil {
		return out
	}
	for _, line := range strings.Split(string(raw), "\n") {
		parts := strings.SplitN(line, ":", 2)
		if len(parts) != 2 {
			continue
		}
		fields := strings.Fields(parts[1])
		if len(fields) == 0 {
			continue
		}
		kb, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			continue
		}
		out[parts[0]] = kb * 1024
	}
	return out
}

func humanReadableGB(bytesVal uint64) string {
	return fmt.Sprintf("%.2f GB", float64(bytesVal)/(1024*1024*1024))
}

// ramUsageSnapshot is RAM and swap totals plus a readable summary
func ramUsageSnapshot() map[string]interface{} {
	mem := readMemInfo()
	total := mem["MemTotal"]
	available := mem["MemAvailable"]
	used := uint64(0)
	if total > available {
		used = total - available
	}
	ramPercent := 0.0
	if total > 0 {
		ramPercent = math.Round(float64(used)/float64(total)*1000) / 10
	}

	// what the kernel gives back when a program asks for it, so used, cache and free add up to the total
	free := min(mem["MemFree"], available)
	cache := available - free

	swapTotal := mem["SwapTotal"]
	swapFree := mem["SwapFree"]
	swapUsed := uint64(0)
	if swapTotal > swapFree {
		swapUsed = swapTotal - swapFree
	}
	swapPercent := 0.0
	if swapTotal > 0 {
		swapPercent = math.Round(float64(swapUsed)/float64(swapTotal)*1000) / 10
	}

	vmstat := map[string]uint64{}
	if raw, err := os.ReadFile("/proc/vmstat"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			fields := strings.Fields(line)
			if len(fields) != 2 {
				continue
			}
			v, err := strconv.ParseUint(fields[1], 10, 64)
			if err == nil {
				vmstat[fields[0]] = v
			}
		}
	}
	const pageSize = 4096
	sin := vmstat["pswpin"] * pageSize
	sout := vmstat["pswpout"] * pageSize

	return map[string]interface{}{
		"ram_info": map[string]interface{}{
			"total": total, "available": available, "used": used, "percent": ramPercent, "free": free, "cache": cache,
		},
		"swap_info": map[string]interface{}{
			"total": swapTotal, "free": swapFree, "used": swapUsed, "percent": swapPercent,
			"sin": sin, "sout": sout,
		},
		"human_readable": map[string]interface{}{
			"ram": map[string]interface{}{
				"total": humanReadableGB(total), "available": humanReadableGB(available),
				"used": humanReadableGB(used), "percent": fmt.Sprintf("%v%%", ramPercent),
				"free": humanReadableGB(free), "cache": humanReadableGB(cache),
			},
			"swap": map[string]interface{}{
				"total": humanReadableGB(swapTotal), "free": humanReadableGB(swapFree),
				"used": humanReadableGB(swapUsed), "percent": fmt.Sprintf("%v%%", swapPercent),
				"sin": fmt.Sprintf("%d B", sin), "sout": fmt.Sprintf("%d B", sout),
			},
		},
	}
}

var diskUsagePseudoFstypes = map[string]bool{
	"proc": true, "sysfs": true, "cgroup": true, "cgroup2": true, "devtmpfs": true,
	"devpts": true, "tmpfs": true, "mqueue": true, "debugfs": true, "tracefs": true,
	"securityfs": true, "pstore": true, "bpf": true, "autofs": true, "rpc_pipefs": true,
	"binfmt_misc": true, "hugetlbfs": true, "configfs": true, "fusectl": true,
	"nsfs": true, "fuse.fuse-overlayfs": true, "ramfs": true,
}

// mounted filesystems without pseudo ones, /run is skipped too since systemd mounts credential dirs there
func diskUsageSnapshot() []map[string]interface{} {
	raw, err := os.ReadFile("/proc/mounts")
	if err != nil {
		return nil
	}

	type mount struct{ device, mountpoint, fstype string }
	var mounts []mount
	seen := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		device, mountpoint, fstype := fields[0], fields[1], fields[2]
		if seen[mountpoint] {
			continue
		}
		if strings.HasPrefix(mountpoint, "/snap") || strings.HasPrefix(mountpoint, "/boot") || strings.HasPrefix(mountpoint, "/etc/bind") || strings.HasPrefix(mountpoint, "/var/lib/containers/storage") || strings.HasPrefix(mountpoint, "/run") {
			continue
		}
		if diskUsagePseudoFstypes[fstype] && !strings.Contains(fstype, "sshfs") {
			continue
		}
		seen[mountpoint] = true
		mounts = append(mounts, mount{device, mountpoint, fstype})
	}

	out := make([]map[string]interface{}, 0, len(mounts))
	for _, m := range mounts {
		var st syscall.Statfs_t
		if err := syscall.Statfs(m.mountpoint, &st); err != nil {
			out = append(out, map[string]interface{}{
				"device": m.device, "mountpoint": m.mountpoint, "fstype": m.fstype,
				"error": err.Error(),
			})
			continue
		}
		bsize := uint64(st.Bsize)
		total := st.Blocks * bsize
		bavail := st.Bavail * bsize
		bfree := st.Bfree * bsize
		used := uint64(0)
		if total > bfree {
			used = total - bfree
		}
		percent := 0.0
		if used+bavail > 0 {
			percent = math.Round(float64(used)/float64(used+bavail)*1000) / 10
		}
		out = append(out, map[string]interface{}{
			"device": m.device, "mountpoint": m.mountpoint, "fstype": m.fstype,
			"total": total, "used": used, "free": bavail, "percent": percent,
		})
	}
	return out
}

func tailLines(path string, n int) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()

	var all []string
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" {
			all = append(all, line)
		}
	}
	if len(all) > n {
		all = all[len(all)-n:]
	}
	return all
}

// --- /server/resource-usage, /server/resource-usage/history(/data) ---

// the sentinel JSONL snapshot log the usage history reads
var ResourceUsageSnapshotFile = "/var/log/openpanel/admin/sentinel_snapshots.jsonl"

// lookback minutes to label
var resourceUsagePeriodLabels = map[int]string{
	5: "5 minutes", 15: "15 minutes", 30: "30 minutes", 60: "1 hour",
	180: "3 hours", 360: "6 hours", 720: "12 hours", 1440: "24 hours",
	2880: "2 days", 10080: "7 days", 43200: "30 days",
}

func resourceUsagePeriodLabel(minutes int) string {
	if label, ok := resourceUsagePeriodLabels[minutes]; ok {
		return label
	}
	return fmt.Sprintf("%d minutes", minutes)
}

// usageStaleAfter is how old the newest snapshot gets before the dashboard says collection stopped, sentinel writes one every 5 minutes
const usageStaleAfter = 24 * time.Hour

type usageStaleNote struct {
	Never bool
	Last  string
	Ago   string
}

// resourceUsageStale is nil while snapshots are recent
func resourceUsageStale(now time.Time) *usageStaleNote {
	last, ok := lastResourceUsageSnapshot()
	if !ok {
		return &usageStaleNote{Never: true}
	}
	if now.Sub(last) < usageStaleAfter {
		return nil
	}
	return &usageStaleNote{Last: last.Format("Jan 2, 15:04"), Ago: humanizeAgo(last, now)}
}

// lastResourceUsageSnapshot reads only the tail of the file since it grows by a line every 5 minutes
func lastResourceUsageSnapshot() (time.Time, bool) {
	f, err := os.Open(ResourceUsageSnapshotFile)
	if err != nil {
		return time.Time{}, false
	}
	defer f.Close()
	const tail = 64 << 10
	if st, err := f.Stat(); err == nil && st.Size() > tail {
		_, _ = f.Seek(st.Size()-tail, io.SeekStart)
	}
	raw, _ := io.ReadAll(f)
	lines := strings.Split(string(raw), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		var row struct {
			TS string `json:"ts"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(lines[i])), &row) != nil || row.TS == "" {
			continue
		}
		// sentinel writes the server's local time
		if ts, err := time.ParseInLocation("2006-01-02 15:04:05", row.TS, time.Local); err == nil {
			return ts, true
		}
	}
	return time.Time{}, false
}

// rows from the last minutes before the newest ts, oldest first, rows that don't parse are skipped
func loadResourceUsageSnapshots(minutes int) []json.RawMessage {
	raw, err := os.ReadFile(ResourceUsageSnapshotFile)
	if err != nil {
		return []json.RawMessage{}
	}
	const tsLayout = "2006-01-02 15:04:05"
	type snapshot struct {
		line string
		ts   time.Time
	}
	var rows []snapshot
	for _, l := range strings.Split(string(raw), "\n") {
		l = strings.TrimSpace(l)
		// sentinel writes ts first, reading just that is much faster than decoding a month of snapshots
		text, quick := strings.CutPrefix(l, `{"ts":"`)
		if quick && len(text) > len(tsLayout) && text[len(tsLayout)] == '"' {
			text = text[:len(tsLayout)]
		} else {
			var row struct {
				TS string `json:"ts"`
			}
			if json.Unmarshal([]byte(l), &row) != nil {
				continue
			}
			text = row.TS
		}
		if ts, err := time.Parse(tsLayout, text); err == nil {
			rows = append(rows, snapshot{l, ts})
		}
	}
	// a line cut off in the middle can't be the newest one
	for len(rows) > 0 && !json.Valid([]byte(rows[len(rows)-1].line)) {
		rows = rows[:len(rows)-1]
	}
	snapshots := []json.RawMessage{}
	if len(rows) == 0 {
		return snapshots
	}
	cutoff := rows[len(rows)-1].ts.Add(-time.Duration(minutes) * time.Minute)
	for _, r := range rows {
		if !r.ts.Before(cutoff) && json.Valid([]byte(r.line)) {
			snapshots = append(snapshots, json.RawMessage(r.line))
		}
	}
	return snapshots
}

// ServeResourceUsagePage handles GET /server/resource-usage.
func (d *Dashboard) ServeResourceUsagePage(w http.ResponseWriter, r *http.Request) {
	// the charts start with the last hours, so they aren't empty until enough live readings come in
	recent, err := json.Marshal(usageSnapshotsFor(r, 5*60))
	if err != nil {
		recent = []byte("[]")
	}
	page := "system_resources.html"
	if isResellerSession(r) {
		page = "system_resources_reseller.html"
	}
	_ = webtemplates.Render(w, page, mergeChrome(map[string]interface{}{
		"RecentJSON": template.JS(recent),
		"DiskStyle":  uiPref(r, "disk_style"),
		"IOStyle":    uiPref(r, "io_style"),
		"Seconds":    make([]struct{}, 60),
		"ServerTime": time.Now().Format("2006-01-02T15:04:05"),
		"Flashes":    auth.PopFlashes(w, r, d.Sessions),
	}, r, "Resource usage"))
}

// longestUsagePeriod is the shortest of 24 hours, 7 and 30 days that has all the snapshots in it
func longestUsagePeriod(snapshots []json.RawMessage) int {
	ts := func(raw json.RawMessage) time.Time {
		var row struct {
			TS string `json:"ts"`
		}
		_ = json.Unmarshal(raw, &row)
		t, _ := time.Parse("2006-01-02 15:04:05", row.TS)
		return t
	}
	if len(snapshots) > 0 {
		span := ts(snapshots[len(snapshots)-1]).Sub(ts(snapshots[0]))
		for _, days := range []int{1, 7} {
			if span <= time.Duration(days)*24*time.Hour {
				return days * 1440
			}
		}
	}
	return 30 * 1440
}

// ServeResourceUsageHistory handles GET /server/resource-usage/history.
func (d *Dashboard) ServeResourceUsageHistory(w http.ResponseWriter, r *http.Request) {
	view := r.URL.Query().Get("view")
	// the table is mostly columns resellers don't have
	if view == "" || isResellerSession(r) {
		view = "line"
	}
	minutes, picked := 60, false
	if m, err := strconv.Atoi(r.URL.Query().Get("minutes")); err == nil {
		minutes, picked = m, true
	}
	if !picked && r.URL.Query().Get("output") != "json" {
		minutes = 30 * 1440
	}
	snapshots := usageSnapshotsFor(r, minutes)
	if minutes == 30*1440 && !picked {
		minutes = longestUsagePeriod(snapshots)
	}

	if r.URL.Query().Get("output") == "json" {
		writeJSON(w, snapshots)
		return
	}

	snapshotsJSON, err := json.Marshal(snapshots)
	if err != nil {
		snapshotsJSON = []byte("[]")
	}

	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate")
	w.Header().Set("Pragma", "no-cache")
	webtemplates.Render(w, "server_resource_usage_history.html", mergeChrome(map[string]interface{}{
		"SnapshotsJSON": template.JS(snapshotsJSON),
		"Minutes":       minutes,
		"PeriodLabel":   resourceUsagePeriodLabel(minutes),
		"View":          view,
		"Flashes":       auth.PopFlashes(w, r, d.Sessions),
	}, r, "Resource usage history"))
}

// ServeResourceUsageHistoryData handles GET /server/resource-usage/history/data.
func (d *Dashboard) ServeResourceUsageHistoryData(w http.ResponseWriter, r *http.Request) {
	minutes := 60
	if m, err := strconv.Atoi(r.URL.Query().Get("minutes")); err == nil {
		minutes = m
	}
	snapshots := usageSnapshotsFor(r, minutes)
	writeJSON(w, map[string]interface{}{
		"minutes":   minutes,
		"count":     len(snapshots),
		"snapshots": snapshots,
	})
}
