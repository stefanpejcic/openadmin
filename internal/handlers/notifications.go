package handlers

import (
	"crypto/md5"
	"database/sql"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"openadmin/internal/auth"
	"openadmin/internal/cluster"
	"openadmin/internal/safefile"
	"openadmin/internal/webtemplates"
)

var (
	NotificationsLogPath = "/var/log/openpanel/admin/notifications.log"
	// unix time sentinel.sh checks before sending alerts, sentinel.sh removes it once it's past
	NotificationsPauseFlagPath = "/tmp/openpanel_notifications_paused"
	// sentinel appends one line here at the end of every full cron run
	SentinelSnapshotsPath = "/var/log/openpanel/admin/sentinel_snapshots.jsonl"
)

// sentinel runs every 5 min, so 3 missed runs means the cron is likely broken
const sentinelStaleAfter = 15 * time.Minute

type sentinelLastCheck struct {
	Ran   bool
	At    string
	Ago   string
	Stale bool
}

// lastSentinelCheck uses the snapshot file's mtime as the last run time
func lastSentinelCheck(now time.Time) sentinelLastCheck {
	info, err := os.Stat(SentinelSnapshotsPath)
	if err != nil || info.Size() == 0 {
		return sentinelLastCheck{}
	}
	mod := info.ModTime()
	return sentinelLastCheck{
		Ran:   true,
		At:    mod.Format("Jan 2, 15:04"),
		Ago:   humanizeAgo(mod, now),
		Stale: now.Sub(mod) > sentinelStaleAfter,
	}
}

// humanizeAgo formats the time since t as "just now", "Xm ago", "Xh Ym ago" or "Xd Yh ago"
func humanizeAgo(t, now time.Time) string {
	d := now.Sub(t)
	if d < time.Minute {
		return "just now"
	}
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	minutes := int(d.Minutes()) % 60
	switch {
	case days > 0:
		return fmt.Sprintf("%dd %dh ago", days, hours)
	case hours > 0:
		return fmt.Sprintf("%dh %dm ago", hours, minutes)
	default:
		return fmt.Sprintf("%dm ago", minutes)
	}
}

// pause dropdown value to duration
var notificationsPauseDurations = map[string]time.Duration{
	"10m": 10 * time.Minute,
	"30m": 30 * time.Minute,
	"1h":  time.Hour,
	"6h":  6 * time.Hour,
	"1d":  24 * time.Hour,
}

// currentNotificationsPause is whether paused and until when, removes an expired flag like sentinel.sh does
func currentNotificationsPause() (time.Time, bool) {
	raw, err := os.ReadFile(NotificationsPauseFlagPath)
	if err != nil {
		return time.Time{}, false
	}
	ts, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	until := time.Unix(ts, 0)
	if !until.After(time.Now()) {
		os.Remove(NotificationsPauseFlagPath)
		return time.Time{}, false
	}
	return until, true
}

// per title snooze flag, sentinel.sh dedups alerts by title so a hash of it is a stable safe filename
func notificationSnoozeFlagPath(title string) string {
	return fmt.Sprintf("/tmp/openpanel_notification_snooze_%x", md5.Sum([]byte(title)))
}

// currentNotificationSnooze is whether this title is snoozed and until when, cleans up expired flags too
func currentNotificationSnooze(title string) (time.Time, bool) {
	path := notificationSnoozeFlagPath(title)
	raw, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, false
	}
	ts, err := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if err != nil {
		return time.Time{}, false
	}
	until := time.Unix(ts, 0)
	if !until.After(time.Now()) {
		os.Remove(path)
		return time.Time{}, false
	}
	return until, true
}

// Notifications holds /notifications, the settings form is in notification_settings.go
type Notifications struct {
	Sessions *auth.Manager
	MySQL    *sql.DB
}

type notificationsPageData struct {
	webtemplates.Chrome
	Notifications            []notificationRow
	Counts                   notificationCounts
	Categories               []string
	NotificationsPaused      bool
	NotificationsPausedUntil string
	LastCheck                sentinelLastCheck
	Flashes                  []auth.Flash

	// filters and paging are done here, the page used to ship every entry and hide them in the browser
	Query, Status, Severity, Category  string
	Page, TotalPages, PerPage, Matched int
	PrevURL, NextURL                   string
}

// notificationCounts feeds the numbers next to the page's filter options
type notificationCounts struct {
	All, Unread, Resolved, Critical, Warning, Info int
}

type notificationRow struct {
	Notification
	Index         int
	View          notifView
	When          string
	Snoozed       bool
	SnoozedUntil  string
	ResolvedAfter string
	ManageHref    string
	ManageText    string
	SettingKey    string
}

// rateLimitedDomain is one domain line of a "Rate limit reached" alert
type rateLimitedDomain struct {
	Domain, Text, LogHref, LimitHref string
}

var rateLimitedLineRe = regexp.MustCompile(`^- (\S+): (\d+ of \d+ requests blocked.*)$`)

// parseRateLimitedDomains reads sentinel's domain lines, nil when a line looks different so the plain text shows instead
func parseRateLimitedDomains(n Notification) []rateLimitedDomain {
	if strings.TrimSpace(n.Title) != "Rate limit reached" {
		return nil
	}
	_, lines, _ := strings.Cut(strings.TrimSpace(n.Message), "\n")
	var out []rateLimitedDomain
	for _, line := range strings.Split(strings.TrimSpace(lines), "\n") {
		m := rateLimitedLineRe.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil || !isDomain(m[1]) {
			return nil
		}
		out = append(out, rateLimitedDomain{
			Domain:    m[1],
			Text:      m[2],
			LogHref:   "/domains/log/" + url.PathEscape(m[1]) + "?status=429",
			LimitHref: "/domains/ratelimit?domain=" + url.QueryEscape(m[1]),
		})
	}
	return out
}

// notificationWhen is "Today 15:04" like in the dashboard's activity
func notificationWhen(stamp string, now time.Time) string {
	t, err := time.ParseInLocation(notificationTimeFormat, stamp, now.Location())
	if err != nil {
		return stamp
	}
	switch {
	case t.Format(time.DateOnly) == now.Format(time.DateOnly):
		return "Today " + t.Format("15:04")
	case t.Format(time.DateOnly) == now.AddDate(0, 0, -1).Format(time.DateOnly):
		return "Yesterday " + t.Format("15:04")
	case t.Year() == now.Year():
		return t.Format("Jan 2, 15:04")
	}
	return t.Format("Jan 2, 2006, 15:04")
}

// DisplayTitle has "2 users" where the log has "2 user(s)", and says that a service works again in place of the old alarm
func (r notificationRow) DisplayTitle() string {
	if r.ResolvedAt != "" {
		if s, ok := notifServiceOf(strings.TrimSpace(r.Title)); ok {
			return s.Name + " works again"
		}
	}
	return oneOrMany(r.Title)
}

// ShortWhen is only the time for today and only the date for older ones, the list is narrow
func (r notificationRow) ShortWhen() string {
	if hm, ok := strings.CutPrefix(r.When, "Today "); ok {
		return hm
	}
	if strings.HasPrefix(r.When, "Yesterday ") {
		return "Yesterday"
	}
	if i := strings.LastIndex(r.When, ", "); i > 0 {
		return r.When[:i]
	}
	return r.When
}

// newNotificationRow adds what the template needs on top of the stored entry
func newNotificationRow(n Notification, index int) notificationRow {
	row := notificationRow{Notification: n, Index: index}
	if n.ResolvedAt != "" {
		start, err1 := time.ParseInLocation("2006-01-02 15:04:05", n.Time, time.Local)
		end, err2 := time.ParseInLocation("2006-01-02 15:04:05", n.ResolvedAt, time.Local)
		if err1 == nil && err2 == nil {
			if end.Sub(start) < time.Minute {
				row.ResolvedAfter = "under a minute"
			} else {
				row.ResolvedAfter = strings.TrimSuffix(humanizeAgo(start, end), " ago")
			}
		}
	}
	row.ManageText, row.ManageHref = notificationPageLink(n)
	row.SettingKey = notificationSettingKey(n)
	row.View = newNotifView(n, row.SettingKey)
	row.View.dropRepeated(n.Message)
	row.When = notificationWhen(n.Time, time.Now())
	if _, ok := notifServiceOf(strings.TrimSpace(n.Title)); ok && n.ResolvedAt != "" {
		row.View.Text = "Works again since " + notificationWhen(n.ResolvedAt, time.Now()) + ". The alarm said: " + row.View.Text
	}
	if until, snoozed := currentNotificationSnooze(n.Title); snoozed {
		row.Snoozed = true
		row.SnoozedUntil = until.Format("Jan 2, 15:04")
	} else if until, err := time.ParseInLocation(notificationTimeFormat, n.MutedUntil, time.Local); err == nil && until.After(time.Now()) && n.ResolvedAt == "" && !n.Unread() {
		row.Snoozed = true
		row.SnoozedUntil = until.Format("Jan 2, 15:04")
	}
	return row
}

// notificationPageLink points a notification at the OpenAdmin page where the admin can look into or fix it
func notificationPageLink(n Notification) (text, href string) {
	t := strings.TrimSpace(n.Title)
	if n.Source == resellerNotificationSource {
		return resellerNotificationLink(n)
	}
	if n.Source == newLookSource {
		return "See what you can turn on", "/settings/new-look"
	}
	if text, href = notificationActionLink(n.Source, t, n.Message); href != "" {
		return text, href
	}
	if who, ok := strings.CutPrefix(t, "Admin "); ok {
		if name, _, ok := strings.Cut(who, " accessed from new IP"); ok {
			return "View activity", "/administrators/activity/" + url.PathEscape(name)
		}
	}
	if who, ok := strings.CutPrefix(t, "User "); ok {
		if name, ok := strings.CutSuffix(who, " is close to the disk limit"); ok {
			return "View user", "/users/" + url.PathEscape(name)
		}
	}
	switch {
	case t == "New OpenPanel update is available":
		return "Update Now", "/settings/updates#update-now"
	case t == "OpenPanel update failed!", t == "OpenPanel update completed with errors":
		return "See the update log", "/settings/updates"
	case t == "A domain transfer was interrupted":
		return "See the domains", "/domains"
	case strings.Contains(t, " does not resolve to "):
		return "Set the domain", "/settings/general"
	case t == "Nameservers do not resolve to local IPs":
		return "Set the nameservers", "/settings/open-panel"
	case t == "DNSSEC zones could not be signed":
		return "DNS zones", "/domains/dns"
	case t == "Sentinel checks timed out!", t == "Sentinel checks did not finish":
		return "Open the terminal", "/terminal"
	case n.Category == "bandwidth":
		return "See the plans", "/plans"
	case t == "Rate limit reached":
		if hits := parseRateLimitedDomains(n); len(hits) == 1 {
			return "Rate limiting", rateLimitPageURL(hits[0].Domain)
		}
		return "Rate limiting", "/domains/ratelimit"
	case t == "Mail delivery problems":
		if strings.Contains(n.Message, "is not running") {
			return "Services", "/services"
		}
		return "Mail reports", "/emails/reports"
	case t == "Large mail queue!":
		return "Mail queue", "/emails/queue"
	case t == "Server IP is on a mail blocklist":
		return "Email deliverability", "/emails/deliverability"
	case strings.Contains(t, "SWAP"):
		return "Swap settings", "/server/swap"
	case t == "High CPU Usage!", t == "High Memory Usage!", t == "High System Load!":
		return "View processes", "/server/processes"
	case n.Details != nil && n.Details.Kind == "smart":
		return "Disk health", "/server/resource-usage#disk"
	case t == "Running out of Disk Space!", strings.HasPrefix(t, "OOM Alert"):
		return "Resource usage", "/server/resource-usage"
	case strings.HasPrefix(t, "High traffic from"), t == "Possible SYN flood", t == "High total connections":
		return "Firewall", "/security/firewall"
	case strings.HasPrefix(t, "Websites tried to send mail on port 25"):
		return "Scan for malware", "/security/imunify/"
	case t == "Suspicious SSH login detected":
		return "SSH settings", "/server/ssh"
	case strings.HasPrefix(t, "License expires"):
		return "License", "/license"
	case t == "Docker Image Update failed":
		return "Images", "/services/podman"
	case n.Category == "service":
		return "Services", "/services"
	}
	return "", ""
}

// notificationSettingKey is the /settings/notifications field that turns this alert off, its id on that page
func notificationSettingKey(n Notification) string {
	if n.Source != "" && n.Source != "sentinel" {
		if n.Source == resellerNotificationSource {
			return n.Category
		}
		if n.Source == "update" {
			return "update"
		}
		for _, a := range notifUserActionOrder {
			if a.Key == n.Source {
				return a.Key
			}
		}
		return ""
	}
	t := strings.TrimSpace(n.Title)
	switch {
	case t == "Rate limit reached":
		return "ratelimit"
	case t == "Mail delivery problems":
		return "mail"
	case t == "Server IP is on a mail blocklist":
		return "rbl"
	case strings.Contains(t, "SWAP"):
		return "swap"
	case t == "High CPU Usage!":
		return "cpu"
	case t == "High Memory Usage!":
		return "ram"
	case t == "High System Load!":
		return "load"
	case t == "Running out of Disk Space!":
		return "du"
	case strings.HasPrefix(t, "OOM Alert"):
		return "limit"
	case strings.HasPrefix(t, "High traffic from"), t == "Possible SYN flood", t == "High total connections":
		return "attack"
	case strings.HasPrefix(t, "Admin ") && strings.Contains(t, " accessed from new IP"):
		return "login"
	case t == "Suspicious SSH login detected":
		return "ssh"
	case t == "SYSTEM REBOOT!":
		return "reboot"
	case t == "New OpenPanel update is available":
		return "update"
	case n.Category == "dns":
		return "dns"
	case n.Details != nil && n.Details.Kind == "smart":
		return "smart"
	case t == "Large mail queue!":
		return "mail_queue"
	case strings.HasPrefix(t, "Websites tried to send mail on port 25"):
		return "smtp_block"
	case t == "High load from an account at its CPU limit":
		return "load"
	case n.Category == "service":
		return notificationServiceKey(t)
	}
	return ""
}

// notificationServiceKey is the switch of the service in the title, or the whole list when it's not one of those
func notificationServiceKey(title string) string {
	for _, s := range []struct{ prefix, key string }{
		{"OpenPanel ", "panel"}, {"openpanel container", "panel"}, {"admin service", "admin"}, {"caddy", "caddy"}, {"mariadb", "mysql"}, {"openpanel_mysql", "mysql"},
		{"phpmyadmin", "phpmyadmin"}, {"podman", "podman"}, {"openpanel_dns", "named"}, {"csf", "csf"},
	} {
		if strings.HasPrefix(strings.ToLower(title), strings.ToLower(s.prefix)) {
			return "service_" + s.key
		}
	}
	return "services"
}

// notificationActionLink covers the --action= events opencli, OpenPanel and OpenAdmin log through opencli sentinel
func notificationActionLink(action, title, message string) (text, href string) {
	quoted := quotedValues(message)
	first, last := "", ""
	if len(quoted) > 0 {
		first, last = quoted[0], quoted[len(quoted)-1]
	}
	switch {
	case action == "user_delete":
		return "Users", "/users"
	case action == "user_transfer":
		if rest, ok := strings.CutPrefix(title, "User "); ok {
			if name, _, ok := strings.Cut(rest, " transferred"); ok {
				return "View user", "/users/" + url.PathEscape(name)
			}
		}
		return "Users", "/users"
	case strings.HasPrefix(action, "user_"):
		name := first
		if action == "user_rename" {
			name = last
		}
		if name == "" {
			// fall through to the title checks
			return "", ""
		}
		return "View user", "/users/" + url.PathEscape(name)
	case strings.HasPrefix(action, "ftp_"):
		return "FTP", "/services/ftp"
	case action == "domains_delete":
		return "Domains", "/domains"
	case strings.HasPrefix(action, "domains_"):
		domain := first
		if domain == "" {
			// suspend/unsuspend and HSTS put the domain in the title instead
			f := strings.Fields(strings.TrimSuffix(strings.TrimSuffix(title, " suspended"), " unsuspended"))
			if len(f) > 0 {
				domain = f[len(f)-1]
			}
		}
		if domain == "" || !strings.Contains(domain, ".") {
			return "Domains", "/domains"
		}
		if action == "domains_ssl" {
			return "SSL", "/domains/" + url.PathEscape(domain) + "/ssl"
		}
		return "View owner", "/domains/" + url.PathEscape(domain)
	case strings.HasPrefix(action, "waf"):
		return "WAF", "/security/waf"
	case action == "admin_api":
		return "API settings", "/settings/api"
	case strings.HasPrefix(action, "reseller_"):
		return "Resellers", "/resellers"
	case action == "admin_port", action == "admin_status":
		return "", ""
	case strings.HasPrefix(action, "admin_"):
		return "Administrators", "/administrators"
	case strings.HasPrefix(action, "imunify"):
		return "ImunifyAV", "/security/imunify/"
	case action == "cluster":
		return "Cluster", "/server/cluster"
	case action == "docker_backup":
		return "See the backups", "/backups/user#runs"
	case action == "docker_update":
		return "Images", "/services/podman"
	case action == "update" && title == "Reboot required":
		return "Reboot", "/server/reboot"
	}
	return "", ""
}

// quotedValues returns the 'single quoted' bits of an action message, that's where usernames and domains go
func quotedValues(s string) []string {
	var out []string
	for {
		_, rest, ok := strings.Cut(s, "'")
		if !ok {
			return out
		}
		v, after, ok := strings.Cut(rest, "'")
		if !ok {
			return out
		}
		out = append(out, v)
		s = after
	}
}

// notificationLogLink sends update logs to the update log viewer and anything else (backups etc.) to the Log Viewer
func notificationLogLink(logFile string) (text, href string) {
	if filepath.Dir(logFile) == UpdateLogsDir {
		return "View update log", "/settings/updates/log/?log_name=" + url.QueryEscape(filepath.Base(logFile))
	}
	for name, path := range loadLogPaths() {
		if path == logFile {
			return "View log", "/services/logs?log_name=" + url.QueryEscape(name)
		}
	}
	return "View log", "/services/logs"
}

// readNotifications returns the parsed entries newest first, the same order the 1-indexed line numbers count in
type parsedNotifications struct {
	entries []Notification
	err     error
}

var notificationsCache fileCache[parsedNotifications]

// readNotifications is newest first, every page's unread badge calls it so the parse is reused until the log changes; callers must not modify the slice
func readNotifications() ([]Notification, error) { return readNotificationsOf(NotificationsLogPath) }

func readNotificationsOf(logPath string) ([]Notification, error) {
	p, ok := notificationsCache.get(logPath, func(string) parsedNotifications {
		entries, err := parseNotificationLines(logPath)
		return parsedNotifications{entries, err}
	})
	if !ok {
		// missing log, readNotificationLines creates it
		return parseNotificationLines(logPath)
	}
	return p.entries, p.err
}

func parseNotificationLines(logPath string) ([]Notification, error) {
	lines, err := readNotificationLines(logPath)
	if err != nil {
		return nil, err
	}
	out := make([]Notification, 0, len(lines))
	for i := len(lines) - 1; i >= 0; i-- {
		out = append(out, parseNotification(lines[i]))
	}
	return out, nil
}

// notificationsPerPage is how many entries /notifications shows unless ?per_page= says otherwise
const notificationsPerPage = 100

func orAll(v string) string {
	if v == "" {
		return "all"
	}
	return v
}

// notificationMatches is the search box and the three filter dropdowns of /notifications
func notificationMatches(e Notification, query, status, severity, category string) bool {
	if query != "" {
		summary, _, _ := strings.Cut(strings.TrimSpace(e.Message), "\n")
		if !strings.Contains(strings.ToLower(e.Title+" "+summary), strings.ToLower(query)) {
			return false
		}
	}
	switch status {
	case "unread":
		if !e.Unread() {
			return false
		}
	case "resolved":
		if e.ResolvedAt == "" {
			return false
		}
	}
	if severity != "" && severity != "all" {
		sev := e.Severity
		if sev != "critical" && sev != "warning" {
			sev = "info"
		}
		if sev != severity {
			return false
		}
	}
	return category == "" || category == "all" || e.Category == category
}

// ClusterNotifications is what the master shows for this server on its own /notifications
func ClusterNotifications() []cluster.NotificationBrief {
	entries, err := readNotifications()
	if err != nil {
		return nil
	}
	out := make([]cluster.NotificationBrief, 0, len(entries))
	for _, e := range entries {
		out = append(out, cluster.NotificationBrief{Time: e.Time, Severity: e.Severity, Title: e.Title, Message: e.Message, Unread: e.Unread()})
	}
	return out
}

func (n *Notifications) ServeView(w http.ResponseWriter, r *http.Request) {
	entries, err := readNotificationsOf(notificationsLogFor(r))
	if err != nil {
		http.Error(w, "NOTIFICATIONS - Error loading notifications: "+err.Error(), http.StatusOK)
		return
	}

	if r.URL.Query().Get("output") == "json" {
		writeJSON(w, entries)
		return
	}

	q := r.URL.Query()
	query := strings.TrimSpace(q.Get("q"))
	status, severity, category := q.Get("status"), q.Get("severity"), q.Get("category")
	perPage := notificationsPerPage
	if n, err := strconv.Atoi(q.Get("per_page")); err == nil && n > 0 && n <= 1000 {
		perPage = n
	}

	var found []int
	var counts notificationCounts
	seenCategory := map[string]bool{}
	var categories []string
	for i, e := range entries {
		counts.All++
		if e.Unread() {
			counts.Unread++
		}
		if e.ResolvedAt != "" {
			counts.Resolved++
		}
		switch e.Severity {
		case "critical":
			counts.Critical++
		case "warning":
			counts.Warning++
		default:
			counts.Info++
		}
		if e.Category != "" && !seenCategory[e.Category] {
			seenCategory[e.Category] = true
			categories = append(categories, e.Category)
		}
		if notificationMatches(e, query, status, severity, category) {
			// the index stays the position in the whole log, bulk actions key on it
			found = append(found, i)
		}
	}
	sort.Strings(categories)

	pausedUntil, isPaused := currentNotificationsPause()
	pausedUntilLabel := ""
	if isPaused {
		pausedUntilLabel = pausedUntil.Format("Jan 2, 15:04")
	}

	matched := len(found)
	totalPages := max(1, (matched+perPage-1)/perPage)
	page, _ := strconv.Atoi(q.Get("page"))
	page = min(max(page, 1), totalPages)
	// only the ones on this page are made into rows, that's the slow part
	var rows []notificationRow
	for _, i := range found[min((page-1)*perPage, matched):min(page*perPage, matched)] {
		rows = append(rows, newNotificationRow(entries[i], i+1))
	}
	pageURL := func(p int) string {
		v := url.Values{}
		for k, val := range map[string]string{"q": query, "status": status, "severity": severity, "category": category} {
			if val != "" && val != "all" {
				v.Set(k, val)
			}
		}
		if perPage != notificationsPerPage {
			v.Set("per_page", strconv.Itoa(perPage))
		}
		if p > 1 {
			v.Set("page", strconv.Itoa(p))
		}
		if len(v) == 0 {
			return "/notifications"
		}
		return "/notifications?" + v.Encode()
	}

	chrome := buildChrome(r, "Notifications")
	chrome.BulkActions = NotificationsBulkActions()
	webtemplates.Render(w, "notifications.html", notificationsPageData{
		Query: query, Status: orAll(status), Severity: orAll(severity), Category: orAll(category),
		Page: page, TotalPages: totalPages, PerPage: perPage, Matched: matched,
		PrevURL: pageURL(page - 1), NextURL: pageURL(page + 1),
		Chrome:                   chrome,
		Notifications:            rows,
		Counts:                   counts,
		Categories:               categories,
		NotificationsPaused:      isPaused,
		NotificationsPausedUntil: pausedUntilLabel,
		LastCheck:                lastSentinelCheck(time.Now()),
		Flashes:                  auth.PopFlashes(w, r, n.Sessions),
	})
}

func readNotificationLines(logPath string) ([]string, error) {
	raw, err := os.ReadFile(logPath)
	if err != nil {
		if os.IsNotExist(err) {
			_ = os.MkdirAll(filepath.Dir(logPath), 0750)
			_ = os.WriteFile(logPath, nil, 0644)
			return nil, nil
		}
		return nil, err
	}
	var lines []string
	for _, l := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(l) != "" {
			lines = append(lines, l)
		}
	}
	return lines, nil
}

func writeNotificationLines(logPath string, lines []string) error {
	var b strings.Builder
	for _, l := range lines {
		b.WriteString(l)
		b.WriteString("\n")
	}
	return safefile.Write(logPath, []byte(b.String()), 0644)
}

// line_number counts from 1 at the newest entry at the bottom
func (n *Notifications) HandleDelete(w http.ResponseWriter, r *http.Request) {
	lineNumber, _ := strconv.Atoi(r.PathValue("line_number"))
	logPath := notificationsLogFor(r)
	unlock := lockNotifications(logPath)
	defer unlock()
	lines, err := readNotificationLines(logPath)
	if err != nil {
		http.Error(w, "Log file not found", http.StatusBadRequest)
		return
	}

	if r.FormValue("command") == "delete_all" {
		lines = nil
	} else if idx := notificationLineIndex(r, lines, lineNumber); idx >= 0 {
		lines = append(lines[:idx], lines[idx+1:]...)
	} else {
		http.Error(w, "Invalid line number", http.StatusBadRequest)
		return
	}

	if err := writeNotificationLines(logPath, lines); err != nil {
		http.Error(w, "Error deleting notification: "+err.Error(), http.StatusInternalServerError)
		return
	}
	notificationDone(w, r)
}

// HandleMarkAsRead handles POST /notifications/mark_as_read/{line_number}.
func (n *Notifications) HandleMarkAsRead(w http.ResponseWriter, r *http.Request) {
	lineNumber, _ := strconv.Atoi(r.PathValue("line_number"))
	logPath := notificationsLogFor(r)
	unlock := lockNotifications(logPath)
	defer unlock()
	lines, err := readNotificationLines(logPath)
	if err != nil {
		http.Error(w, "Log file not found", http.StatusBadRequest)
		return
	}

	if r.FormValue("command") == "mark_all_as_read" {
		for i, l := range lines {
			lines[i] = markNotificationLineRead(l)
		}
	} else if idx := notificationLineIndex(r, lines, lineNumber); idx >= 0 {
		lines[idx] = markNotificationLineRead(lines[idx])
	} else {
		http.Error(w, "Invalid line number", http.StatusBadRequest)
		return
	}

	if err := writeNotificationLines(logPath, lines); err != nil {
		http.Error(w, "Error marking notification as read: "+err.Error(), http.StatusInternalServerError)
		return
	}
	notificationDone(w, r)
}

// HandleMarkAsUnread is the Undo next to an acknowledged notification
func (n *Notifications) HandleMarkAsUnread(w http.ResponseWriter, r *http.Request) {
	lineNumber, _ := strconv.Atoi(r.PathValue("line_number"))
	logPath := notificationsLogFor(r)
	unlock := lockNotifications(logPath)
	defer unlock()
	lines, err := readNotificationLines(logPath)
	if err != nil {
		http.Error(w, "Log file not found", http.StatusBadRequest)
		return
	}
	idx := notificationLineIndex(r, lines, lineNumber)
	if idx < 0 {
		http.Error(w, "Invalid line number", http.StatusBadRequest)
		return
	}
	lines[idx] = markNotificationLineUnread(lines[idx])
	if err := writeNotificationLines(logPath, lines); err != nil {
		http.Error(w, "Error marking notification as unread: "+err.Error(), http.StatusInternalServerError)
		return
	}
	notificationDone(w, r)
}

// notificationLineIndex goes by the id when the form has one, line numbers move when a new notification comes in
func notificationLineIndex(r *http.Request, lines []string, lineNumber int) int {
	if id := r.FormValue("id"); id != "" {
		for i := len(lines) - 1; i >= 0; i-- {
			if strings.Contains(lines[i], id) && parseNotification(lines[i]).ID == id {
				return i
			}
		}
		return -1
	}
	if lineNumber < 1 || lineNumber > len(lines) {
		return -1
	}
	return len(lines) - lineNumber
}

// notificationDone answers the page's own request without loading the whole list again
func notificationDone(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Requested-With") == "fetch" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	http.Redirect(w, r, "/notifications", http.StatusSeeOther)
}

// writes the flag sentinel.sh checks before sending alerts
func (n *Notifications) PauseNotifications(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	duration, ok := notificationsPauseDurations[r.PostFormValue("duration")]
	if !ok {
		auth.AddFlash(w, r, n.Sessions, "Invalid pause duration.", "error")
		http.Redirect(w, r, "/notifications", http.StatusSeeOther)
		return
	}
	until := time.Now().Add(duration).Unix()
	if err := os.WriteFile(NotificationsPauseFlagPath, []byte(strconv.FormatInt(until, 10)), 0644); err != nil {
		auth.AddFlash(w, r, n.Sessions, "Error pausing notifications.", "error")
	} else {
		auth.AddFlash(w, r, n.Sessions, "Notifications paused.", "success")
	}
	http.Redirect(w, r, "/notifications", http.StatusSeeOther)
}

// removes the pause flag so sentinel.sh sends alerts again right away
func (n *Notifications) ResumeNotifications(w http.ResponseWriter, r *http.Request) {
	os.Remove(NotificationsPauseFlagPath)
	auth.AddFlash(w, r, n.Sessions, "Notifications resumed.", "success")
	http.Redirect(w, r, "/notifications", http.StatusSeeOther)
}

// title of the notification at line_number, counted from the newest, so snooze doesn't need the raw title from the browser
func notificationTitleForLine(lineNumber int) (string, bool) {
	lines, err := readNotificationLines(NotificationsLogPath)
	if err != nil || lineNumber < 1 || lineNumber > len(lines) {
		return "", false
	}
	idx := len(lines) - lineNumber
	return parseNotification(lines[idx]).Title, true
}

// snoozes future alerts with this title, sentinel.sh already treats the same title as the same alert
func (n *Notifications) HandleSnooze(w http.ResponseWriter, r *http.Request) {
	lineNumber, _ := strconv.Atoi(r.PathValue("line_number"))
	title, ok := notificationTitleForLine(lineNumber)
	if !ok {
		http.Error(w, "Invalid line number", http.StatusBadRequest)
		return
	}

	r.ParseForm()
	duration, ok := notificationsPauseDurations[r.PostFormValue("duration")]
	if !ok {
		auth.AddFlash(w, r, n.Sessions, "Invalid snooze duration.", "error")
		http.Redirect(w, r, "/notifications", http.StatusSeeOther)
		return
	}
	until := time.Now().Add(duration).Unix()
	if err := os.WriteFile(notificationSnoozeFlagPath(title), []byte(strconv.FormatInt(until, 10)), 0644); err != nil {
		auth.AddFlash(w, r, n.Sessions, "Error snoozing this alert.", "error")
	} else {
		auth.AddFlash(w, r, n.Sessions, "This alert type is snoozed.", "success")
	}
	http.Redirect(w, r, "/notifications", http.StatusSeeOther)
}

// unmuteNotifications ends the quiet time an acknowledge gave this title
func unmuteNotifications(title string) {
	unlock := lockNotifications(NotificationsLogPath)
	defer unlock()
	lines, err := readNotificationLines(NotificationsLogPath)
	if err != nil {
		return
	}
	changed := false
	for i, l := range lines {
		if !strings.Contains(l, `"muted_until"`) || parseNotification(l).Title != title {
			continue
		}
		var m map[string]json.RawMessage
		if json.Unmarshal([]byte(l), &m) != nil {
			continue
		}
		delete(m, "muted_until")
		if out, err := json.Marshal(m); err == nil {
			lines[i], changed = string(out), true
		}
	}
	if !changed {
		return
	}
	if err := writeNotificationLines(NotificationsLogPath, lines); err != nil {
		log.Printf("unmute %q: %v", title, err)
	}
}

// removes the title's snooze flag so it can fire again right away
func (n *Notifications) HandleUnsnooze(w http.ResponseWriter, r *http.Request) {
	lineNumber, _ := strconv.Atoi(r.PathValue("line_number"))
	title, ok := notificationTitleForLine(lineNumber)
	if !ok {
		http.Error(w, "Invalid line number", http.StatusBadRequest)
		return
	}
	os.Remove(notificationSnoozeFlagPath(title))
	unmuteNotifications(title)
	auth.AddFlash(w, r, n.Sessions, "Alert unsnoozed.", "success")
	http.Redirect(w, r, "/notifications", http.StatusSeeOther)
}
