// This file reads the usage counts the user panel saves when usage stats are on.
package handlers

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"openadmin/internal/auth"
	"openadmin/internal/config"
)

// vars for tests
var (
	UsageStatsDir     = "/etc/openpanel/openpanel/usage"
	usageStatsHomeDir = "/home/"
	// what opencli usage-report remembers, the panel can't write here
	UsageReportDir     = "/etc/openpanel/openadmin/usage-report"
	setUsageStatsRun   = func(value string) { _ = exec.Command("opencli", "config", "update", "usage_stats", value).Run() }
	savedUsageStatsRun = func() bool {
		return config.Load(config.OpenpanelConfigPath).Get("PANEL", "usage_stats", "off") == "on"
	}
	setUsageShareRun = func(value string) { _ = exec.Command("opencli", "config", "update", "usage_stats_share", value).Run() }
	// on, off or "" while the admin hasn't chosen
	savedUsageShareRun = func() string {
		return strings.TrimSpace(config.Load(config.OpenpanelConfigPath).Get("PANEL", "usage_stats_share", ""))
	}
	// the report opencli would send, without sending it
	usageReportPreviewRun = func(ctx context.Context) ([]byte, error) {
		return exec.CommandContext(ctx, "opencli", "usage-report", "--dry-run").Output()
	}
)

// usageStatsOptOutFile is what the panel puts in the account's home when it opts out
const usageStatsOptOutFile = "analytics.optout"

// parts of every page, not something an admin can judge by its use
var usageNotShown = map[string]bool{"dashboard": true, "helpers": true, "search": true, "favorites": true}

func usageStatsOn() bool { return savedUsageStatsRun() }

func usageStatsValue() string {
	if usageStatsOn() {
		return "on"
	}
	return "off"
}

// saveUsageStats is true when the setting changed, the panel reads it when it starts
func saveUsageStats(value string) bool {
	if (value != "on" && value != "off") || value == usageStatsValue() {
		return false
	}
	setUsageStatsRun(value)
	return true
}

func usageShareValue() string {
	if usageStatsOn() && savedUsageShareRun() == "on" {
		return "on"
	}
	return "off"
}

// saveUsageShare is true when the choice changed, sharing ends with the stats so it never resumes by itself
func saveUsageShare(stats, share string) bool {
	saved := savedUsageShareRun()
	switch {
	case stats == "off" && saved == "on":
		share = "off"
	case stats != "on" || (share != "on" && share != "off") || share == saved:
		return false
	}
	setUsageShareRun(share)
	return true
}

// UsageNoticeSeenFile exists once an administrator answered the notice on the dashboard
var UsageNoticeSeenFile = "/etc/openpanel/openadmin/config/usage_notice_seen"

// showUsageNotice: sharing is on by default, so the dashboard says it until an administrator answers
func showUsageNotice() bool {
	if _, err := os.Stat(UsageNoticeSeenFile); err == nil {
		return false
	}
	return usageShareValue() == "on"
}

// usageNotice is the notice with the current choices, Customize shows them
type usageNotice struct {
	PrivacyServices []privacyService
	Facts           map[string]serviceFacts
}

// usageNoticeFor: resellers never see it, it lists only what is sent to us, other services are in Settings > OpenPanel > Privacy
func usageNoticeFor(admin bool) *usageNotice {
	if !admin || !showUsageNotice() {
		return nil
	}
	return &usageNotice{PrivacyServices: ourServices(loadOpenpanelConfigStripped(OpenpanelSettingsConfigPath)), Facts: otherServiceFacts}
}

// saveUsageNotice saves what was chosen under Customize, services that weren't in the form stay as they are
func saveUsageNotice(r *http.Request) []string {
	// savePrivacyForm looks in both
	post := func(field, value string) { r.PostForm.Set(field, value); r.Form.Set(field, value) }
	before, cfg := config.Load(OpenpanelSettingsConfigPath), config.Load(OpenpanelSettingsConfigPath)
	ours := ourServices(loadOpenpanelConfigStripped(OpenpanelSettingsConfigPath))
	for _, s := range privacyServices {
		field := "privacy_" + s.Key
		if !slices.Contains(r.PostForm["shown"], s.Key) || !slices.ContainsFunc(ours, func(o privacyService) bool { return o.Key == s.Key }) {
			r.PostForm.Del(field)
			r.Form.Del(field)
			continue
		}
		// an unchecked box isn't in the form
		if r.PostFormValue(field) != "yes" {
			post(field, "no")
		}
	}
	r.PostForm.Del("privacy_rbl")
	r.Form.Del("privacy_rbl")
	post("usage_stats", usageStatsValue())
	errs := savePrivacyForm(r, before, cfg)
	if err := config.Save(OpenpanelSettingsConfigPath, cfg); err != nil {
		return append(errs, "Error saving configuration file.")
	}
	applyPanelSettings(OpenpanelSettingsRestartFlagPath)
	return errs
}

// forgetUsageID removes the random ID, turned on again this is a new, unrelated server
func forgetUsageID() {
	_ = os.Remove(filepath.Join(UsageReportDir, "install_id"))
	_ = os.Remove(filepath.Join(UsageReportDir, "sent"))
}

// HandleUsageConsent handles POST /dashboard/usage-consent, the answer to the notice
func (g *General) HandleUsageConsent(w http.ResponseWriter, r *http.Request) {
	share := r.PostFormValue("share")
	if share != "on" && share != "off" && share != "custom" {
		http.Error(w, "share has to be on, off or custom", http.StatusBadRequest)
		return
	}
	if share == "custom" {
		errs := saveUsageNotice(r)
		for _, e := range errs {
			_ = auth.AddFlash(w, r, g.Sessions, e, "error")
		}
		if len(errs) == 0 {
			if err := os.WriteFile(UsageNoticeSeenFile, nil, 0o600); err != nil {
				log.Printf("usage stats: %v", err)
			}
			_ = auth.AddFlash(w, r, g.Sessions, "Your choices are saved. You can change them in Settings > OpenPanel > Privacy.", "success")
		}
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}
	if share == "off" {
		setUsageShareRun(share)
		forgetUsageID()
	}
	if usageShareValue() != share {
		_ = auth.AddFlash(w, r, g.Sessions, "Your choice could not be saved. Try again or change it in Settings > OpenPanel > Privacy.", "error")
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}
	if err := os.WriteFile(UsageNoticeSeenFile, nil, 0o600); err != nil {
		log.Printf("usage stats: %v", err)
	}
	if share == "off" {
		_ = auth.AddFlash(w, r, g.Sessions, "Nothing will be shared. You can turn it on again in Settings > OpenPanel > Privacy.", "success")
	}
	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

// ServeUsageReportPreview handles GET /settings/general/usage-report
func (g *General) ServeUsageReportPreview(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	out, err := usageReportPreviewRun(ctx)
	if err != nil {
		w.WriteHeader(http.StatusBadGateway)
		out = []byte("The report could not be made. Run opencli usage-report --dry-run to see why.")
	}
	_, _ = w.Write(out)
}

// usageDay is feature > user id > session, jwt, mcp_token or ai_assistant > uses, writes, errors
type usageDay map[string]map[string]map[string][3]int

var usageDays fileCache[usageDay]

func readUsageDay(date string) (usageDay, bool) {
	return usageDays.get(filepath.Join(UsageStatsDir, date+".json"), func(path string) usageDay {
		raw, err := readPanelFile(path)
		if err != nil {
			return nil
		}
		var d usageDay
		if err := json.Unmarshal(raw, &d); err != nil {
			log.Printf("usage stats: %s: %v", path, err)
			return nil
		}
		return d
	})
}

// readPanelFile doesn't follow links, the panel owns that folder and this runs as root
func readPanelFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return io.ReadAll(io.LimitReader(f, 64<<20))
}

type usageAccount struct {
	name, owner, featureSet string
	optedOut                bool
}

// usageAccounts is every account by id, opted out ones too so they can be left out and counted
func usageAccounts(db *sql.DB) (map[string]usageAccount, error) {
	rows, err := db.Query(`SELECT u.id, u.username, u.server, COALESCE(u.owner, ''), COALESCE(p.feature_set, '')
		FROM users u LEFT JOIN plans p ON u.plan_id = p.id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]usageAccount{}
	for rows.Next() {
		var id, server string
		var a usageAccount
		if err := rows.Scan(&id, &a.name, &server, &a.owner, &a.featureSet); err != nil {
			return nil, err
		}
		a.name = stripSuspendedPrefix(a.name)
		if server != "" {
			a.optedOut = usageOptedOut(server)
		}
		out[id] = a
	}
	return out, rows.Err()
}

func usageOptedOut(server string) bool {
	_, err := os.Lstat(filepath.Join(usageStatsHomeDir, filepath.Base(server), usageStatsOptOutFile))
	return err == nil
}

// usageOptOuts names the accounts that opted out, nil when none did
func usageOptOuts(db *sql.DB) []string {
	if db == nil {
		return nil
	}
	accounts, err := usageAccounts(db)
	if err != nil {
		return nil
	}
	return optedOutNames(accounts, nil)
}

func optedOutNames(accounts map[string]usageAccount, keep func(usageAccount) bool) []string {
	var out []string
	for _, a := range accounts {
		if a.optedOut && (keep == nil || keep(a)) {
			out = append(out, a.name)
		}
	}
	slices.Sort(out)
	return out
}

type featureUse struct {
	Name, Title          string
	Users                []string
	Uses, Writes, Errors int
}

// usageReport adds up the days of a period
type usageReport struct {
	// days with counts, fewer than asked when it was turned on later
	Days     int
	Features []featureUse
	// accounts that opened anything
	Active   int
	OptedOut []string
}

// usageBetween adds up the days from first to last, nil when nothing was collected or the accounts can't be read
func usageBetween(db *sql.DB, first, last time.Time, keep func(usageAccount) bool) *usageReport {
	if db == nil {
		return nil
	}
	var days []usageDay
	for d := first; !d.After(last); d = d.AddDate(0, 0, 1) {
		if day, ok := readUsageDay(d.Format(time.DateOnly)); ok && day != nil {
			days = append(days, day)
		}
	}
	if len(days) == 0 {
		return nil
	}
	accounts, err := usageAccounts(db)
	if err != nil {
		log.Printf("usage stats: accounts: %v", err)
		return nil
	}

	out := &usageReport{Days: len(days), OptedOut: optedOutNames(accounts, keep)}

	byName := map[string]*featureUse{}
	active := map[string]bool{}
	for _, day := range days {
		for feature, users := range day {
			if usageNotShown[feature] {
				continue
			}
			for id, vias := range users {
				// deleted accounts have no row anymore
				a, ok := accounts[id]
				if !ok || a.optedOut || (keep != nil && !keep(a)) {
					continue
				}
				f := byName[feature]
				if f == nil {
					f = &featureUse{Name: feature}
					byName[feature] = f
				}
				uses := 0
				for _, n := range vias {
					uses += n[0]
					f.Writes += n[1]
					f.Errors += n[2]
				}
				f.Uses += uses
				// only a crash or a refused request, nobody got to use it
				if uses == 0 {
					continue
				}
				if !slices.Contains(f.Users, a.name) {
					f.Users = append(f.Users, a.name)
				}
				active[id] = true
			}
		}
	}
	out.Active = len(active)

	titles := featureTitles()
	for _, f := range byName {
		slices.Sort(f.Users)
		f.Title = cmp.Or(titles[f.Name], f.Name)
		out.Features = append(out.Features, *f)
	}
	slices.SortFunc(out.Features, func(a, b featureUse) int {
		return cmp.Or(cmp.Compare(len(b.Users), len(a.Users)), cmp.Compare(b.Uses, a.Uses), cmp.Compare(a.Title, b.Title))
	})
	return out
}

// usageLastDays is today and the days before it, n in all
func usageLastDays(db *sql.DB, n int, keep func(usageAccount) bool) *usageReport {
	now := time.Now()
	return usageBetween(db, now.AddDate(0, 0, 1-n), now, keep)
}

// featureTitles is the name an admin knows a feature by, plugins included
func featureTitles() map[string]string {
	// modules the panel counts that have no line in features.json
	out := map[string]string{"websites": "Websites", "imunifyav": "ImunifyAV", "email_track": "Track Delivery", "bot_control": "Bot control", "dotnet": ".NET", "gavran": "Gavran", "php_snuffleupagus": "Snuffleupagus"}
	for _, f := range allPanelFeatures() {
		name, _ := f["name"].(string)
		title, _ := f["title"].(string)
		out[name] = title
	}
	return out
}

func allPanelFeatures() []map[string]interface{} {
	raw, err := os.ReadFile(ModulesFeaturesJSONPath)
	if err != nil {
		return nil
	}
	var all []map[string]interface{}
	if json.Unmarshal(raw, &all) != nil {
		return nil
	}
	return withPluginFeatures(all)
}

func countOf(n int, unit string) string {
	if n == 1 {
		return "1 " + unit
	}
	return fmt.Sprintf("%d %ss", n, unit)
}

const usageWarningDays = 7

// addUsageWarnings puts a "usage" sentence on each feature that accounts used lately, shown when it's switched off
func addUsageWarnings(db *sql.DB, features []map[string]interface{}, keep func(usageAccount) bool) {
	if !usageStatsOn() {
		return
	}
	u := usageLastDays(db, usageWarningDays, keep)
	if u == nil {
		return
	}
	byName := map[string]featureUse{}
	for _, f := range u.Features {
		byName[f.Name] = f
	}
	for _, f := range features {
		name, _ := f["name"].(string)
		if use, ok := byName[name]; ok && len(use.Users) > 0 {
			f["usage"] = usageWarning(use.Users, len(u.OptedOut), u.Days)
		}
	}
}

// usageWarning names at most five users, like "This feature was used by 6 users (a, b, c, d, e and 1 more) in the last 7 days."
func usageWarning(users []string, optedOut, days int) string {
	names, more := users, ""
	if len(users) > 5 {
		names, more = users[:5], fmt.Sprintf(" and %d more", len(users)-5)
	}
	when := "in the last day"
	if days > 1 {
		when = fmt.Sprintf("in the last %d days", days)
	}
	s := fmt.Sprintf("This feature was used by %s (%s%s) %s.", countOf(len(users), "user"), strings.Join(names, ", "), more, when)
	if optedOut > 0 {
		s += " " + optedOutText(optedOut)
	}
	return s
}

func optedOutText(n int) string {
	if n == 1 {
		return "1 user has opted out of usage stats."
	}
	return fmt.Sprintf("%d users have opted out of usage stats.", n)
}

// top is the n features most accounts used
func (u *usageReport) top(n int) []featureUse {
	var out []featureUse
	for _, f := range u.Features {
		if len(f.Users) > 0 && len(out) < n {
			out = append(out, f)
		}
	}
	return out
}

// summaryUsage is what accounts used on the day of a daily summary
type summaryUsage struct {
	Active, OptedOut int
	Features         []summaryFeatureUse
	// features that failed that day
	Failing []summaryFeatureUse
}

type summaryFeatureUse struct {
	Title                 string
	Users, Writes, Errors int
}

func summaryUsageFor(db *sql.DB, d time.Time) *summaryUsage {
	u := usageBetween(db, d, d, nil)
	if u == nil || len(u.Features) == 0 {
		return nil
	}
	out := &summaryUsage{Active: u.Active, OptedOut: len(u.OptedOut)}
	row := func(f featureUse) summaryFeatureUse {
		return summaryFeatureUse{Title: f.Title, Users: len(f.Users), Writes: f.Writes, Errors: f.Errors}
	}
	for _, f := range u.top(8) {
		out.Features = append(out.Features, row(f))
	}
	for _, f := range u.Features {
		if f.Errors > 0 && len(out.Failing) < 8 {
			out.Failing = append(out.Failing, row(f))
		}
	}
	slices.SortStableFunc(out.Failing, func(a, b summaryFeatureUse) int { return cmp.Compare(b.Errors, a.Errors) })
	return out
}
