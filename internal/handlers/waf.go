package handlers

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"html"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/config"
	"openadmin/internal/webtemplates"
)

// WAF bundles the /security/waf and /security/waf/rules handlers.
type WAF struct {
	Sessions *auth.Manager
	MySQL    *sql.DB
}

// WAFRulesDir is the hardcoded directory holding the CorazaWAF rule files.
var WAFRulesDir = "/etc/openpanel/caddy/coreruleset/rules/"

// nonzero exit is an error, swapped in tests
var wafRunOpenCLIRun = func(args ...string) error {
	return exec.Command("opencli", args...).Run()
}

// wafResolveRuleFile keeps filename inside rulesDir, the View link already passes an absolute path and filepath.Join would nest it, so that case is handled
func wafResolveRuleFile(rulesDir, filename string) (string, bool) {
	if filename == "" {
		return "", false
	}
	cleanRulesDir := filepath.Clean(rulesDir)
	var candidate string
	if filepath.IsAbs(filename) {
		candidate = filepath.Clean(filename)
	} else {
		candidate = filepath.Clean(filepath.Join(cleanRulesDir, filename))
	}
	if candidate != cleanRulesDir && !strings.HasPrefix(candidate, cleanRulesDir+string(os.PathSeparator)) {
		return "", false
	}
	return candidate, true
}

// ServeWAFViewRules handles GET /security/waf/view-rules.
func (wf *WAF) ServeWAFViewRules(w http.ResponseWriter, r *http.Request) {
	filename := r.URL.Query().Get("edit")
	if filename == "" {
		_ = auth.AddFlash(w, r, wf.Sessions, "Hacker? No filename provided in the query parameters.", "error")
		http.Redirect(w, r, "/security/waf/rules", http.StatusSeeOther)
		return
	}

	absPath, ok := wafResolveRuleFile(WAFRulesDir, filename)
	if !ok {
		_ = auth.AddFlash(w, r, wf.Sessions, "Hacker? Invalid file path", "error")
		http.Redirect(w, r, "/security/waf/rules", http.StatusSeeOther)
		return
	}

	if !strings.HasSuffix(filename, ".conf") && !strings.HasSuffix(filename, ".conf.disabled") {
		_ = auth.AddFlash(w, r, wf.Sessions, "Hacker? Invalid file extension. Only .conf and .conf.disabled files are allowed.", "error")
		http.Redirect(w, r, "/security/waf/rules", http.StatusSeeOther)
		return
	}

	content, err := os.ReadFile(absPath)
	if err != nil {
		_ = auth.AddFlash(w, r, wf.Sessions, "Error: rule file "+filename+" not found.", "error")
		http.Redirect(w, r, "/security/waf/rules", http.StatusSeeOther)
		return
	}

	w.Write([]byte("<pre>" + html.EscapeString(string(content)) + "</pre>"))
}

type wafRuleDetail struct {
	Name     string `json:"name"`
	Path     string `json:"path"`
	NumRules int    `json:"num_rules"`
	Status   string `json:"status"`
	Required bool   `json:"required"`
}

// wafRequiredRuleSets can't be disabled, 901 sets the allowed methods, HTTP versions and score thresholds every other rule reads, without it all requests get blocked
var wafRequiredRuleSets = map[string]bool{
	"REQUEST-901-INITIALIZATION": true,
}

func wafListRuleFiles() []string {
	entries, err := os.ReadDir(WAFRulesDir)
	if err != nil {
		return nil
	}
	var files []string
	for _, e := range entries {
		name := e.Name()
		// server-wide exclusions have their own section, toggling them like a rule set would be confusing
		if name == wafGlobalExclusionsName {
			continue
		}
		if strings.HasSuffix(name, ".conf") || strings.HasSuffix(name, ".conf.disabled") {
			files = append(files, name)
		}
	}
	sort.Strings(files)
	return files
}

func wafCountNonEmptyLines(path string) int {
	f, err := os.Open(path)
	if err != nil {
		return 0
	}
	defer f.Close()
	count := 0
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if strings.TrimSpace(scanner.Text()) != "" {
			count++
		}
	}
	return count
}

// ServeWAFRules handles GET/POST /security/waf/rules.
func (wf *WAF) ServeWAFRules(w http.ResponseWriter, r *http.Request) {
	ruleFiles := wafListRuleFiles()

	if r.Method == http.MethodPost {
		r.ParseForm()
		ruleName := r.PostFormValue("rule_name")
		action := r.PostFormValue("action")
		if ruleName == "" && wf.handleGlobalRulesPOST(w, r, action) {
			return
		}

		var matchedFile string
		for _, f := range ruleFiles {
			if strings.TrimSuffix(f, ".conf") == ruleName || strings.TrimSuffix(f, ".conf.disabled") == ruleName {
				matchedFile = f
				break
			}
		}

		if matchedFile != "" {
			rulePath := filepath.Join(WAFRulesDir, matchedFile)
			switch {
			case action == "off" && wafRequiredRuleSets[ruleName]:
				_ = auth.AddFlash(w, r, wf.Sessions, "Rules set "+ruleName+" can't be disabled, all other rules depend on it and every request would be blocked.", "error")
			case action == "off" && strings.HasSuffix(matchedFile, ".conf"):
				if err := os.Rename(rulePath, rulePath+".disabled"); err == nil {
					wafRulesReloadRun()
					_ = auth.AddFlash(w, r, wf.Sessions, "Rules set disabled. Restart Caddy to apply changes.", "success")
				} else {
					_ = auth.AddFlash(w, r, wf.Sessions, "Error: rules set "+ruleName+" was not changed: "+err.Error(), "error")
				}
			case action == "on" && strings.HasSuffix(matchedFile, ".conf.disabled"):
				// these always end in .conf.disabled so a plain suffix strip is enough
				newPath := strings.TrimSuffix(rulePath, ".disabled")
				if err := os.Rename(rulePath, newPath); err == nil {
					wafRulesReloadRun()
					_ = auth.AddFlash(w, r, wf.Sessions, "Rules set enabled. Restart Caddy to apply changes.", "success")
				} else {
					_ = auth.AddFlash(w, r, wf.Sessions, "Error: rules set "+ruleName+" was not changed: "+err.Error(), "error")
				}
			default:
				_ = auth.AddFlash(w, r, wf.Sessions, "Hacker! Invalid action.", "error")
			}
		} else {
			_ = auth.AddFlash(w, r, wf.Sessions, "rule_file is missing from the POST request.", "error")
		}

		http.Redirect(w, r, "/security/waf/rules", http.StatusSeeOther)
		return
	}

	rulesDetails := make([]wafRuleDetail, 0, len(ruleFiles))
	for _, f := range ruleFiles {
		path := filepath.Join(WAFRulesDir, f)
		var name, status string
		if strings.HasSuffix(f, ".conf.disabled") {
			name = strings.TrimSuffix(f, ".conf.disabled")
			status = "off"
		} else {
			name = strings.TrimSuffix(f, ".conf")
			status = "on"
		}
		rulesDetails = append(rulesDetails, wafRuleDetail{
			Name:     name,
			Path:     path,
			NumRules: wafCountNonEmptyLines(path),
			Status:   status,
			Required: wafRequiredRuleSets[name],
		})
	}

	if r.URL.Query().Get("output") == "json" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(rulesDetails)
		return
	}

	sortCol, sortDirection := readSort(r, wafRuleSortKeys)
	sortWAFRules(rulesDetails, sortCol, sortDirection)

	globalRules, globalTags := wafReadGlobalExclusions()
	webtemplates.Render(w, "security_coraza_rules.html", mergeChrome(map[string]interface{}{
		"SortCol":       sortCol,
		"SortDirection": sortDirection,
		"RulesDetails":  rulesDetails,
		"GlobalRules":   globalRules,
		"GlobalTags":    globalTags,
		"CSRFToken":     csrf.Token(r),
		"Flashes":       auth.PopFlashes(w, r, wf.Sessions),
		"BulkActions":   WAFRulesBulkActions(),
		"WAFTab":        "rules",
	}, r, "Web firewall rules"))
}

// wafModuleEnabled just looks for waf anywhere in openpanel.config, fragile but not security relevant
func wafModuleEnabled() bool {
	f, err := os.Open(config.OpenpanelConfigPath)
	if err != nil {
		return false
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if strings.Contains(strings.ToLower(scanner.Text()), "waf") {
			return true
		}
	}
	return false
}

// ServeWAFStatus handles GET/POST /security/waf.
func (wf *WAF) ServeWAFStatus(w http.ResponseWriter, r *http.Request) {
	status := "off"
	if wafModuleEnabled() {
		status = "on"
	}

	if r.Method == http.MethodPost {
		r.ParseForm()
		if wf.handleStatusAction(w, r, r.PostFormValue("action")) {
			return
		}
		enabledValue := strings.ToLower(r.PostFormValue("status"))
		switch enabledValue {
		case "yes":
			if status == "on" {
				_ = auth.AddFlash(w, r, wf.Sessions, "The module is already enabled; WAF will be enabled for any new domains.", "error")
			} else if err := wafRunOpenCLIRun("waf", "enable"); err != nil {
				_ = auth.AddFlash(w, r, wf.Sessions, "Failed to change WAF status: "+err.Error(), "error")
			} else {
				status = "on"
			}
		case "no":
			if status == "off" {
				_ = auth.AddFlash(w, r, wf.Sessions, "The module is already disabled; WAF will not be enabled for any new domains.", "error")
			} else if err := wafRunOpenCLIRun("waf", "disable", "-y"); err != nil {
				_ = auth.AddFlash(w, r, wf.Sessions, "Failed to change WAF status: "+err.Error(), "error")
			} else {
				status = "off"
			}
		}
	}

	ruleFiles := wafListRuleFiles()
	confCount, confDisabledCount, totalCount := 0, 0, 0
	for _, f := range ruleFiles {
		if strings.HasSuffix(f, ".conf.disabled") {
			confDisabledCount++
		} else {
			confCount++
		}
		totalCount++
	}

	if r.URL.Query().Get("output") == "json" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status":            status,
			"total_sets":        totalCount,
			"active_sets":       confCount,
			"inactive_sets":     confDisabledCount,
			"openpanel_ruleset": wafPatchesState(),
		})
		return
	}

	domains, owners := wf.wafAllDomains()
	modes := map[string]int{}
	for _, d := range domains {
		st, _ := wafReadDomainState(d)
		modes[st.Engine]++
	}
	// log tails and the git checks don't depend on each other
	var (
		report             wafLogReport
		behind             int
		checked            time.Time
		installed, pending []wafCommit
		wg                 sync.WaitGroup
	)
	wg.Go(func() { report = wafBuildReport(domains, owners, 0) })
	wg.Go(func() { behind, checked = wafPendingUpdates(false) })
	wg.Go(func() { installed = wafCRSHistory("1") })
	wg.Go(func() { pending = wafCRSPending("5") })
	wg.Wait()
	if len(report.Domains) > 5 {
		report.Domains = report.Domains[:5]
	}
	if len(report.Rules) > 5 {
		report.Rules = report.Rules[:5]
	}
	globalRules, globalTags := wafReadGlobalExclusions()
	checkedText := ""
	if !checked.IsZero() {
		checkedText = checked.Format("2006-01-02 15:04")
	}

	profiles := wf.wafProfileRows(domains)
	webtemplates.Render(w, "security_coraza_waf.html", mergeChrome(map[string]interface{}{
		"Status":          status,
		"Intro":           showIntro(r, "waf", status == "off", status == "on"),
		"ActiveSets":      confCount,
		"InactiveSets":    confDisabledCount,
		"TotalSets":       totalCount,
		"TotalDomains":    len(domains),
		"Modes":           modes,
		"Report":          report,
		"TailLines":       wafLogTailLines,
		"Profiles":        profiles,
		"MissingProfiles": countMissingProfiles(profiles),
		"Patches":         wafReadPatches(domains),
		"Installed":       installed,
		"Pending":         pending,
		"UpdatesBehind":   behind,
		"UpdatesChecked":  checkedText,
		"GlobalExcluded":  len(globalRules) + len(globalTags),
		"CSRFToken":       csrf.Token(r),
		"Flashes":         auth.PopFlashes(w, r, wf.Sessions),
		"WAFTab":          "overview",
	}, r, "Web firewall (Coraza)"))
}

// handleStatusAction runs the CRS update and profile download buttons on /security/waf, handled reports whether action was one of them
func (wf *WAF) handleStatusAction(w http.ResponseWriter, r *http.Request, action string) (handled bool) {
	var out string
	var err error
	var done string
	switch action {
	case "update":
		out, err = wafOpenCLIOutput("waf", "update")
		done = "OWASP CRS and app profiles updated."
	case "check_updates":
		if behind, _ := wafPendingUpdates(true); behind > 0 {
			_ = auth.AddFlash(w, r, wf.Sessions, "New WAF rule updates are available.", "success")
		} else {
			_ = auth.AddFlash(w, r, wf.Sessions, "WAF rules are up to date.", "success")
		}
		http.Redirect(w, r, "/security/waf", http.StatusSeeOther)
		return true
	case "patches_update":
		out, err = wafOpenCLIOutput("waf", "ruleset", "update")
		done = "OpenPanel Rule Set is up to date."
	case "patches_enable":
		out, err = wafOpenCLIOutput("waf", "ruleset", "enable")
		done = "OpenPanel Rule Set is on."
	case "patches_disable":
		out, err = wafOpenCLIOutput("waf", "ruleset", "disable")
		done = "OpenPanel Rule Set is off."
	case "install_profiles":
		out, err = wafOpenCLIOutput("waf", "plugins", "install")
		done = "Missing app profiles downloaded."
	case "redownload_profile":
		key := r.PostFormValue("profile")
		known := false
		for _, p := range wafProfileCatalog {
			known = known || p.Key == key
		}
		if !known {
			_ = auth.AddFlash(w, r, wf.Sessions, "Error: unknown app profile.", "error")
			http.Redirect(w, r, "/security/waf", http.StatusSeeOther)
			return true
		}
		out, err = wafRedownloadProfile(key)
		done = "App profile " + key + " downloaded again."
		if err == nil {
			wafRulesReloadRun()
		}
	default:
		return false
	}
	if err != nil {
		msg := "Error: " + err.Error()
		if out != "" {
			msg += ": " + wafFirstLines(out, 3)
		}
		_ = auth.AddFlash(w, r, wf.Sessions, msg, "error")
	} else {
		_ = auth.AddFlash(w, r, wf.Sessions, done, "success")
	}
	http.Redirect(w, r, "/security/waf", http.StatusSeeOther)
	return true
}
