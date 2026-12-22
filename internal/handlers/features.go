// This file implements per-plan (and per-reseller) feature-set management --
// the /features/ index (create/list feature sets) and /features/{plan}
// (enable/disable individual features within one set).
package handlers

import (
	"bufio"
	"database/sql"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"openadmin/internal/admindb"
	"openadmin/internal/auth"
	"openadmin/internal/webtemplates"
)

// Features bundles the /features* handlers.
type Features struct {
	MySQL    *sql.DB
	Sessions *auth.Manager
}

// feature set paths
var (
	FeaturesDir                      = "/etc/openpanel/openpanel/features/"
	FeaturesJSONPath                 = "/etc/openpanel/openadmin/config/features.json"
	FeaturesRedisSocketPath          = "/tmp/redis/redis.sock"
	FeaturesOpenpanelRestartFlagPath = "/root/openpanel_restart_needed"
)

// featuresCacheKeyPatterns are the openpanel redis cache keys that decide which plan and features a user gets: the user's plan, feature-set contents, a user's features.txt override, which set a plan points at, and the plan's upsell target. All need dropping when any of those change, or the user panel sees stale data for up to their TTL (24h).
var featuresCacheKeyPatterns = []string{
	"openpanel_cache_get_user_details_with_plan:*",
	"openpanel_cache_load_user_features:*",
	"openpanel_cache_load_features_for_plan_id:*",
	"openpanel_cache_get_feature_set_on_plan:*",
	"openpanel_cache_get_feature_set_name_by_plan_id:*",
	"openpanel_cache_query_plan_details_by_id:*",
}

// dropOpenpanelFeaturesCache clears every user's cached features so the user panel picks up changes right away, falling back to a reload of OpenPanel if redis can't be reached
func dropOpenpanelFeaturesCache() {
	if !invalidateOpenpanelUserFeaturesCacheRun() {
		applyPanelSettings(FeaturesOpenpanelRestartFlagPath)
	}
}

var featuresNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

// invalidateOpenpanelUserFeaturesCacheRun is injectable so tests never touch a real redis socket. It scans for and deletes every cache entry matching featuresCacheKeyPatterns, so a feature-set edit here takes effect immediately instead of waiting out the cache's TTL. This is broad (every user/plan, not just ones using the edited feature set) since matching which cached entries are actually affected isn't worth the complexity for an action admins take rarely - returns whether it succeeded, used to decide whether a full restart flag is needed as a fallback.
var invalidateOpenpanelUserFeaturesCacheRun = func() bool {
	conn, err := net.DialTimeout("unix", FeaturesRedisSocketPath, 2*time.Second)
	if err != nil {
		return false
	}
	defer conn.Close()
	if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return false
	}
	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))

	var keys []string
	for _, pattern := range featuresCacheKeyPatterns {
		cursor := "0"
		for {
			reply, err := respCommand(rw, "SCAN", cursor, "MATCH", pattern, "COUNT", "500")
			if err != nil {
				return false
			}
			pair, ok := reply.([]interface{})
			if !ok || len(pair) != 2 {
				return false
			}
			next, _ := pair[0].(string)
			found, _ := pair[1].([]interface{})
			for _, k := range found {
				if key, ok := k.(string); ok && key != "" {
					keys = append(keys, key)
				}
			}
			if next == "" || next == "0" {
				break
			}
			cursor = next
		}
	}

	if len(keys) == 0 {
		return true // nothing cached yet, nothing to invalidate
	}
	if _, err := respCommand(rw, append([]string{"DEL"}, keys...)...); err != nil {
		return false
	}
	return true
}

// /features/ with plan "" lists and creates sets, /features/{plan} shows and edits one set
func (f *Features) ServeFeatures(w http.ResponseWriter, r *http.Request) {
	plan := r.PathValue("plan")
	if plan != "" && !featuresNameRe.MatchString(plan) {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	currentUser := auth.CurrentUser(r)
	resellerDir := FeaturesDir + currentUser.Username + "/"

	var dirsToRead []string
	if currentUser.Role == "reseller" {
		dirsToRead = []string{resellerDir}
		os.MkdirAll(resellerDir, 0755)
	} else {
		dirsToRead = []string{FeaturesDir, resellerDir}
	}

	if plan == "" {
		f.serveIndex(w, r, currentUser, dirsToRead, resellerDir)
		return
	}
	f.servePlan(w, r, plan, currentUser, resellerDir)
}

func (f *Features) serveIndex(w http.ResponseWriter, r *http.Request, currentUser *admindb.User, dirsToRead []string, resellerDir string) {
	if r.Method == http.MethodPost {
		r.ParseForm()
		featureName := r.PostFormValue("feature_name")

		if featureName != "" && !featuresNameRe.MatchString(featureName) {
			auth.AddFlash(w, r, f.Sessions, "Invalid feature set name.", "danger")
			http.Redirect(w, r, "/features/", http.StatusSeeOther)
			return
		}
		if featureName == "" {
			auth.AddFlash(w, r, f.Sessions, "Name for feature set is required.", "danger")
			http.Redirect(w, r, "/features/", http.StatusSeeOther)
			return
		}

		filePath := FeaturesDir + featureName + ".txt"
		if currentUser.Role == "reseller" {
			filePath = resellerDir + featureName + ".txt"
		}

		if _, err := os.Stat(filePath); os.IsNotExist(err) {
			if err := os.WriteFile(filePath, []byte(""), 0644); err != nil {
				http.Error(w, "Internal Server Error", http.StatusInternalServerError)
				return
			}
			auth.AddFlash(w, r, f.Sessions, "Feature set created successfully.", "success")
		} else {
			auth.AddFlash(w, r, f.Sessions, "Feature set already exists.", "warning")
		}
		http.Redirect(w, r, "/features/", http.StatusSeeOther)
		return
	}

	// plain suffix check, a dir named *.txt would show up too but whatever
	var files []string
	for _, dir := range dirsToRead {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".txt") {
				files = append(files, strings.TrimSuffix(e.Name(), ".txt"))
			}
		}
	}

	if r.URL.Query().Get("output") == "json" {
		writeJSON(w, files)
		return
	}

	webtemplates.Render(w, "settings_features_index.html", mergeChrome(map[string]interface{}{
		"Files":   files,
		"Flashes": auth.PopFlashes(w, r, f.Sessions),
	}, r, "Feature manager"))
}

func (f *Features) servePlan(w http.ResponseWriter, r *http.Request, plan string, currentUser *admindb.User, resellerDir string) {
	configFilePath := FeaturesDir + plan + ".txt"
	if currentUser.Role == "reseller" {
		configFilePath = resellerDir + plan + ".txt"
	}

	if _, err := os.Stat(configFilePath); err != nil {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}

	if r.Method == http.MethodPost {
		r.ParseForm()

		if !formHasKey(r, "action") {
			// the buttons always send action, so only a broken hand-made request gets here
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		action := strings.ToLower(r.PostFormValue("action"))

		if action != "enable_all" && action != "disable_all" && action != "update" && action != "delete" {
			auth.AddFlash(w, r, f.Sessions, "Invalid action.", "danger")
			http.Redirect(w, r, "/features/"+plan, http.StatusSeeOther)
			return
		}

		switch action {
		case "update":
			// skip csrf_token and action, the update form sends action=update next to the checkboxes
			keys := make([]string, 0, len(r.PostForm))
			for k := range r.PostForm {
				if k == "csrf_token" || k == "action" {
					continue
				}
				keys = append(keys, k)
			}
			sort.Strings(keys)
			var b strings.Builder
			for _, k := range keys {
				b.WriteString(k + "\n")
			}
			if err := os.WriteFile(configFilePath, []byte(b.String()), 0644); err != nil {
				http.Error(w, "Internal Server Error", http.StatusInternalServerError)
				return
			}
			auth.AddFlash(w, r, f.Sessions, "Features updated successfully.", "success")

		case "disable_all":
			if err := os.WriteFile(configFilePath, []byte(""), 0644); err != nil {
				http.Error(w, "Internal Server Error", http.StatusInternalServerError)
				return
			}
			auth.AddFlash(w, r, f.Sessions, "All features disabled successfully.", "success")

		case "enable_all":
			rawFeatures, err := os.ReadFile(FeaturesJSONPath)
			if err != nil {
				http.Error(w, "Internal Server Error", http.StatusInternalServerError)
				return
			}
			var allFeatures []map[string]interface{}
			if err := json.Unmarshal(rawFeatures, &allFeatures); err != nil {
				http.Error(w, "Internal Server Error", http.StatusInternalServerError)
				return
			}
			allFeatures = withPluginFeatures(allFeatures)
			var b strings.Builder
			for _, feat := range allFeatures {
				name, _ := feat["name"].(string)
				b.WriteString(name + "\n")
			}
			if err := os.WriteFile(configFilePath, []byte(b.String()), 0644); err != nil {
				http.Error(w, "Internal Server Error", http.StatusInternalServerError)
				return
			}
			auth.AddFlash(w, r, f.Sessions, "All features enabled successfully.", "success")

		case "delete":
			if plan == "default" {
				auth.AddFlash(w, r, f.Sessions, "Error: default features set can not be deleted.", "error")
				http.Redirect(w, r, "/features/default", http.StatusSeeOther)
				return
			}
			inUse, err := f.checkIfFeatureInUse(plan)
			if err != nil {
				http.Error(w, "Internal Server Error", http.StatusInternalServerError)
				return
			}
			if inUse {
				auth.AddFlash(w, r, f.Sessions, fmt.Sprintf("Error: feature set %s can not be deleted as it is used by a hosting package.", plan), "error")
				http.Redirect(w, r, "/features/"+plan, http.StatusSeeOther)
				return
			}
			if _, err := os.Stat(configFilePath); err == nil {
				_ = os.Remove(configFilePath)
			}
			auth.AddFlash(w, r, f.Sessions, fmt.Sprintf("features set %s deleted successfully.", plan), "success")
			http.Redirect(w, r, "/features/", http.StatusSeeOther)
			return
		}

		dropOpenpanelFeaturesCache()
	}

	var enabledModules []string
	if raw, err := os.ReadFile(configFilePath); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if trimmed := strings.TrimSpace(line); trimmed != "" {
				enabledModules = append(enabledModules, trimmed)
			}
		}
	}

	rawFeatures, err := os.ReadFile(FeaturesJSONPath)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	var allFeatures []map[string]interface{}
	if err := json.Unmarshal(rawFeatures, &allFeatures); err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	allFeatures = withPluginFeatures(allFeatures)

	// Reuses the module-enablement helper from modules.go.
	moduleEnabled := modulesEnabledList(ModulesConfigFilePath)

	enabledSet := make(map[string]bool, len(enabledModules))
	for _, name := range enabledModules {
		enabledSet[name] = true
	}
	moduleEnabledSet := make(map[string]bool, len(moduleEnabled))
	for _, name := range moduleEnabled {
		moduleEnabledSet[name] = true
	}
	for _, feat := range allFeatures {
		name, _ := feat["name"].(string)
		feat["status"] = enabledSet[name]
		feat["module_enabled"] = moduleEnabledSet[name]
	}

	if r.URL.Query().Get("output") == "json" {
		writeJSON(w, map[string]interface{}{
			"enabled_modules": enabledModules,
			"features":        allFeatures,
		})
		return
	}

	owner := ""
	if currentUser.Role == "reseller" {
		owner = currentUser.Username
	}
	// only accounts this set applies to, a reseller's own copy goes for their users
	addUsageWarnings(f.MySQL, allFeatures, func(a usageAccount) bool {
		return a.featureSet == plan && FeatureSetPathForPlan(plan, a.owner) == configFilePath && (owner == "" || a.owner == owner)
	})
	webtemplates.Render(w, "settings_features_plan.html", mergeChrome(map[string]interface{}{
		"Plan":     plan,
		"Features": allFeatures,
		"Flashes":  auth.PopFlashes(w, r, f.Sessions),
	}, r, "Feature manager"))
}

// FeatureSetPathForPlan prefers the owning reseller's copy FeaturesDir/<owner>/<set>.txt over the top one
func FeatureSetPathForPlan(featureSet, owner string) string {
	if owner != "" {
		resellerPath := FeaturesDir + owner + "/" + featureSet + ".txt"
		if _, err := os.Stat(resellerPath); err == nil {
			return resellerPath
		}
	}
	return FeaturesDir + featureSet + ".txt"
}

// FeaturesForSet is every feature from FeaturesJSONPath with status and module_enabled, a missing config means none enabled
func FeaturesForSet(configFilePath string) ([]map[string]interface{}, error) {
	var enabled []string
	if raw, err := os.ReadFile(configFilePath); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if trimmed := strings.TrimSpace(line); trimmed != "" {
				enabled = append(enabled, trimmed)
			}
		}
	}

	rawFeatures, err := os.ReadFile(FeaturesJSONPath)
	if err != nil {
		return nil, err
	}
	var allFeatures []map[string]interface{}
	if err := json.Unmarshal(rawFeatures, &allFeatures); err != nil {
		return nil, err
	}

	moduleEnabled := modulesEnabledList(ModulesConfigFilePath)
	enabledSet := make(map[string]bool, len(enabled))
	for _, name := range enabled {
		enabledSet[name] = true
	}
	moduleEnabledSet := make(map[string]bool, len(moduleEnabled))
	for _, name := range moduleEnabled {
		moduleEnabledSet[name] = true
	}
	for _, feat := range allFeatures {
		name, _ := feat["name"].(string)
		feat["status"] = enabledSet[name]
		feat["module_enabled"] = moduleEnabledSet[name]
	}
	return allFeatures, nil
}

// checkIfFeatureInUse is true when a plan uses the set, so it can't be deleted then
func (f *Features) checkIfFeatureInUse(featureName string) (bool, error) {
	if f.MySQL == nil {
		return false, nil
	}
	var dummy int
	err := f.MySQL.QueryRow("SELECT 1 FROM plans WHERE feature_set = ? LIMIT 1", featureName).Scan(&dummy)
	if err == sql.ErrNoRows {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}
