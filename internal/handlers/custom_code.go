// This file implements the custom CSS/JS/header/footer/dashboard-section editor (Enterprise only) plus the startup and after-update scripts.
// How-to Articles, Forbidden Usernames, Restricted Domains, PageSpeed API Key and the WordPress sets moved to /settings/open-panel but still live here since they share this file-backed storage and the JSON API.
package handlers

import (
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/license"
	"openadmin/internal/webtemplates"
)

// CustomCode bundles the /settings/custom-code handler.
type CustomCode struct {
	Sessions       *auth.Manager
	LicenseChecker *license.Checker // nil on Community
}

// which file each custom code field is saved to
var customCodeFilePaths = map[string]string{
	"custom_css":          "/etc/openpanel/openpanel/custom_code/custom.css",
	"custom_js":           "/etc/openpanel/openpanel/custom_code/custom.js",
	"in_header":           "/etc/openpanel/openpanel/custom_code/in_header.html",
	"in_footer":           "/etc/openpanel/openpanel/custom_code/in_footer.html",
	"post_update":         "/root/openpanel_run_after_update",
	"pre_startup":         "/etc/openpanel/openpanel/custom_code/run_on_startup",
	"custom_section":      "/etc/openpanel/openpanel/conf/custom_dashboard_section.json",
	"welcome_email":       "/etc/openpanel/openpanel/custom_code/welcome.html",
	"forbidden_usernames": "/etc/openpanel/openadmin/config/forbidden_usernames.txt",
	"restricted_domains":  "/etc/openpanel/openpanel/conf/domain_restriction.txt",
	"howto_guides":        "/etc/openpanel/openpanel/conf/knowledge_base_articles.json",
	"wp_themes":           "/etc/openpanel/wordpress/sets/themes.txt",
	"wp_plugins":          "/etc/openpanel/wordpress/sets/plugins.txt",
	"pagespeed_api_key":   "/etc/openpanel/openpanel/service/pagespeed.api",
}

// fixed field order since maps don't keep one
var customCodeFieldOrder = []string{
	"custom_css", "custom_js", "in_header", "in_footer", "post_update",
	"pre_startup", "custom_section", "welcome_email", "forbidden_usernames", "restricted_domains",
	"howto_guides", "wp_themes", "wp_plugins", "pagespeed_api_key",
}

// fields that need an active Enterprise license and a non-reseller to edit
var customCodeEnterpriseFields = map[string]bool{
	"custom_css":     true,
	"custom_js":      true,
	"in_header":      true,
	"in_footer":      true,
	"custom_section": true,
	"welcome_email":  true,
	"howto_guides":   true,
}

// the openpanel container never mounted /root, so a script saved there didn't run
var legacyStartupScriptPath = "/root/openpanel_run_on_startup"

// moveLegacyStartupScript copies the old /root startup script to the mounted path once
func moveLegacyStartupScript() {
	newPath := customCodeFilePaths["pre_startup"]
	if _, err := os.Stat(newPath); err == nil {
		return
	}
	old, err := os.ReadFile(legacyStartupScriptPath)
	if err != nil || len(old) == 0 {
		return
	}
	if err := os.MkdirAll(filepath.Dir(newPath), 0755); err == nil {
		_ = os.WriteFile(newPath, old, 0755)
	}
}

// one entry per line files, opencli reads them line by line and skipped a last line with no newline or a \r from the browser
var customCodeListFields = map[string]bool{"forbidden_usernames": true, "restricted_domains": true, "wp_plugins": true, "wp_themes": true}

// customCodeContent is what gets written for a field, list files get \n line ends and a final newline
func customCodeContent(key, value string) []byte {
	if !customCodeListFields[key] {
		return []byte(value)
	}
	value = strings.TrimRight(strings.ReplaceAll(value, "\r\n", "\n"), "\n")
	if value != "" {
		value += "\n"
	}
	return []byte(value)
}

var CustomCodeRestartFlagPath = "/root/openpanel_restart_needed"

// applyCustomCode reloads OpenPanel, a changed startup script needs a restart since it only runs when the container starts
func applyCustomCode(startupBefore string) {
	if now, _ := readFileOrEmpty(customCodeFilePaths["pre_startup"]); now != startupBefore {
		panelRestartNeeded(CustomCodeRestartFlagPath)
		return
	}
	applyPanelSettings(CustomCodeRestartFlagPath)
}

// active Enterprise license and not a reseller, openpanel-settings uses it too since howto_guides is on that form
func hasEnterpriseAccess(r *http.Request, checker *license.Checker) bool {
	if checker == nil || !checker.Valid() {
		return false
	}
	user := auth.CurrentUser(r)
	return user != nil && user.Role != "reseller"
}

// only the Enterprise fields (custom_css, custom_js, in_header, in_footer, custom_section, welcome_email, howto_guides) need the license and a non-reseller, the rest are open
func (c *CustomCode) ServeCustomCode(w http.ResponseWriter, r *http.Request) {
	moveLegacyStartupScript()
	if r.Method == http.MethodPost {
		r.ParseForm()

		enterpriseOK := hasEnterpriseAccess(r, c.LicenseChecker)
		startupBefore, _ := readFileOrEmpty(customCodeFilePaths["pre_startup"])
		for _, key := range customCodeFieldOrder {
			if !formHasKey(r, key) {
				continue
			}
			if customCodeEnterpriseFields[key] && !enterpriseOK {
				continue
			}
			if err := os.WriteFile(customCodeFilePaths[key], customCodeContent(key, r.PostFormValue(key)), 0644); err != nil {
				http.Error(w, "Internal Server Error", http.StatusInternalServerError)
				return
			}
		}

		applyCustomCode(startupBefore)

		_ = auth.AddFlash(w, r, c.Sessions, "Files updated successfully!", "success")
		if redirectAfterSave(w, r) {
			return
		}
	}

	fileContents := make(map[string]string, len(customCodeFieldOrder))
	for _, key := range customCodeFieldOrder {
		content, err := readFileOrEmpty(customCodeFilePaths[key])
		if err != nil {
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		fileContents[key] = content
	}

	if r.URL.Query().Get("output") == "json" {
		writeJSON(w, fileContents)
		return
	}

	data := map[string]interface{}{
		"CSRFToken":     csrf.Token(r),
		"Flashes":       auth.PopFlashes(w, r, c.Sessions),
		"HasEnterprise": hasEnterpriseAccess(r, c.LicenseChecker),
		"CustomCSS":     fileContents["custom_css"],
		"CustomJS":      fileContents["custom_js"],
		"InHeader":      fileContents["in_header"],
		"InFooter":      fileContents["in_footer"],
		"CustomSection": fileContents["custom_section"],
		"WelcomeEmail":  fileContents["welcome_email"],
		"PostUpdate":    fileContents["post_update"],
		"PreStartup":    fileContents["pre_startup"],
	}
	if err := webtemplates.Render(w, "settings_custom_code.html", mergeChrome(data, r, "Custom code")); err != nil {
		log.Printf("render settings_custom_code.html: %v", err)
	}
}
