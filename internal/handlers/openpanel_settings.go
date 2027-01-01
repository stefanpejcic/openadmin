package handlers

import (
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/config"
	"openadmin/internal/iplookup"
	"openadmin/internal/license"
	"openadmin/internal/safefile"
	"openadmin/internal/webtemplates"
)

// OpenpanelSettings bundles the /settings/open-panel handler.
type OpenpanelSettings struct {
	Sessions       *auth.Manager
	LicenseChecker *license.Checker // nil on Community
	// panel DB, only used to count sites for the PageSpeed hint
	MySQL *sql.DB
}

// raw file fields on this page, How-to Articles, Forbidden Usernames, Restricted Domains, PageSpeed key and default WP plugins/themes, same files and gating as customCodeFilePaths
var openpanelFileFields = []string{"howto_guides", "forbidden_usernames", "restricted_domains", "pagespeed_api_key", "wp_plugins", "wp_themes"}

var (
	OpenpanelSettingsConfigPath      = "/etc/openpanel/openpanel/conf/openpanel.config"
	OpenpanelSettingsRestartFlagPath = "/root/openpanel_restart_needed"
)

// keys that must be non-negative ints, the real form always sends them so only a hand-made POST hits the error
var openpanelIntFields = []string{
	"autopurge_trash",
	"mysql_startup_time", "mysql_import_max_size_gb",
	"filemanager_files_per_page",
	"filemanager_edit_size", "filemanager_view_size", "filemanager_download_size",
	"filemanager_upload_size", "filemanager_compress_max_time", "filemanager_download_max_time",
	"filemanager_extract_max_time",
	"max_login_records", "login_ratelimit", "login_blocklimit",
	"session_duration", "session_lifetime", "activity_items_per_page", "activity_lines_retention",
	"domains_per_page", "terminal_timeout", "resource_usage_retention",
	"resource_usage_items_per_page",
}

// plain string fields, everything not in openpanelIntFields and not the password_breach_check checkbox
var openpanelStringFields = []string{
	"brand_name", "logo", "logo_dark", "favicon", "ns1", "ns2", "ns3", "ns4",
	"menu_style", "template", "allow_user_theme", "avatar_type", "resource_usage_charts_mode", "password_reset", "password_strength",
	"permit_username_change_by_user", "permit_subdomain_sharing",
	"twofa_nag", "twofa_enforce", "how_to_guides", "onboarding", "found_a_bug_link", "ip_county_flag",
	"validate_ip_address_cookie",
	"mysql_restricted_usernames", "mysql_restricted_databases", "mysql_enforce_username_prefix",
	"filemanager_buttons_style", "filemanager_edit_extensions",
	"filemanager_image_extensions", "filemanager_archives_extensions",
	"logout_url",
	"public_ip_url", "country_url", "screenshots", "favicons", "temporary_links", "eol_url", "pagespeed_check",
	"captcha_provider", "recaptcha_site_key", "recaptcha_secret_key",
	"turnstile_site_key", "turnstile_secret_key", "custom_captcha_site_key",
	"applications_dashboard_items",
	"hidden_docker_apps", "docker_socket",
	"dns_record_types",
	"ai_provider", "ai_api_key", "ai_model", "ai_base_url", "ai_name", "ai_instructions",
	"ai_monthly_limit", "ai_max_tokens", "ai_reasoning_effort", "ai_actions",
	"wp_auto_update_core", "wp_auto_update_plugins", "wp_auto_update_themes", "wp_auto_update_lock",
}

type openpanelValidationKind int

const (
	openpanelEnum openpanelValidationKind = iota
	openpanelNonNegativeInt
	openpanelOneToHundred
	openpanelSpaceSeparatedList
	openpanelSpaceSeparatedExtensions
	openpanelOneToMax // options[0] is the max
	openpanelSingleLine
	openpanelOptionList // space-separated, each from options, at least one
	openpanelTemplateDir
	openpanelServiceURL // empty means our service
)

type openpanelRule struct {
	kind    openpanelValidationKind
	options []string
}

var openpanelValidValues = map[string]openpanelRule{
	"menu_style":                      {kind: openpanelEnum, options: []string{"classic", "modern"}},
	"avatar_type":                     {kind: openpanelEnum, options: []string{"gravatar", "icon", "letter"}},
	"resource_usage_charts_mode":      {kind: openpanelEnum, options: []string{"one", "two", "none"}},
	"activity_items_per_page":         {kind: openpanelNonNegativeInt},
	"login_ratelimit":                 {kind: openpanelNonNegativeInt},
	"login_blocklimit":                {kind: openpanelNonNegativeInt},
	"session_duration":                {kind: openpanelNonNegativeInt},
	"session_lifetime":                {kind: openpanelNonNegativeInt},
	"resource_usage_items_per_page":   {kind: openpanelNonNegativeInt},
	"resource_usage_retention":        {kind: openpanelNonNegativeInt},
	"max_login_records":               {kind: openpanelNonNegativeInt},
	"domains_per_page":                {kind: openpanelNonNegativeInt},
	"terminal_timeout":                {kind: openpanelNonNegativeInt},
	"autopurge_trash":                 {kind: openpanelNonNegativeInt},
	"mysql_startup_time":              {kind: openpanelNonNegativeInt},
	"mysql_import_max_size_gb":        {kind: openpanelNonNegativeInt},
	"mysql_restricted_usernames":      {kind: openpanelSpaceSeparatedList},
	"mysql_restricted_databases":      {kind: openpanelSpaceSeparatedList},
	"mysql_enforce_username_prefix":   {kind: openpanelEnum, options: []string{"yes", "no"}},
	"applications_dashboard_items":    {kind: openpanelSpaceSeparatedList},
	"hidden_docker_apps":              {kind: openpanelSpaceSeparatedList},
	"docker_socket":                   {kind: openpanelEnum, options: []string{"yes", "no"}},
	"dns_record_types":                {kind: openpanelOptionList, options: []string{"A", "AAAA", "CAA", "CNAME", "MX", "SRV", "TLSA", "TXT", "HTTPS", "SVCB", "NS", "SSHFP", "URI", "DMARC"}},
	"filemanager_buttons_style":       {kind: openpanelEnum, options: []string{"classic", "modern"}},
	"filemanager_files_per_page":      {kind: openpanelNonNegativeInt},
	"filemanager_edit_size":           {kind: openpanelNonNegativeInt},
	"filemanager_view_size":           {kind: openpanelNonNegativeInt},
	"filemanager_download_size":       {kind: openpanelNonNegativeInt},
	"filemanager_upload_size":         {kind: openpanelNonNegativeInt},
	"filemanager_compress_max_time":   {kind: openpanelNonNegativeInt},
	"filemanager_extract_max_time":    {kind: openpanelNonNegativeInt},
	"filemanager_download_max_time":   {kind: openpanelNonNegativeInt},
	"filemanager_edit_extensions":     {kind: openpanelSpaceSeparatedExtensions},
	"filemanager_image_extensions":    {kind: openpanelSpaceSeparatedExtensions},
	"filemanager_archives_extensions": {kind: openpanelSpaceSeparatedExtensions},
	"how_to_guides":                   {kind: openpanelEnum, options: []string{"yes", "no"}},
	"onboarding":                      {kind: openpanelEnum, options: []string{"yes", "no"}},
	"wp_auto_update_core":             {kind: openpanelEnum, options: []string{"false", "minor", "true"}},
	"wp_auto_update_plugins":          {kind: openpanelEnum, options: []string{"true", "false"}},
	"wp_auto_update_themes":           {kind: openpanelEnum, options: []string{"true", "false"}},
	"wp_auto_update_lock":             {kind: openpanelEnum, options: []string{"yes", "no"}},
	"twofa_nag":                       {kind: openpanelEnum, options: []string{"yes", "no"}},
	"twofa_enforce":                   {kind: openpanelEnum, options: []string{"yes", "no"}},
	"found_a_bug_link":                {kind: openpanelEnum, options: []string{"yes", "no"}},
	"ip_county_flag":                  {kind: openpanelEnum, options: []string{"yes", "no"}},
	"validate_ip_address_cookie":      {kind: openpanelEnum, options: []string{"yes", "no"}},
	"password_reset":                  {kind: openpanelEnum, options: []string{"yes", "no"}},
	"password_strength":               {kind: openpanelOneToHundred},
	"permit_subdomain_sharing":        {kind: openpanelEnum, options: []string{"yes", "no"}},
	"permit_username_change_by_user":  {kind: openpanelEnum, options: []string{"yes", "no"}},
	"captcha_provider":                {kind: openpanelEnum, options: []string{"google", "turnstile", "custom", "none"}},
	"ai_provider":                     {kind: openpanelEnum, options: []string{"openrouter", "openai", "anthropic", "custom"}},
	"ai_monthly_limit":                {kind: openpanelNonNegativeInt},
	"ai_actions":                      {kind: openpanelEnum, options: []string{"off", "read", "all"}},
	"ai_max_tokens":                   {kind: openpanelOneToMax, options: []string{"64000"}},
	"ai_reasoning_effort":             {kind: openpanelEnum, options: []string{"", "none", "minimal", "low", "medium", "high", "xhigh"}},
	"ai_name":                         {kind: openpanelSingleLine},
	"ai_instructions":                 {kind: openpanelSingleLine},
	"ai_model":                        {kind: openpanelSingleLine},
	"ai_base_url":                     {kind: openpanelSingleLine},
	"ai_api_key":                      {kind: openpanelSingleLine},
	"logout_url":                      {kind: openpanelSingleLine},
	"public_ip_url":                   {kind: openpanelServiceURL},
	"country_url":                     {kind: openpanelServiceURL},
	"screenshots":                     {kind: openpanelServiceURL},
	"favicons":                        {kind: openpanelServiceURL},
	"temporary_links":                 {kind: openpanelServiceURL},
	"eol_url":                         {kind: openpanelServiceURL},
	"pagespeed_check":                 {kind: openpanelEnum, options: []string{"yes", "key", "no"}},
	"template":                        {kind: openpanelTemplateDir},
	"allow_user_theme":                {kind: openpanelEnum, options: []string{"yes", "no"}},
}

var openpanelSpaceSeparatedListRe = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

// validateOpenpanelValue returns the value to store and ok, on failure the caller adds errMsg and keeps the old value
func validateOpenpanelValue(key, value string) (normalized string, ok bool, errMsg string) {
	rule, hasRule := openpanelValidValues[key]
	if !hasRule {
		return value, true, ""
	}

	switch rule.kind {
	case openpanelNonNegativeInt:
		n, err := strconv.Atoi(value)
		if err != nil || n < 0 {
			return "", false, fmt.Sprintf("Error: '%s' must be a non-negative integer for %s.", value, key)
		}
		return strconv.Itoa(n), true, ""

	case openpanelOneToHundred:
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 || n > 100 {
			return "", false, fmt.Sprintf("Error: '%s' must be an integer between 1 and 100 for %s.", value, key)
		}
		return strconv.Itoa(n), true, ""

	case openpanelOneToMax:
		max, _ := strconv.Atoi(rule.options[0])
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 || n > max {
			return "", false, fmt.Sprintf("Error: '%s' must be an integer between 1 and %d for %s.", value, max, key)
		}
		return strconv.Itoa(n), true, ""

	case openpanelSingleLine:
		// the config is key=value per line, a newline would break the file
		return strings.Join(strings.Fields(value), " "), true, ""

	case openpanelServiceURL:
		address := strings.TrimSpace(value)
		if key == iplookup.IPKey && iplookup.FixedIP(address) != "" {
			return iplookup.FixedIP(address), true, ""
		}
		if key == "screenshots" && address == "local" {
			return address, true, ""
		}
		if address != "" && !iplookup.ValidURL(address) {
			return "", false, fmt.Sprintf("Error: '%s' must be a full address that starts with http:// or https:// for %s.", value, key)
		}
		return address, true, ""

	case openpanelTemplateDir:
		name := strings.TrimSpace(value)
		if name == "" {
			return "", true, ""
		}
		if !validPanelThemeFolder(name) {
			return "", false, fmt.Sprintf("Error: '%s' is not a theme in %s for %s.", value, PanelThemesDir, key)
		}
		return name, true, ""

	case openpanelOptionList:
		items := strings.Fields(strings.ToUpper(value))
		if len(items) == 0 {
			return "", false, fmt.Sprintf("Error: choose at least one value for %s.", key)
		}
		for _, item := range items {
			if !slices.Contains(rule.options, item) {
				return "", false, fmt.Sprintf("Error: '%s' is not a valid value for %s.", item, key)
			}
		}
		return strings.Join(items, " "), true, ""

	case openpanelSpaceSeparatedList:
		items := strings.Fields(value)
		for _, item := range items {
			if !openpanelSpaceSeparatedListRe.MatchString(item) {
				return "", false, fmt.Sprintf("Error: '%s' must be a space-separated list of valid names for %s.", value, key)
			}
		}
		return strings.Join(items, " "), true, ""

	case openpanelSpaceSeparatedExtensions:
		extensions := strings.Fields(value)
		for _, ext := range extensions {
			if !openpanelSpaceSeparatedListRe.MatchString(ext) {
				return "", false, fmt.Sprintf("Error: '%s' must be space-separated valid file extensions for %s.", value, key)
			}
		}
		return strings.Join(extensions, " "), true, ""

	default: // enum
		for _, opt := range rule.options {
			if value == opt {
				return value, true, ""
			}
		}
		return "", false, fmt.Sprintf("Error: '%s' is not a valid value for %s.", value, key)
	}
}

// ini section a key belongs to
func openpanelSectionForKey(key string) string {
	switch key {
	case "brand_name", "logo", "logo_dark", "favicon", "ns1", "ns2", "ns3", "ns4", "logout_url":
		return "DEFAULT"
	}
	if strings.HasPrefix(key, "mysql_") {
		return "DATABASES"
	}
	if strings.HasPrefix(key, "filemanager_") || key == "autopurge_trash" {
		return "FILES"
	}
	if key == "terminal_timeout" || key == "menu_style" || key == "template" || key == "allow_user_theme" || key == "applications_dashboard_items" || key == "hidden_docker_apps" || key == iplookup.IPKey || key == iplookup.CountryKey || key == "screenshots" || key == "favicons" || key == "temporary_links" || key == "eol_url" || key == "pagespeed_check" {
		return "PANEL"
	}
	switch key {
	case "captcha_provider", "recaptcha_site_key", "recaptcha_secret_key",
		"turnstile_site_key", "turnstile_secret_key", "custom_captcha_site_key":
		return "CAPTCHA"
	case "validate_ip_address_cookie":
		return "SECURITY"
	case "docker_socket":
		return "DOCKER"
	}
	if strings.HasPrefix(key, "ai_") {
		return "AI"
	}
	return "USERS"
}

// only for the final render, unlike config.Load this strips quotes from values, on purpose
func loadOpenpanelConfigStripped(path string) config.Data {
	data := config.Data{}
	raw, err := os.ReadFile(path)
	if err != nil {
		return data
	}
	section := ""
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			section = strings.Trim(line, "[]")
			continue
		}
		if line == "" || !strings.Contains(line, "=") || section == "" {
			continue
		}
		key, value, _ := strings.Cut(line, "=")
		if data[section] == nil {
			data[section] = map[string]string{}
		}
		data[section][key] = strings.Trim(strings.TrimSpace(value), `"`)
	}
	return data
}

// ServeOpenpanelSettings handles GET/POST /settings/open-panel.
func (o *OpenpanelSettings) ServeOpenpanelSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		// the logo uploads make this a multipart form, ParseForm alone would leave every field empty
		if strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
			// a broken body leaves the form empty, the field checks below report it
			_ = r.ParseMultipartForm(4 * brandUploadMax)
		}
		r.ParseForm()

		configData := config.Load(OpenpanelSettingsConfigPath)
		brandBefore := brandKey(configData)
		var successMessages, errorMessages []string
		restartNeeded := false

		// numeric fields, missing, non-numeric or negative is a validation error and the old value stays
		for _, key := range openpanelIntFields {
			raw := r.PostFormValue(key)
			n, err := strconv.Atoi(raw)
			if err != nil {
				errorMessages = append(errorMessages, fmt.Sprintf("Error: '%s' must be a non-negative integer for %s.", raw, key))
				continue
			}
			if n < 0 {
				errorMessages = append(errorMessages, fmt.Sprintf("Error: '%d' must be a non-negative integer for %s.", n, key))
				continue
			}
			configData.Set(openpanelSectionForKey(key), key, strconv.Itoa(n))
		}

		// toggle always posts yes/no via a hidden input, so check the value not just presence
		breachCheckValue := "no"
		if formHasKey(r, "password_breach_check") && r.PostFormValue("password_breach_check") != "no" {
			breachCheckValue = "yes"
		}
		configData.Set(openpanelSectionForKey("password_breach_check"), "password_breach_check", breachCheckValue)

		for _, key := range openpanelStringFields {
			if !formHasKey(r, key) {
				continue
			}
			raw := r.PostFormValue(key)
			value, ok, errMsg := validateOpenpanelValue(key, raw)
			if !ok {
				errorMessages = append(errorMessages, errMsg)
				continue
			}
			// none is UI only, it's stored empty so anything checking "is it set" sees no provider
			if key == "captcha_provider" && value == "none" {
				value = ""
			}
			configData.Set(openpanelSectionForKey(key), key, value)
		}

		errorMessages = append(errorMessages, savePrivacyForm(r, config.Load(OpenpanelSettingsConfigPath), configData)...)

		// an uploaded logo wins over whatever url is in the text field
		for _, key := range brandUploadKeys {
			url, err := saveBrandUpload(r, key)
			if err != nil {
				errorMessages = append(errorMessages, fmt.Sprintf("Error: %s not uploaded, %s.", brandUploadLabels[key], err))
				continue
			}
			if url != "" {
				configData.Set(openpanelSectionForKey(key), key, url)
			}
		}

		// these go to their own files not openpanel.config, howto_guides needs Enterprise like on /settings/custom-code
		enterpriseOK := hasEnterpriseAccess(r, o.LicenseChecker)
		for _, key := range openpanelFileFields {
			if !formHasKey(r, key) {
				continue
			}
			if key == "howto_guides" && !enterpriseOK {
				continue
			}
			if err := safefile.Write(customCodeFilePaths[key], customCodeContent(key, r.PostFormValue(key)), 0644); err != nil {
				errorMessages = append(errorMessages, "Error saving configuration file.")
				continue
			}
			restartNeeded = true
		}

		// Save rewrites the whole file, comments are lost and blank lines between sections don't matter to any reader
		if err := config.Save(OpenpanelSettingsConfigPath, configData); err != nil {
			errorMessages = append(errorMessages, "Error saving configuration file.")
		} else {
			restartNeeded = true
			successMessages = append(successMessages, "Configuration saved successfully.")
			// a logo switched to a link or cleared leaves its old upload unused, the other logo keeps its own
			for _, key := range brandUploadKeys {
				if !strings.HasPrefix(configData.Get(openpanelSectionForKey(key), key, ""), "/brand/"+key+".") {
					removeBrandUploads(key)
				}
			}
			// a logo behind a link is downloaded, so not on every save of this page
			if brandKey(configData) != brandBefore {
				errorMessages = append(errorMessages, syncBrandApps(configData)...)
			}
			// menu_style also switches OpenAdmin's own menu, apply it right away
			SetMenuStyleFromConfig(OpenpanelSettingsConfigPath)
		}

		if msg, kind := saveWPProfilesForm(r); msg != "" {
			if kind == "success" {
				successMessages = append(successMessages, msg)
			} else {
				errorMessages = append(errorMessages, msg)
			}
		}

		if restartNeeded {
			applyPanelSettings(OpenpanelSettingsRestartFlagPath)
		}

		for _, m := range successMessages {
			auth.AddFlash(w, r, o.Sessions, m, "success")
		}
		for _, m := range errorMessages {
			auth.AddFlash(w, r, o.Sessions, m, "error")
		}
		if redirectAfterSave(w, r) {
			return
		}
	}

	// always reread from disk for the render, ignore what POST computed
	configData := loadOpenpanelConfigStripped(OpenpanelSettingsConfigPath)

	fileContents := make(map[string]string, len(openpanelFileFields))
	for _, key := range openpanelFileFields {
		content, err := readFileOrEmpty(customCodeFilePaths[key])
		if err != nil {
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		fileContents[key] = content
	}

	panelThemes := listPanelThemes()
	updates := themeUpdates(r.Context(), panelThemes)
	for i := range panelThemes {
		panelThemes[i].UpdateVersion = updates[panelThemes[i].Folder]
	}

	// the file manager works inside the openpanel container, so its size limits are compared to that container's RAM
	openpanelRAMGB := parseRAMLimitGB(readEnvGroups()["OPENPANEL"]["RAM"])

	webtemplates.Render(w, "settings_openpanel.html", mergeChrome(map[string]interface{}{
		"DNSModuleEnabled":   hasModule(modulesEnabledList(ModulesConfigFilePath), "dns"),
		"AIModuleEnabled":    hasModule(modulesEnabledList(ModulesConfigFilePath), "ai_assistant"),
		"AIUsage":            loadAIUsage(),
		"SMTPConfigured":     strings.TrimSpace(config.Load(config.OpenpanelConfigPath).Get("SMTP", "mail_server", "")) != "",
		"OpenpanelRAMMB":     int(openpanelRAMGB * 1024),
		"OpenpanelRAM":       formatLimit(openpanelRAMGB) + " GB",
		"MySQLCustomVersion": mysqlCustomVersion(),
		"PrivacyServices":    privacyRows(configData),
		"Facts":              otherServiceFacts,
		"UsageStats":         usageStatsValue(),
		"UsageShare":         usageShareValue(),
		"UsageOptedOut":      usageOptOuts(o.MySQL),
		"PageSpeedCheck":     pageSpeedCheck(configData),
		"RBLCheck":           rblSetting(),
		"SiteCount":          totalSites(defaultsSiteTypesRun(o.MySQL)),
		"ConfigData":         configData,
		"PanelThemes":        panelThemes,
		"DockerApps":         loadDockerAppChoices(),
		"DockerAppsPath":     DockerAppsTemplatePath,
		"AvailableThemes":    availableThemes(r.Context(), panelThemes),
		"PanelThemeInvalid":  configData.Get("PANEL", "template", "") != "" && !validPanelThemeFolder(configData.Get("PANEL", "template", "")),
		"PanelThemesDir":     PanelThemesDir,
		"CSRFToken":          csrf.Token(r),
		"Flashes":            auth.PopFlashes(w, r, o.Sessions),
		"HasEnterprise":      hasEnterpriseAccess(r, o.LicenseChecker),
		"HowtoGuides":        fileContents["howto_guides"],
		"ForbiddenUsers":     fileContents["forbidden_usernames"],
		"RestrictedDomains":  fileContents["restricted_domains"],
		"PagespeedAPIKey":    fileContents["pagespeed_api_key"],
		"WPPlugins":          fileContents["wp_plugins"],
		"WPThemes":           fileContents["wp_themes"],
		"WPProfiles":         listWPProfiles(),
	}, r, "OpenPanel Settings"))
}

// mysqlCustomVersion is the MYSQL_VERSION tag new users get when it isn't latest, the first start has to pull that image
func mysqlCustomVersion() string {
	raw, err := os.ReadFile(DefaultsEnvPath)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || strings.TrimSpace(k) != "MYSQL_VERSION" {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)
		if v == "" || v == "latest" {
			return ""
		}
		return v
	}
	return ""
}

// pageSpeedCheck is yes, key (only websites with an API key) or no, a missing setting is yes
func pageSpeedCheck(cfg config.Data) string {
	switch v := cfg.Get("PANEL", "pagespeed_check", ""); {
	case v == "key":
		return v
	case iplookup.Off(v):
		return "no"
	}
	return "yes"
}

// ServeServerCountry is the country of the server's own IP, for the flag preview in the tooltip
func ServeServerCountry(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]string{"country": countryCodeForIP(chromeSite.PublicIP)})
}
