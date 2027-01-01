package handlers

import (
	"database/sql"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"openadmin/internal/config"

	"openadmin/internal/admindb"
	"openadmin/internal/auth"
)

func withScratchOpenpanelSettingsPaths(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	origConfig, origFlag := OpenpanelSettingsConfigPath, OpenpanelSettingsRestartFlagPath
	OpenpanelSettingsConfigPath = filepath.Join(dir, "openpanel.config")
	OpenpanelSettingsRestartFlagPath = filepath.Join(dir, "openpanel_restart_needed")
	t.Cleanup(func() {
		OpenpanelSettingsConfigPath, OpenpanelSettingsRestartFlagPath = origConfig, origFlag
	})
}

func newOpenpanelSettingsTestServer(t *testing.T, o *OpenpanelSettings) (*httptest.Server, *http.Client) {
	t.Helper()
	dir := t.TempDir()
	origPath := admindb.Path
	admindb.Path = filepath.Join(dir, "users.db")
	t.Cleanup(func() { admindb.Path = origPath })

	db, err := admindb.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	hash, _ := auth.GeneratePasswordHash("pw")
	db.CreateUser("caller", hash, "admin")
	caller, err := db.UserByUsername("caller")
	if err != nil {
		t.Fatal(err)
	}

	sessions := auth.NewManager("test-secret", false)
	o.Sessions = sessions

	mux := http.NewServeMux()
	mux.HandleFunc("GET /settings/open-panel", o.ServeOpenpanelSettings)
	mux.HandleFunc("POST /settings/open-panel", o.ServeOpenpanelSettings)
	mux.HandleFunc("/login-as", func(w http.ResponseWriter, r *http.Request) {
		auth.LoginUser(w, r, sessions, caller, "203.0.113.1")
	})

	handler := auth.WithUserLoader(sessions, db)(mux)
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar}
	if _, err := client.Get(srv.URL + "/login-as"); err != nil {
		t.Fatal(err)
	}
	return srv, client
}

// a full valid form so tests only override what they care about
func validOpenpanelForm() url.Values {
	v := url.Values{}
	for _, key := range openpanelIntFields {
		v.Set(key, "5")
	}
	v.Set("brand_name", "OpenPanel")
	v.Set("avatar_type", "gravatar")
	v.Set("resource_usage_charts_mode", "one")
	v.Set("password_reset", "yes")
	v.Set("password_strength", "50")
	v.Set("permit_username_change_by_user", "yes")
	v.Set("permit_subdomain_sharing", "yes")
	v.Set("twofa_nag", "yes")
	v.Set("twofa_enforce", "no")
	v.Set("how_to_guides", "yes")
	v.Set("found_a_bug_link", "yes")
	v.Set("ip_county_flag", "yes")
	v.Set("mysql_restricted_usernames", "root admin")
	v.Set("mysql_restricted_databases", "mysql sys")
	v.Set("filemanager_buttons_style", "classic")
	v.Set("filemanager_edit_extensions", ".txt .conf")
	v.Set("filemanager_image_extensions", ".jpg .png")
	v.Set("filemanager_archives_extensions", ".zip .tar")
	v.Set("logout_url", "/logout")
	v.Set("activity_lines_retention", "1500")
	return v
}

func TestValidateOpenpanelValueEnum(t *testing.T) {
	if _, ok, _ := validateOpenpanelValue("avatar_type", "icon"); !ok {
		t.Fatal("expected 'icon' to be valid")
	}
	if _, ok, msg := validateOpenpanelValue("avatar_type", "bogus"); ok || !strings.Contains(msg, "not a valid value") {
		t.Fatalf("expected rejection, got ok=%v msg=%q", ok, msg)
	}
}

func TestValidateOpenpanelValueNonNegativeInt(t *testing.T) {
	if v, ok, _ := validateOpenpanelValue("autopurge_trash", "5"); !ok || v != "5" {
		t.Fatalf("expected 5 valid, got %q %v", v, ok)
	}
	if _, ok, _ := validateOpenpanelValue("autopurge_trash", "-1"); ok {
		t.Fatal("expected negative to be rejected")
	}
	if _, ok, _ := validateOpenpanelValue("autopurge_trash", "abc"); ok {
		t.Fatal("expected non-numeric to be rejected")
	}
}

func TestValidateOpenpanelValueOneToHundred(t *testing.T) {
	if _, ok, _ := validateOpenpanelValue("password_strength", "0"); ok {
		t.Fatal("expected 0 to be out of range")
	}
	if _, ok, _ := validateOpenpanelValue("password_strength", "101"); ok {
		t.Fatal("expected 101 to be out of range")
	}
	if v, ok, _ := validateOpenpanelValue("password_strength", "50"); !ok || v != "50" {
		t.Fatalf("expected 50 valid, got %q %v", v, ok)
	}
}

func TestValidateOpenpanelValueSpaceSeparatedList(t *testing.T) {
	if v, ok, _ := validateOpenpanelValue("mysql_restricted_usernames", "root  admin_1"); !ok || v != "root admin_1" {
		t.Fatalf("expected normalized list, got %q %v", v, ok)
	}
	if _, ok, _ := validateOpenpanelValue("mysql_restricted_usernames", "root; drop"); ok {
		t.Fatal("expected invalid characters to be rejected")
	}
}

func TestValidateOpenpanelValueSpaceSeparatedExtensions(t *testing.T) {
	in := ".txt .md error_log .log env gitconfig cfg htaccess .ini .php .sh .html .json .htm .html5 .xml .py .php5 .php7 .php8 .sql .css .js .conf"
	if v, ok, _ := validateOpenpanelValue("filemanager_edit_extensions", in); !ok || v != in {
		t.Fatalf("expected valid space-separated extensions regardless of leading dot, got %q %v", v, ok)
	}
	if _, ok, _ := validateOpenpanelValue("filemanager_edit_extensions", "conf1"); !ok {
		t.Fatal("expected an extension with digits and no leading dot to be accepted")
	}
	if _, ok, _ := validateOpenpanelValue("filemanager_edit_extensions", "no spaces allowed*"); ok {
		t.Fatal("expected a token with an invalid character to be rejected")
	}
}

func TestOpenpanelSectionForKey(t *testing.T) {
	cases := map[string]string{
		"brand_name":                   "DEFAULT",
		"logout_url":                   "DEFAULT",
		"mysql_startup_time":           "DATABASES",
		"filemanager_upload_size":      "FILES",
		"autopurge_trash":              "FILES",
		"terminal_timeout":             "PANEL",
		"public_ip_url":                "PANEL",
		"country_url":                  "PANEL",
		"screenshots":                  "PANEL",
		"favicons":                     "PANEL",
		"temporary_links":              "PANEL",
		"eol_url":                      "PANEL",
		"menu_style":                   "PANEL",
		"template":                     "PANEL",
		"applications_dashboard_items": "PANEL",
		"login_ratelimit":              "USERS",
	}
	for key, want := range cases {
		if got := openpanelSectionForKey(key); got != want {
			t.Errorf("openpanelSectionForKey(%q) = %q, want %q", key, got, want)
		}
	}
}

func TestServeOpenpanelSettingsPostMissingIntFieldFlashesInsteadOfCrashing(t *testing.T) {
	withScratchOpenpanelSettingsPaths(t)
	os.WriteFile(OpenpanelSettingsConfigPath, []byte("[FILES]\nautopurge_trash=9\n"), 0644)

	form := validOpenpanelForm()
	form.Del("autopurge_trash") // simulate a malformed direct POST missing a numeric field

	o := &OpenpanelSettings{}
	srv, client := newOpenpanelSettingsTestServer(t, o)

	resp, err := client.PostForm(srv.URL+"/settings/open-panel", form)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 (fixed from the original's 500 crash) for a missing numeric field, got %d", resp.StatusCode)
	}
	if !strings.Contains(string(body), "must be a non-negative integer for autopurge_trash") {
		t.Fatalf("expected a graceful validation flash, got %s", truncate(string(body)))
	}

	saved, _ := os.ReadFile(OpenpanelSettingsConfigPath)
	if !strings.Contains(string(saved), "autopurge_trash=9") {
		t.Fatalf("expected the old value to be preserved, got %q", saved)
	}
}

func TestServeOpenpanelSettingsPostNegativeIntSkipped(t *testing.T) {
	withScratchOpenpanelSettingsPaths(t)
	os.WriteFile(OpenpanelSettingsConfigPath, []byte("[FILES]\nautopurge_trash=7\n"), 0644)

	form := validOpenpanelForm()
	form.Set("autopurge_trash", "-3")

	o := &OpenpanelSettings{}
	srv, client := newOpenpanelSettingsTestServer(t, o)

	resp, err := client.PostForm(srv.URL+"/settings/open-panel", form)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "must be a non-negative integer for autopurge_trash") {
		t.Fatalf("expected validation error flash, got %s", truncate(string(body)))
	}

	saved, _ := os.ReadFile(OpenpanelSettingsConfigPath)
	if !strings.Contains(string(saved), "autopurge_trash=7") {
		t.Fatalf("expected the old value to be preserved when the new one is rejected, got %q", saved)
	}
}

func TestServeOpenpanelSettingsPostValidSavesConfig(t *testing.T) {
	withScratchOpenpanelSettingsPaths(t)
	os.WriteFile(OpenpanelSettingsConfigPath, []byte("[DEFAULT]\nbrand_name=Old\n"), 0644)

	form := validOpenpanelForm()
	form.Set("brand_name", "MyBrand")

	o := &OpenpanelSettings{}
	srv, client := newOpenpanelSettingsTestServer(t, o)

	resp, err := client.PostForm(srv.URL+"/settings/open-panel", form)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "Configuration saved successfully.") {
		t.Fatalf("expected success flash, got %s", truncate(string(body)))
	}

	saved, _ := os.ReadFile(OpenpanelSettingsConfigPath)
	if !strings.Contains(string(saved), "brand_name=MyBrand") {
		t.Fatalf("expected brand_name updated, got %q", saved)
	}

	if _, err := os.Stat(OpenpanelSettingsRestartFlagPath); err != nil {
		t.Fatalf("expected restart flag written, err=%v", err)
	}
}

func TestServeOpenpanelSettingsWordPressUpdateDefaults(t *testing.T) {
	withScratchOpenpanelSettingsPaths(t)
	os.WriteFile(OpenpanelSettingsConfigPath, []byte("[USERS]\nwp_auto_update_core=minor\n"), 0644)

	o := &OpenpanelSettings{}
	srv, client := newOpenpanelSettingsTestServer(t, o)
	post := func(extra url.Values) string {
		form := validOpenpanelForm()
		for k, v := range extra {
			form[k] = v
		}
		resp, err := client.PostForm(srv.URL+"/settings/open-panel", form)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return string(body)
	}

	body := post(url.Values{
		"wp_auto_update_core": {"true"}, "wp_auto_update_plugins": {"true"},
		"wp_auto_update_themes": {"false"}, "wp_auto_update_lock": {"yes"},
	})
	saved, _ := os.ReadFile(OpenpanelSettingsConfigPath)
	for _, want := range []string{"wp_auto_update_core=true", "wp_auto_update_plugins=true", "wp_auto_update_themes=false", "wp_auto_update_lock=yes"} {
		if !strings.Contains(string(saved), want) {
			t.Fatalf("expected %s in the config, got %q", want, saved)
		}
	}
	// the page comes back with the saved choices selected
	for _, want := range []string{`<option value="true" selected>`, `name="wp_auto_update_lock"`, `id="wp_auto_update_plugins_switch"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected %s on the page, got %s", want, truncate(body))
		}
	}

	body = post(url.Values{"wp_auto_update_core": {"beta"}})
	if !strings.Contains(body, "not a valid value") {
		t.Fatalf("expected a validation error for an unknown core value, got %s", truncate(body))
	}
	saved, _ = os.ReadFile(OpenpanelSettingsConfigPath)
	if !strings.Contains(string(saved), "wp_auto_update_core=true") {
		t.Fatalf("expected the old core value kept after a rejected one, got %q", saved)
	}
}

func TestServeOpenpanelSettingsPostBreachCheckNowSaves(t *testing.T) {
	withScratchOpenpanelSettingsPaths(t)
	os.WriteFile(OpenpanelSettingsConfigPath, []byte("[USERS]\n"), 0644)

	form := validOpenpanelForm()
	form.Set("password_breach_check", "1") // "checked"

	o := &OpenpanelSettings{}
	srv, client := newOpenpanelSettingsTestServer(t, o)

	resp, err := client.PostForm(srv.URL+"/settings/open-panel", form)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "Configuration saved successfully.") {
		t.Fatalf("expected a plain success flash (fixed from the original's always-invalid password_breach_check error), got %s", truncate(string(body)))
	}

	saved, _ := os.ReadFile(OpenpanelSettingsConfigPath)
	if !strings.Contains(string(saved), "password_breach_check=yes") {
		t.Fatalf("expected password_breach_check=yes to actually be saved when checked, got %q", saved)
	}
}

func TestServeOpenpanelSettingsPostBreachCheckUncheckedSavesNo(t *testing.T) {
	withScratchOpenpanelSettingsPaths(t)
	os.WriteFile(OpenpanelSettingsConfigPath, []byte("[USERS]\npassword_breach_check=yes\n"), 0644)

	form := validOpenpanelForm()
	form.Del("password_breach_check") // unchecked checkbox -> absent from the submitted form

	o := &OpenpanelSettings{}
	srv, client := newOpenpanelSettingsTestServer(t, o)

	resp, err := client.PostForm(srv.URL+"/settings/open-panel", form)
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	resp.Body.Close()

	saved, _ := os.ReadFile(OpenpanelSettingsConfigPath)
	if !strings.Contains(string(saved), "password_breach_check=no") {
		t.Fatalf("expected password_breach_check=no to be saved when unchecked, got %q", saved)
	}
}

func TestServeOpenpanelSettingsGetRendersHTML(t *testing.T) {
	withScratchOpenpanelSettingsPaths(t)
	os.WriteFile(OpenpanelSettingsConfigPath, []byte(
		"[DEFAULT]\nbrand_name=MyBrand\nns1=ns1.example.com\n"+
			"[USERS]\navatar_type=gravatar\npassword_strength=60\npassword_breach_check=yes\n"+
			"[FILES]\nfilemanager_buttons_style=modern\n"), 0644)

	o := &OpenpanelSettings{}
	srv, client := newOpenpanelSettingsTestServer(t, o)

	resp, err := client.Get(srv.URL + "/settings/open-panel")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	got := string(body)
	for _, want := range []string{
		"OpenPanel settings",
		`value="MyBrand"`,
		`value="ns1.example.com"`,
		`value="60"`,
		"Save changes",
		"</html>",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected body to contain %q, got %s", want, truncate(got))
		}
	}
}

func TestServeOpenpanelSettingsGetRendersStrippedQuotes(t *testing.T) {
	withScratchOpenpanelSettingsPaths(t)
	os.WriteFile(OpenpanelSettingsConfigPath, []byte("[DEFAULT]\nbrand_name=\"Quoted Brand\"\n"), 0644)

	o := &OpenpanelSettings{}
	srv, client := newOpenpanelSettingsTestServer(t, o)

	resp, err := client.Get(srv.URL + "/settings/open-panel")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), `value="Quoted Brand"`) {
		t.Fatalf("expected quotes stripped from the displayed value, got %s", truncate(string(body)))
	}
}

func TestServeOpenpanelSettingsRecommendations(t *testing.T) {
	withScratchOpenpanelSettingsPaths(t)
	os.WriteFile(OpenpanelSettingsConfigPath, []byte("[DEFAULT]\nns1=\n[USERS]\npassword_reset=yes\n"), 0644)

	dir := t.TempDir()
	origMain, origModules := config.OpenpanelConfigPath, ModulesConfigFilePath
	config.OpenpanelConfigPath = filepath.Join(dir, "main.config")
	ModulesConfigFilePath = filepath.Join(dir, "modules.config")
	t.Cleanup(func() { config.OpenpanelConfigPath, ModulesConfigFilePath = origMain, origModules })
	os.WriteFile(config.OpenpanelConfigPath, []byte("[SMTP]\nmail_server=\n"), 0644)
	os.WriteFile(ModulesConfigFilePath, []byte("enabled_modules=\"domains,dns,crons\"\n"), 0644)

	get := func() string {
		srv, client := newOpenpanelSettingsTestServer(t, &OpenpanelSettings{})
		resp, err := client.Get(srv.URL + "/settings/open-panel")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return string(body)
	}

	body := get()
	for _, want := range []string{"No nameservers are set but the DNS module is enabled", `href="/settings/modules"`, "SMTP isn't configured", `href="/settings/notifications#smtp"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected %q in the page", want)
		}
	}

	os.WriteFile(config.OpenpanelConfigPath, []byte("[SMTP]\nmail_server=smtp.example.com\n"), 0644)
	os.WriteFile(ModulesConfigFilePath, []byte("enabled_modules=\"domains,crons\"\n"), 0644)
	body = get()
	if strings.Contains(body, "No nameservers are set") || strings.Contains(body, "SMTP isn't configured") {
		t.Fatal("expected no hints with SMTP set up and the DNS module off")
	}
}

func TestServeOpenpanelSettingsWarnsWhenFileSizesExceedContainerRAM(t *testing.T) {
	withScratchOpenpanelSettingsPaths(t)
	os.WriteFile(OpenpanelSettingsConfigPath, []byte("[FILES]\nfilemanager_upload_size=3000\n"), 0644)
	origEnv := GlobalEnvPath
	GlobalEnvPath = filepath.Join(t.TempDir(), ".env")
	t.Cleanup(func() { GlobalEnvPath = origEnv })
	os.WriteFile(GlobalEnvPath, []byte("OPENPANEL_RAM=\"2g\"\nOPENPANEL_CPUS=\"1.0\"\n"), 0644)

	srv, client := newOpenpanelSettingsTestServer(t, &OpenpanelSettings{})
	resp, err := client.Get(srv.URL + "/settings/open-panel")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if n := strings.Count(string(body), "Number(v) > 2048"); n != 4 {
		t.Fatalf("expected the 2 GB limit checked on all 4 size fields, got %d", n)
	}
	if !strings.Contains(string(body), "more than the 2 GB RAM limit of the OpenPanel container") || !strings.Contains(string(body), `href="/services/limits"`) {
		t.Fatal("expected the warning text with a link to Service limits")
	}
	if !strings.Contains(string(body), "Trash is never purged") || !strings.Contains(string(body), `href="/server/crons"`) {
		t.Fatal("expected the auto-purge trash hints")
	}
	if !strings.Contains(string(body), "Number(v) * 1024 > 2048") || !strings.Contains(string(body), "MySQL needs time to initialize") {
		t.Fatal("expected the MySQL import and startup hints")
	}
	for _, want := range []string{"Below 50, weak passwords are accepted", "passwords found in known data breaches", "can be reused by an attacker from any IP", "in both the OpenPanel web terminal and OpenAdmin"} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("expected %q in the page", want)
		}
	}
}

func TestMySQLCustomVersion(t *testing.T) {
	orig := DefaultsEnvPath
	DefaultsEnvPath = filepath.Join(t.TempDir(), ".env")
	t.Cleanup(func() { DefaultsEnvPath = orig })

	for content, want := range map[string]string{
		"MYSQL_VERSION=\"latest\"\n": "",
		"MYSQL_VERSION=\"8.0.36\"\n": "8.0.36",
		"MYSQL_TYPE=\"mariadb\"\n":   "",
		"MYSQL_VERSION=11.4\n":       "11.4",
	} {
		os.WriteFile(DefaultsEnvPath, []byte(content), 0644)
		if got := mysqlCustomVersion(); got != want {
			t.Fatalf("mysqlCustomVersion() with %q = %q, want %q", content, got, want)
		}
	}
}

func TestServeOpenpanelSettingsPagespeedHint(t *testing.T) {
	withScratchOpenpanelSettingsPaths(t)
	os.WriteFile(OpenpanelSettingsConfigPath, []byte("[PANEL]\n"), 0644)
	orig := defaultsSiteTypesRun
	t.Cleanup(func() { defaultsSiteTypesRun = orig })

	get := func() string {
		srv, client := newOpenpanelSettingsTestServer(t, &OpenpanelSettings{})
		resp, err := client.Get(srv.URL + "/settings/open-panel")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return string(body)
	}

	defaultsSiteTypesRun = func(_ *sql.DB) map[string]int { return map[string]int{"WordPress": 9, "Joomla": 3} }
	if !strings.Contains(get(), "There are 12 sites on this server but no PageSpeed API key") {
		t.Fatal("expected the PageSpeed hint with more than 10 sites")
	}
	defaultsSiteTypesRun = func(_ *sql.DB) map[string]int { return map[string]int{"WordPress": 10} }
	if strings.Contains(get(), "no PageSpeed API key") {
		t.Fatal("expected no PageSpeed hint with 10 sites or fewer")
	}
}

func TestValidateOpenpanelValueAI(t *testing.T) {
	if _, ok, _ := validateOpenpanelValue("ai_provider", "anthropic"); !ok {
		t.Error("anthropic should be a valid provider")
	}
	if _, ok, _ := validateOpenpanelValue("ai_provider", "gemini"); ok {
		t.Error("unknown provider accepted")
	}
	if _, ok, _ := validateOpenpanelValue("ai_max_tokens", "0"); ok {
		t.Error("ai_max_tokens 0 accepted")
	}
	if _, ok, _ := validateOpenpanelValue("ai_max_tokens", "64001"); ok {
		t.Error("ai_max_tokens over 64000 accepted")
	}
	for _, v := range []string{"", "none", "xhigh"} {
		if _, ok, _ := validateOpenpanelValue("ai_reasoning_effort", v); !ok {
			t.Errorf("ai_reasoning_effort %q rejected", v)
		}
	}
	if _, ok, _ := validateOpenpanelValue("ai_reasoning_effort", "max"); ok {
		t.Error("ai_reasoning_effort max accepted")
	}
	if got, ok, _ := validateOpenpanelValue("ai_instructions", "line one\r\nline  two\n"); !ok || got != "line one line two" {
		t.Errorf("ai_instructions = %q, want it flattened to one line", got)
	}
	if _, ok, _ := validateOpenpanelValue("ai_actions", "all"); !ok {
		t.Error("ai_actions all should be valid")
	}
	if _, ok, _ := validateOpenpanelValue("ai_actions", "write"); ok {
		t.Error("unknown ai_actions value accepted")
	}
	if openpanelSectionForKey("ai_api_key") != "AI" {
		t.Error("ai_ keys should go to the [AI] section")
	}
}

func TestServeOpenpanelSettingsAISectionSavesAndRenders(t *testing.T) {
	withScratchOpenpanelSettingsPaths(t)
	os.WriteFile(OpenpanelSettingsConfigPath, []byte("[DEFAULT]\nbrand_name=Old\n"), 0644)
	AIUsageUsersDir = t.TempDir()
	month := time.Now().UTC().Format("2006-01")
	os.MkdirAll(filepath.Join(AIUsageUsersDir, "alice"), 0755)
	os.WriteFile(filepath.Join(AIUsageUsersDir, "alice", "ai_usage.json"), []byte(`{"months":{"`+month+`":{"requests":7,"actions":3,"input_tokens":12000,"output_tokens":900}},"last_used":"2026-10-15T08:00:00Z"}`), 0600)
	os.MkdirAll(filepath.Join(AIUsageUsersDir, "bob"), 0755)
	os.WriteFile(filepath.Join(AIUsageUsersDir, "bob", "ai_usage.json"), []byte(`{"month":"`+month+`","requests":2}`), 0600)

	form := validOpenpanelForm()
	form.Set("ai_actions", "all")
	form.Set("ai_provider", "anthropic")
	form.Set("ai_api_key", "sk-test")
	form.Set("ai_model", "claude-opus-5-5")
	form.Set("ai_monthly_limit", "50")
	form.Set("ai_max_tokens", "4096")
	form.Set("ai_reasoning_effort", "none")
	form.Set("ai_instructions", "Support: help@example.com\nBe nice")

	o := &OpenpanelSettings{}
	srv, client := newOpenpanelSettingsTestServer(t, o)

	resp, err := client.PostForm(srv.URL+"/settings/open-panel", form)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	got := string(body)
	if !strings.Contains(got, "Configuration saved successfully.") {
		t.Fatalf("expected success flash, got %s", truncate(got))
	}

	saved, _ := os.ReadFile(OpenpanelSettingsConfigPath)
	for _, want := range []string{"[AI]", "ai_provider=anthropic", "ai_api_key=sk-test", "ai_monthly_limit=50", "ai_max_tokens=4096", "ai_reasoning_effort=none", "ai_actions=all", "ai_instructions=Support: help@example.com Be nice"} {
		if !strings.Contains(string(saved), want) {
			t.Errorf("saved config missing %q:\n%s", want, saved)
		}
	}
	for _, want := range []string{`id="ai_assistant"`, `name="ai_provider"`, `name="ai_actions"`, `<option value="none" selected>`, `value="sk-test"`, "The AI Assistant module is disabled", `href="/users/alice"`, `href="/users/bob"`, ">12000<", ">9<"} {
		if !strings.Contains(got, want) {
			t.Errorf("page missing %q", want)
		}
	}

	// without a key nobody is trying to use it yet, so no nagging about the module
	form.Set("ai_api_key", "")
	resp, err = client.PostForm(srv.URL+"/settings/open-panel", form)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(body), "The AI Assistant module is disabled") {
		t.Error("the module notice should only show once an API key is set")
	}
}

func TestValidateDNSRecordTypes(t *testing.T) {
	got, ok, _ := validateOpenpanelValue("dns_record_types", "a  AAAA dmarc")
	if !ok || got != "A AAAA DMARC" {
		t.Errorf("got %q, ok=%v", got, ok)
	}
	for _, bad := range []string{"", "   ", "A BOGUS", "A;reboot"} {
		if _, ok, _ := validateOpenpanelValue("dns_record_types", bad); ok {
			t.Errorf("%q should be refused", bad)
		}
	}
	if got := openpanelSectionForKey("dns_record_types"); got != "USERS" {
		t.Errorf("section = %q", got)
	}
}

// every field the form posts must be saved by the handler and vice versa, a missing name= silently drops the setting
func TestOpenpanelSettingsFormFieldsMatchHandler(t *testing.T) {
	raw, err := os.ReadFile("../webtemplates/settings_openpanel.html")
	if err != nil {
		t.Fatal(err)
	}
	var posted []string
	for _, m := range regexp.MustCompile(`\bname="([^"]+)"`).FindAllStringSubmatch(string(raw), -1) {
		// install_theme and theme post to their own endpoints, wp profile rows go through saveWPProfilesForm, privacy_ and usage_stats through savePrivacyForm, logo uploads become logo urls in saveBrandUpload
		if m[1] != "csrf_token" && m[1] != "install_theme" && m[1] != "theme" && !strings.Contains(m[1], "wp_profile_") && !strings.HasSuffix(m[1], "_file") && !strings.HasPrefix(m[1], "privacy_") && !strings.HasPrefix(m[1], "usage_stats") {
			posted = append(posted, m[1])
		}
	}
	for _, m := range regexp.MustCompile(`template "file_editor" \(dict [^)]*"Name" "([^"]+)"`).FindAllStringSubmatch(string(raw), -1) {
		posted = append(posted, m[1])
	}
	// the address fields of the services under Privacy
	posted = slices.DeleteFunc(posted, func(k string) bool { return k == "{{.Key}}" })
	for _, s := range privacyServices {
		if s.Default != "" {
			posted = append(posted, s.Key)
		}
	}
	handled := slices.Concat(openpanelIntFields, openpanelStringFields, openpanelFileFields, []string{"password_breach_check"})
	for _, k := range posted {
		if !slices.Contains(handled, k) {
			t.Errorf("form posts %q but the handler never saves it", k)
		}
	}
	for _, k := range handled {
		if !slices.Contains(posted, k) {
			t.Errorf("handler saves %q but the form has no input named it", k)
		}
	}
}

func TestServeOpenpanelSettingsWordPressSetsAndProfiles(t *testing.T) {
	withScratchOpenpanelSettingsPaths(t)
	withScratchCustomCodePaths(t)
	srv, client := newOpenpanelSettingsTestServer(t, &OpenpanelSettings{})

	post := func(extra url.Values) string {
		t.Helper()
		form := validOpenpanelForm()
		for k, v := range extra {
			form[k] = v
		}
		resp, err := client.PostForm(srv.URL+"/settings/open-panel", form)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return string(body)
	}

	post(url.Values{
		"wp_plugins":             {"wordfence\n"},
		"wp_themes":              {"astra\n"},
		"new_wp_profile_name":    {"E-commerce Shop"},
		"new_wp_profile_plugins": {"woocommerce\n\n woocommerce \nwordfence\n"},
		"new_wp_profile_themes":  {"storefront"},
	})
	if b, _ := os.ReadFile(customCodeFilePaths["wp_plugins"]); string(b) != "wordfence\n" {
		t.Fatalf("expected wp_plugins saved, got %q", b)
	}
	if b, _ := os.ReadFile(customCodeFilePaths["wp_themes"]); string(b) != "astra\n" {
		t.Fatalf("expected wp_themes saved, got %q", b)
	}
	ps := listWPProfiles()
	if len(ps) != 1 || ps[0].Slug != "e-commerce-shop" || ps[0].Name != "E-commerce Shop" || strings.Join(ps[0].Plugins, ",") != "woocommerce,wordfence" || strings.Join(ps[0].Themes, ",") != "storefront" {
		t.Fatalf("unexpected profiles after add: %+v", ps)
	}

	body := post(url.Values{
		"wp_profile_name__e-commerce-shop":    {"Shop"},
		"wp_profile_plugins__e-commerce-shop": {"woocommerce"},
		"wp_profile_themes__e-commerce-shop":  {""},
	})
	ps = listWPProfiles()
	if len(ps) != 1 || ps[0].Name != "Shop" || len(ps[0].Plugins) != 1 || len(ps[0].Themes) != 0 {
		t.Fatalf("unexpected profiles after edit: %+v", ps)
	}
	if !strings.Contains(body, `id="wordpress"`) || !strings.Contains(body, "wp_profile_name__e-commerce-shop") {
		t.Fatalf("expected the WordPress section with the profile on the page, got %s", truncate(body))
	}

	// the browser posts the profile's own row along with the delete
	body = post(url.Values{
		"wp_profile_name__e-commerce-shop":    {"Shop"},
		"wp_profile_plugins__e-commerce-shop": {"woocommerce"},
		"wp_profile_themes__e-commerce-shop":  {""},
		"delete_wp_profile":                   {"e-commerce-shop"},
	})
	if strings.Contains(body, "not found") {
		t.Fatalf("delete reported not found: %s", truncate(body))
	}
	if ps = listWPProfiles(); len(ps) != 0 {
		t.Fatalf("expected profile deleted, got %+v", ps)
	}
	// several new rows in one save
	post(url.Values{
		"new_wp_profile_name":    {"Blog", "", "Shop"},
		"new_wp_profile_plugins": {"akismet", "", "woocommerce"},
		"new_wp_profile_themes":  {"", "", "storefront"},
	})
	ps = listWPProfiles()
	if len(ps) != 2 || ps[0].Slug != "blog" || strings.Join(ps[0].Plugins, ",") != "akismet" || ps[1].Slug != "shop" || strings.Join(ps[1].Themes, ",") != "storefront" {
		t.Fatalf("unexpected profiles after adding two: %+v", ps)
	}
}

func TestDockerSocketSetting(t *testing.T) {
	for _, v := range []string{"yes", "no"} {
		if _, ok, _ := validateOpenpanelValue("docker_socket", v); !ok {
			t.Fatalf("%q should be valid", v)
		}
	}
	if _, ok, _ := validateOpenpanelValue("docker_socket", "1"); ok {
		t.Fatal("only yes or no")
	}
	if s := openpanelSectionForKey("docker_socket"); s != "DOCKER" {
		t.Fatalf("docker_socket goes in [DOCKER], got %s", s)
	}
}

func TestValidateOpenpanelServiceURL(t *testing.T) {
	for _, key := range []string{"public_ip_url", "country_url", "screenshots", "favicons", "temporary_links", "eol_url"} {
		for in, want := range map[string]string{"": "", " https://ip.example.com ": "https://ip.example.com", "http://10.0.0.5:8080/{ip}/country?t=1": "http://10.0.0.5:8080/{ip}/country?t=1"} {
			if v, ok, msg := validateOpenpanelValue(key, in); !ok || v != want {
				t.Errorf("%s %q: got %q %v %q", key, in, v, ok, msg)
			}
		}
		for _, in := range []string{"ip.example.com", "ftp://ip.example.com", "https://", "javascript:alert(1)", "https://a.b/\nkey=1"} {
			if _, ok, _ := validateOpenpanelValue(key, in); ok {
				t.Errorf("%s accepted %q", key, in)
			}
		}
	}
}
