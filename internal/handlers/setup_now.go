package handlers

import (
	"context"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"openadmin/internal/admindb"
	"openadmin/internal/auth"
	"openadmin/internal/cluster"
	"openadmin/internal/config"
	"openadmin/internal/paneldb"
)

// setupNotifyNow is what each checkbox on the Notifications step shows, on only when everything behind it is on
func setupNotifyNow(notif config.Data) map[string]string {
	n := map[string]string{}
	for box, sections := range setupNotifyKeys {
		on := true
		for sec, keys := range sections {
			for _, k := range keys {
				def := "yes"
				if sec == "ACTIONS" {
					def = "no"
				}
				on = on && notif.Get(sec, k, def) == "yes"
			}
		}
		n[box] = setupFlag(on)
	}
	if notif.Get("DEFAULT", "du", "85") == "100" && notif.Get("DEFAULT", "ram", "85") == "100" {
		n["resources"] = ""
	}
	return n
}

func setupScannerNow(mods []string) string {
	if hasModule(mods, "malware_scan") {
		return "clamav"
	}
	if setupImunifyOn() || imunifyInstallRunning() {
		return "imunify"
	}
	return ""
}

// snapshot is what this server uses right now, by step and field, so a step that was never opened shows the truth
func (s *Setup) snapshot(user *admindb.User) map[string]map[string]string {
	cfg := config.Load(config.OpenpanelConfigPath)
	notif := config.Load(NotificationsConfigPath)
	mods := modulesEnabledList(ModulesConfigFilePath)
	ee := licenseType() == "Enterprise"
	out := map[string]map[string]string{
		"license": {"edition": strings.ToLower(licenseType())},
		// off only when somebody turned it off
		"finish": {"share": setupFlag(savedUsageShareRun() != "off")},
	}
	var domain, ssh, webserver, database, crowdsec, firewall, realtime string
	var containers map[string]bool
	var wg sync.WaitGroup
	wg.Go(func() { domain = generalAdminDomain() })
	wg.Go(func() { containers = setupContainers() })
	wg.Go(func() { firewall = setupFlag(setupFirewallOn()) })
	wg.Go(func() { crowdsec = setupFlag(setupCrowdSecOn() || crowdsecInstallRunning()) })
	wg.Go(func() { realtime = setupFlag(setupHasRealtime()) })
	wg.Go(func() {
		if st := sshStatusRun(); st == "inactive" || st == "failed" {
			if !setupUnitActive("ssh.socket") {
				ssh = "close"
				return
			}
		}
		if raw, err := sshReadConfig(); err == nil && sshCurrentSettings(raw).PasswordAuth == "no" && len(sshGetAuthorizedKeys()) > 0 {
			ssh = "key"
		}
	})
	wg.Go(func() {
		webserver, database, _ = readUserCreateDefaultsEnv()
		if raw, err := os.ReadFile(DefaultsComposeFilePath); err == nil && database == "mysql" && defaultsUsesPercona(string(raw)) {
			database = "percona"
		}
	})
	wg.Wait()

	if !isDomain(domain) || domain == "example.net" {
		domain = ""
	}
	out["server"] = map[string]string{"domain": domain}
	out["services"] = map[string]string{
		"dns":    setupFlag(hasModule(mods, "dns")),
		"mail":   setupFlag(ee && hasModule(mods, "emails") && (containers["openadmin_mailserver"] || emailsInstallRunning())),
		"ftp":    setupFlag(ee && hasModule(mods, "ftp") && (containers["openadmin_ftp"] || ftpInstallRunning())),
		"gavran": setupFlag(hasModule(mods, "gavran")),
	}
	scanner := setupScannerNow(mods)
	out["security"] = map[string]string{
		"firewall": firewall, "crowdsec": crowdsec, "ssh": ssh, "scanner": scanner, "realtime": realtime,
		"twofa": setupFlag(user != nil && user.TOTPEnabled),
		"fixes": setupFlag(cfg.Get("PANEL", "autopatch", "off") == "on"), "features": setupFlag(cfg.Get("PANEL", "autoupdate", "off") == "on"),
	}

	n := map[string]string{
		"email": cfg.Get("DEFAULT", "email", ""), "host": cfg.Get("SMTP", "mail_server", ""), "port": cfg.Get("SMTP", "mail_port", ""),
		"username": cfg.Get("SMTP", "mail_username", ""), "webhook": notif.Get("DEFAULT", "webhook_url", ""), "via": "smtp",
	}
	if n["host"] == "" {
		n["port"] = "587"
		if containers["openadmin_mailserver"] {
			n["via"] = "local"
		}
	}
	maps.Copy(n, setupNotifyNow(notif))
	out["notifications"] = n

	out["defaults"] = map[string]string{
		"webserver": webserver, "database": database, "php": quickStartParseEnv(DefaultsEnvPath)["DEFAULT_PHP_VERSION"],
		"wizard": setupFlag(cfg.Get("USERS", "onboarding", "yes") == "yes"),
	}
	look := map[string]string{
		"name": cfg.Get("DEFAULT", "brand_name", ""), "logo": cfg.Get("DEFAULT", "logo", ""), "logo_dark": cfg.Get("DEFAULT", "logo_dark", ""),
		"favicon": cfg.Get("DEFAULT", "favicon", ""), "theme": cfg.Get("PANEL", "template", ""), "own_theme": setupFlag(cfg.Get("PANEL", "allow_user_theme", "no") == "yes"),
	}
	look["brand"] = setupFlag(look["name"]+look["logo"]+look["favicon"] != "")
	look["dark"] = setupFlag(look["logo_dark"] != "")
	if look["theme"] == "" || look["theme"] == defaultThemeFolder {
		look["theme"] = "default"
	}
	out["look"] = look

	langs := []string{"en-us"}
	for _, l := range setupLanguages {
		if base := localeBase(l.Code); base != "en" && dirExists(filepath.Join(TranslationsDir, base)) {
			langs = append(langs, l.Code)
		}
	}
	out["languages"] = map[string]string{"installed": strings.Join(langs, ","), "default": readDefaultLocale()}
	out["backups"] = setupBackupsNow(mods)
	return out
}

func setupBackupsNow(mods []string) map[string]string {
	b := map[string]string{"to": "ssh", "often": "daily", "keep": "14"}
	often := backupScheduleChoiceKey(backupsUserSchedule())
	if often == "disabled" {
		if hasModule(mods, "backups") {
			b["mode"] = "users"
		}
		return b
	}
	raw, err := os.ReadFile(BackupEnvPath)
	if err != nil {
		return b
	}
	form := parseBackupEnvForm(string(raw))
	if form.Destination == "" {
		return b
	}
	env := backupEnvValues(string(raw))
	b["mode"], b["to"] = "admin", form.Destination
	if often != "" {
		b["often"] = often
	}
	if d := env["BACKUP_RETENTION_DAYS"]; d != "" && d != "-1" {
		b["keep"] = d
	}
	for field, key := range map[string]map[string]string{
		"ssh":     {"host": "SSH_HOST_NAME", "port": "SSH_PORT", "user": "SSH_USER", "folder": "SSH_REMOTE_PATH"},
		"s3":      {"endpoint": "AWS_ENDPOINT", "bucket": "AWS_S3_BUCKET_NAME", "access_key": "AWS_ACCESS_KEY_ID"},
		"webdav":  {"url": "WEBDAV_URL", "folder": "WEBDAV_PATH", "user": "WEBDAV_USERNAME"},
		"azure":   {"account": "AZURE_STORAGE_ACCOUNT_NAME", "container": "AZURE_STORAGE_CONTAINER_NAME"},
		"dropbox": {"access_key": "DROPBOX_APP_KEY", "folder": "DROPBOX_REMOTE_PATH"},
	}[form.Destination] {
		b[field] = env[key]
	}
	return b
}

// setupLanguage is one language on the Languages step, in its own name
type setupLanguage struct {
	Code string `json:"code"`
	Flag string `json:"flag"`
	Name string `json:"name"`
}

// setupLanguages follow the folders of openpanel-translations
var setupLanguages = []setupLanguage{
	{"en-us", "us", "English"}, {"de-de", "de", "Deutsch"}, {"fr-fr", "fr", "Français"}, {"es-es", "es", "Español"}, {"pt-br", "br", "Português (Brasil)"},
	{"nl-nl", "nl", "Nederlands"}, {"pl-pl", "pl", "Polski"}, {"ro-ro", "ro", "Română"}, {"hu-hu", "hu", "Magyar"}, {"bg-bg", "bg", "Български"},
	{"sr-rs", "rs", "Српски"}, {"ru-ru", "ru", "Русский"}, {"uk-ua", "ua", "Українська"}, {"tr-tr", "tr", "Türkçe"}, {"sv-se", "se", "Svenska"},
	{"ar-sa", "sa", "العربية"}, {"zh-cn", "cn", "中文"}, {"ne-np", "np", "नेपाली"}, {"lo-la", "la", "ລາວ"},
}

type setupPHP struct {
	Version string `json:"version"`
	Until   string `json:"until,omitempty"`   // end of security fixes from php.net, empty when there are none any more
	Patched bool   `json:"patched,omitempty"` // our image still gets them, LiteSpeed has its own PHP
}

// options are the lists the page offers
func (s *Setup) options() map[string]interface{} {
	phps := []setupPHP{}
	status, _ := phpWatchStatuses()
	if versions, err := discoverPHPVersions(phpIniDir); err == nil {
		today, patched := time.Now().Format("2006-01-02"), patchedPHPVersions(templatePHPImages(""))
		for _, v := range slices.Backward(versions) {
			p := setupPHP{Version: v}
			if d := status[v].EOLDate; len(d) >= 10 && d[:10] >= today {
				p.Until = d[:10]
			}
			p.Patched = patched[v]
			phps = append(phps, p)
		}
	}
	plans := []map[string]string{}
	if s.MySQL != nil {
		if rows, err := paneldb.GetAllPlans(s.MySQL, nil); err == nil {
			for _, p := range rows {
				plans = append(plans, map[string]string{
					"name": quickStartRowString(p["name"]), "disk": quickStartRowString(p["disk_limit"]), "cpu": quickStartRowString(p["cpu"]), "ram": quickStartRowString(p["ram"]),
				})
			}
		}
	}
	webservers := slices.DeleteFunc(availableWebservers(DefaultsComposeFilePath), func(w string) bool {
		return w == "litespeed" || !slices.Contains(cardWebservers, w)
	})
	role := ""
	if ClusterManager != nil {
		role = ClusterManager.State().Role
	}
	return map[string]interface{}{
		"steps": setupSteps, "first": setupFirst(), "enterprise": licenseType() == "Enterprise", "license": setupMaskedKey(),
		"php": phps, "plans": plans, "webservers": webservers, "languages": setupLanguages, "ip": s.PublicIP,
		"admin_port": generalOpenadminPort(), "panel_port": generalOpenpanelPort(), "cluster": role, "saved_smtp_password": loadMailerSMTPConfig().Password != "",
	}
}

// setupMaskedKey shows only the end of the license key
func setupMaskedKey() string {
	key := strings.TrimSpace(config.Load(config.OpenpanelConfigPath).Get("LICENSE", "key", ""))
	if len(key) < 8 {
		return ""
	}
	kind, _, ok := strings.Cut(key, "-")
	if !ok || len(kind) > 12 {
		kind = "key"
	}
	return kind + "-••••••" + key[len(key)-4:]
}

// setupPTR asks for the reverse DNS once per process and again on demand
var setupPTR = struct {
	sync.Mutex
	asked, checking bool
	bad             *deliverabilityPTR
}{}

var setupPTRRun = func() (deliverabilityPTR, bool) { return securityPTR(true) }

func checkSetupPTR(again bool) {
	setupPTR.Lock()
	defer setupPTR.Unlock()
	if setupPTR.checking || setupPTR.asked && !again {
		return
	}
	setupPTR.asked, setupPTR.checking = true, true
	setupJobs.wg.Go(func() {
		p, bad := setupPTRRun()
		setupPTR.Lock()
		defer setupPTR.Unlock()
		setupPTR.checking, setupPTR.bad = false, nil
		if bad {
			setupPTR.bad = &p
		}
	})
}

// status is everything that changes while the page is open
func (s *Setup) status(st setupState, _ *admindb.User) map[string]interface{} {
	jobs := setupJobList()
	if st.Domain.Name != "" && st.Domain.Error == "" && st.Domain.Stage != "ready" && jobs["domain"].State != "run" {
		// OpenAdmin was loaded again in the middle of it
		s.startDomain(st.Domain.Name)
	}
	out := map[string]interface{}{"state": st, "enterprise": licenseType() == "Enterprise", "jobs": jobs}
	if st.ImportLog != "" {
		status := determineLogStatus(st.ImportLog)
		if status == "unknown" && fileExists(st.ImportLog) {
			// only the first line is there yet
			status = "running"
		}
		out["import"] = map[string]string{"file": st.ImportFile, "status": status, "log": filepath.Base(st.ImportLog), "line": setupImportLine(st.ImportLog)}
	}
	if setupOn(st.Values["services"], "mail") && st.Done["services"] == "done" {
		checkSetupPTR(false)
		setupPTR.Lock()
		out["ptr"] = map[string]interface{}{"checking": setupPTR.checking, "bad": setupPTR.bad}
		setupPTR.Unlock()
	}
	if ClusterManager != nil {
		if c := ClusterManager.State(); c.Role == cluster.RoleSlave {
			out["master"] = c.MasterName
		}
	}
	return out
}

func setupImportLine(path string) string {
	lines := strings.Split(strings.TrimSpace(backupsReadLastLines(path, 5)), "\n")
	line := strings.TrimSpace(lines[len(lines)-1])
	if len(line) > 200 {
		line = line[:200]
	}
	return line
}

// ServePTR handles POST /onboarding/ptr, the status has the answer a moment later
func (s *Setup) ServePTR(w http.ResponseWriter, r *http.Request) {
	checkSetupPTR(true)
	writeJSON(w, s.status(loadSetupState(), auth.CurrentUser(r)))
}

// setupContext is for the short checks behind a button
func setupContext(parent context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(parent, 25*time.Second)
}
