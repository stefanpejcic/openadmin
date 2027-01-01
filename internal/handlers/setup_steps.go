package handlers

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"openadmin/internal/auth"
	"openadmin/internal/config"
	"openadmin/internal/safefile"
)

// apply checks and saves one step, complete is false when what was sent doesn't finish it, like backups without an address
func (s *Setup) apply(r *http.Request, step string, v map[string]string) (complete bool, err error) {
	switch step {
	case "license":
		return true, nil
	case "server":
		return true, s.applyServer(v)
	case "services":
		return true, applySetupServices(v)
	case "security":
		return true, applySetupSecurity(r, v)
	case "notifications":
		return true, applySetupNotifications(v)
	case "defaults":
		return true, applySetupDefaults(v)
	case "look":
		return true, applySetupLook(v)
	case "languages":
		return true, applySetupLanguages(v)
	case "backups":
		return applySetupBackups(v)
	case "accounts":
		return s.applyAccounts(r, v)
	case "finish":
		return true, applySetupShare(v)
	}
	return false, setupBad("", "Unknown step.")
}

func needEnterprise(what string) error {
	return errors.New(what + " needs Enterprise.")
}

func applySetupShare(v map[string]string) error {
	share, sent := v["share"]
	if !sent {
		return nil
	}
	want := "off"
	if share == "1" {
		want = "on"
	}
	// the question was on the last page, the notice on the dashboard doesn't ask again
	if err := os.WriteFile(UsageNoticeSeenFile, nil, 0o600); err != nil {
		return err
	}
	if savedUsageShareRun() == want {
		return nil
	}
	_, err := setIniValues(config.OpenpanelConfigPath, map[string]map[string]string{"PANEL": {"usage_stats_share": want}})
	return err
}

// setupModules turns modules on and off in one save and reloads OpenPanel once, it returns what changed
func setupModules(on, off []string) (changed []string, err error) {
	before := modulesEnabledList(ModulesConfigFilePath)
	after := slices.DeleteFunc(slices.Clone(before), func(m string) bool { return slices.Contains(off, m) })
	for _, m := range on {
		if !hasModule(after, m) {
			after = append(after, m)
			changed = append(changed, m)
		}
	}
	for _, m := range off {
		if hasModule(before, m) {
			changed = append(changed, m)
		}
	}
	if len(changed) == 0 {
		return nil, nil
	}
	raw, err := os.ReadFile(ModulesConfigFilePath)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(raw), "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "enabled_modules=") {
			lines[i] = `enabled_modules="` + strings.Join(after, ",") + `"`
		}
	}
	if err := safefile.Write(ModulesConfigFilePath, []byte(strings.Join(lines, "\n")), 0644); err != nil {
		return nil, err
	}
	syncClamav(before, hasModule(after, "malware_scan"))
	syncImunifyPanelGUI(strings.Join(after, ","))
	setupReloadPanel()
	return changed, nil
}

// setupReloadPanel loads the saved settings into OpenPanel without a wait, users aren't interrupted, swapped in tests
// setupBrandApps is in the background, a logo behind a slow link must not hold the setup
var setupBrandApps = func() { go syncBrandApps(config.Load(config.OpenpanelConfigPath)) }

var setupReloadPanel = func() { go applyPanelSettings(OpenpanelSettingsRestartFlagPath) }

var setupEmailModules = []string{"emails", "webmail", "email_deliverability", "email_filters", "email_aliases", "email_import", "email_migrate", "email_export", "email_default"}

// setupContainers is which containers run right now, swapped in tests
var setupContainers = fetchAllDockerStatuses

// setupInstallPoll is how often a started install is checked
var setupInstallPoll = 2 * time.Second

// waitInstall waits for an install that runs in its own systemd unit, the log's last line says why it failed
func waitInstall(running, installed func() bool, logPath string) error {
	for running() {
		time.Sleep(setupInstallPoll)
	}
	if installed() {
		return nil
	}
	if raw, err := os.ReadFile(logPath); err == nil {
		if line := backupsLastLogLine(string(raw)); line != "" {
			return errors.New(line)
		}
	}
	return setupBad("", "It could not be installed.")
}

func applySetupServices(v map[string]string) error {
	ee := licenseType() == "Enterprise"
	if !ee && (setupOn(v, "mail") || setupOn(v, "ftp")) {
		return needEnterprise("Email and FTP")
	}
	var on, off []string
	pick := func(key string, mods ...string) bool {
		want, sent := v[key]
		if !sent {
			return false
		}
		if want == "1" {
			on = append(on, mods...)
		} else {
			off = append(off, mods...)
		}
		return true
	}
	mods := modulesEnabledList(ModulesConfigFilePath)
	pick("dns", "dns")
	// what's on already stays as the admin left it, email without webmail or Gavran next to phpMyAdmin
	if ee {
		if setupOn(v, "mail") != hasModule(mods, "emails") {
			pick("mail", setupEmailModules...)
		}
		pick("ftp", "ftp")
	}
	if setupOn(v, "gavran") != hasModule(mods, "gavran") && pick("gavran", "gavran") {
		// one database tool, Gavran takes over from phpMyAdmin and gives it back when it's turned off
		if setupOn(v, "gavran") {
			// plans made before Gavran don't have it, their users would be left with neither
			if err := featuresAddNextTo("phpmyadmin", "gavran"); err != nil {
				return err
			}
			off = append(off, "phpmyadmin")
		} else {
			on = append(on, "phpmyadmin")
		}
	}
	changed, err := setupModules(on, off)
	if err != nil {
		return err
	}
	if slices.Contains(changed, "phpmyadmin") {
		syncPhpMyAdmin()
	}
	names := setupContainers()
	if _, sent := v["dns"]; sent && setupOn(v, "dns") != names["openpanel_dns"] {
		want := setupOn(v, "dns")
		startSetupJob("dns", func() (string, error) {
			if want && !fileExists(ModulesRndcKeyPath) {
				modulesRndcGenRun()
			}
			return setupControl("openpanel_dns", "docker", want)
		})
	}
	if ee && v["mail"] != "" && !names["openadmin_mailserver"] {
		startSetupJob("mail", func() (string, error) {
			if mailserverInstalled() {
				return setupControlMail(names, true)
			}
			if !emailsInstallRunning() {
				if err := emailsInstallRun(); err != nil {
					return "", err
				}
			}
			return "", waitInstall(emailsInstallRunning, func() bool { resetMailserverStatus(); return mailserverInstalled() }, EmailsInstallLogPath)
		})
	} else if _, sent := v["mail"]; ee && sent && !setupOn(v, "mail") && names["openadmin_mailserver"] {
		startSetupJob("mail", func() (string, error) { return setupControlMail(names, false) })
	}
	if ee && v["ftp"] != "" && !names["openadmin_ftp"] {
		startSetupJob("ftp", func() (string, error) {
			if !ftpInstallRunning() {
				if err := ftpInstallRun(); err != nil {
					return "", err
				}
			}
			return "", waitInstall(ftpInstallRunning, func() bool { return checkFTPServerStatus() == "running" }, FTPInstallLogPath)
		})
	} else if _, sent := v["ftp"]; ee && sent && !setupOn(v, "ftp") && names["openadmin_ftp"] {
		startSetupJob("ftp", func() (string, error) { return setupControl("openadmin_ftp", "docker", false) })
	}
	if _, sent := v["gavran"]; sent && setupOn(v, "gavran") != names["gavran"] {
		startSetupJob("gavran", func() (string, error) {
			gavranMu.Lock()
			defer gavranMu.Unlock()
			return "", applyGavran(hasModule(modulesEnabledList(ModulesConfigFilePath), "gavran"))
		})
	}
	return nil
}

// SetupMailEnvPath remembers which webmail goes with the mail server, a stopped one has no container to find it by
var SetupMailEnvPath = "/usr/local/mail/openmail/.env"

// setupControlMail starts or stops the mail server and its webmail
func setupControlMail(names map[string]bool, on bool) (string, error) {
	defer resetMailserverStatus()
	if _, err := setupControl("openadmin_mailserver", "docker", on); err != nil {
		return "", err
	}
	for name := range webmailClients {
		is := names["openadmin_"+name]
		want := on && (is || quickStartParseEnv(SetupMailEnvPath)["WEBMAIL_CLIENT"] == name)
		if is != want {
			if _, err := setupControl("openadmin_"+name, "docker", want); err != nil {
				return "", err
			}
		}
	}
	return "", nil
}

func setupControl(name, kind string, on bool) (string, error) {
	action := "stop"
	if on {
		action = "start"
	}
	ok, out := controlServiceRun(name, kind, action)
	if !ok {
		if line := backupsLastLogLine(out); line != "" {
			return "", errors.New(line)
		}
		return "", errors.New("It did not " + action + ".")
	}
	return "", nil
}

// setupCommand runs a longer command for a job and gives its last line as the reason when it fails, swapped in tests
var setupCommand = func(name string, args ...string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).CombinedOutput()
	if err != nil {
		if line := backupsLastLogLine(string(out)); line != "" {
			return errors.New(strings.TrimPrefix(line, "ERROR: "))
		}
	}
	return err
}

// setupFirewallOn and setupCrowdSecOn read the units directly, opencli takes a second for the same answer
var (
	setupUnitActive   = func(unit string) bool { return exec.Command("systemctl", "is-active", "--quiet", unit).Run() == nil }
	setupUnitExists   = func(unit string) bool { return exec.Command("systemctl", "cat", unit).Run() == nil }
	setupFirewallOn   = func() bool { return setupUnitActive("csf") }
	setupHasCrowdSec  = func() bool { return setupUnitExists("crowdsec") }
	setupCrowdSecOn   = func() bool { return setupUnitActive("crowdsec") }
	setupHasRealtime  = func() bool { return setupUnitActive("openpanel-realtime-scan") }
	setupSSHSystemctl = func(args ...string) error { return exec.Command("systemctl", args...).Run() }
)

// setupPublicKey is one line of a public key, ok is false for anything else
func setupPublicKey(v string) (key string, err error) {
	v = strings.TrimSpace(v)
	switch {
	case v == "":
		return "", setupBad("ssh_key", "Paste your public key, or leave passwords on.")
	case strings.Contains(v, "PRIVATE KEY"):
		return "", setupBad("ssh_key", "This is the private key, never share it. Paste the one from the .pub file.")
	case strings.ContainsAny(v, "\r\n"):
		return "", setupBad("ssh_key", "Paste one key, on one line.")
	}
	// options like command= in front of a key would change what it can do
	pub, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(v))
	if err != nil || len(options) > 0 || len(rest) > 0 {
		return "", setupBad("ssh_key", "This is not a public SSH key.")
	}
	if pub.Type() == ssh.KeyAlgoDSA { //nolint:staticcheck // named only to refuse it
		return "", setupBad("ssh_key", "DSA keys don't work any more, make a new one with ssh-keygen -t ed25519.")
	}
	return v, nil
}

func applySetupSSH(mode, rawKey string) error {
	switch mode {
	case "key":
		key, err := setupPublicKey(rawKey)
		if err != nil {
			return err
		}
		fields := strings.Fields(key)
		have := slices.ContainsFunc(sshGetAuthorizedKeys(), func(k sshAuthorizedKey) bool { return strings.Contains(k.Key, fields[1]) })
		if !have {
			if err := os.MkdirAll(filepath.Dir(SSHAuthorizedKeysPath), 0700); err != nil {
				return err
			}
			if err := sshAddAuthorizedKeyRun(key); err != nil {
				return setupBad("ssh_key", "The key could not be saved: "+err.Error())
			}
		}
		cfg, err := sshReadConfig()
		if err != nil {
			return setupBad("ssh_key", "The key is saved, but the SSH settings could not be read, so passwords stay on.")
		}
		now := sshCurrentSettings(cfg)
		want := sshSettings{PasswordAuth: "no", PubkeyAuth: "yes"}
		if now.PermitRootLogin == "no" {
			// the key is root's, with root logins off nobody could get in
			want.PermitRootLogin = "prohibit-password"
		}
		if now.PasswordAuth == want.PasswordAuth && now.PubkeyAuth == want.PubkeyAuth && want.PermitRootLogin == "" {
			return nil
		}
		if err := sshUpdateSettingsRun(want); err != nil {
			return setupBad("ssh_key", "The key is saved, but passwords stay on: "+err.Error())
		}
	case "close":
		// newer Ubuntu has a socket that would start SSH again at the first connection
		_ = setupSSHSystemctl("disable", "--now", "ssh.socket")
		if err := setupSSHSystemctl("disable", "--now", sshUnit()); err != nil {
			return setupBad("ssh", "SSH could not be closed.")
		}
	}
	return nil
}

func reopenSetupSSH(mode string) error {
	if !setupUnitActive("ssh.socket") && !setupUnitActive(sshUnit()) {
		if err := setupSSHSystemctl("enable", "--now", sshUnit()); err != nil {
			return setupBad("ssh", "SSH could not be opened again.")
		}
	}
	if mode == "key" {
		return nil
	}
	if err := sshUpdateSettingsRun(sshSettings{PasswordAuth: "yes"}); err != nil {
		return setupBad("ssh", "Passwords could not be turned on again: "+err.Error())
	}
	return nil
}

func applySetupSecurity(r *http.Request, v map[string]string) error {
	ee := licenseType() == "Enterprise"
	if v["scanner"] == "clamav" && !ee {
		return needEnterprise("ClamAV")
	}
	if !slices.Contains([]string{"", "key", "close"}, v["ssh"]) || !slices.Contains([]string{"", "imunify", "clamav"}, v["scanner"]) {
		return setupBad("", "Unknown choice.")
	}
	if u := auth.CurrentUser(r); setupOn(v, "twofa") && u != nil && !u.TOTPEnabled {
		return setupBad("twofa_code", "Enter the code from your app, or turn two-factor authentication off.")
	}
	// first, it's the only one that can be refused
	if v["ssh"] != "close" && setupOn(v, "ssh_open") {
		// it was closed or without passwords and the admin unticked it here
		if err := reopenSetupSSH(v["ssh"]); err != nil {
			return err
		}
	}
	if err := applySetupSSH(v["ssh"], v["ssh_key"]); err != nil {
		return err
	}
	if _, sent := v["fixes"]; sent {
		flag := func(k string) string {
			if setupOn(v, k) {
				return "on"
			}
			return "off"
		}
		if _, err := setIniValues(UpdatesConfigFilePath, map[string]map[string]string{"PANEL": {"autopatch": flag("fixes"), "autoupdate": flag("features")}}); err != nil {
			return err
		}
	}
	if _, sent := v["firewall"]; sent && setupOn(v, "firewall") != setupFirewallOn() {
		on := setupOn(v, "firewall")
		startSetupJob("firewall", func() (string, error) { return setupControl("csf", "system", on) })
	}
	if _, sent := v["crowdsec"]; sent && setupOn(v, "crowdsec") != setupCrowdSecOn() {
		on := setupOn(v, "crowdsec")
		startSetupJob("crowdsec", func() (string, error) {
			switch {
			case on && !setupHasCrowdSec():
				if !crowdsecInstallRunning() {
					if err := crowdsecInstallRun(); err != nil {
						return "", err
					}
				}
				return "", waitInstall(crowdsecInstallRunning, setupHasCrowdSec, CrowdSecInstallLogPath)
			case on:
				return "", setupCommand("opencli", "crowdsec", "start")
			}
			return "", setupCommand("opencli", "crowdsec", "stop")
		})
	}
	return applySetupScanner(v, ee)
}

var setupImunifyUnits = []string{"imunify-antivirus.socket", "imunify-antivirus-user.socket", "imunify-antivirus-sensor.socket", "imunify-antivirus.service"}

// setupImunifyOn is false for one that's installed and turned off
var setupImunifyOn = func() bool {
	return imunifyCommandAvailableRun("imunify360-agent") && (setupUnitActive("imunify-antivirus.service") || exec.Command("systemctl", "is-enabled", "--quiet", "imunify-antivirus.service").Run() == nil)
}

// applySetupScanner leaves one scanner on, the watcher for new files starts after it
func applySetupScanner(v map[string]string, ee bool) error {
	scanner, sent := v["scanner"]
	if !sent {
		return nil
	}
	mods := modulesEnabledList(ModulesConfigFilePath)
	if scanner == setupScannerNow(mods) && setupOn(v, "realtime") == setupHasRealtime() && setupJobList()["scanner"].State != "bad" {
		return nil
	}
	hadClam, hadImunify, installed := hasModule(mods, "malware_scan"), setupImunifyOn(), imunifyCommandAvailableRun("imunify360-agent")
	realtime := setupOn(v, "realtime") && scanner != ""
	var on, off []string
	if scanner == "clamav" {
		on = append(on, "malware_scan")
	} else if ee || hadClam {
		off = append(off, "malware_scan")
	}
	if _, err := setupModules(on, off); err != nil {
		return err
	}
	if scanner == "imunify" == hadImunify && (scanner == "clamav") == hadClam && realtime == setupHasRealtime() {
		return nil
	}
	startSetupJob("scanner", func() (string, error) {
		switch {
		case scanner == "imunify" && !installed:
			if !imunifyInstallRunning() {
				if err := imunifyInstallRun(); err != nil {
					return "", err
				}
			}
			if err := waitInstall(imunifyInstallRunning, func() bool { return imunifyCommandAvailableRun("imunify360-agent") }, ImunifyInstallLogPath); err != nil {
				return "", err
			}
		case scanner == "imunify":
			if err := setupCommand("systemctl", append([]string{"enable", "--now"}, setupImunifyUnits...)...); err != nil {
				return "", err
			}
			if err := setupCommand("opencli", "imunify", "start"); err != nil {
				return "", err
			}
		case hadImunify:
			// opencli stops only its page, the units run the scheduled scans
			if err := setupCommand("opencli", "imunify", "stop"); err != nil {
				return "", err
			}
			if err := setupCommand("systemctl", append([]string{"disable", "--now"}, setupImunifyUnits...)...); err != nil {
				return "", err
			}
		}
		if realtime {
			return "", setupCommand("opencli", "malware-realtime", "enable", "--scanner="+scanner)
		}
		if setupHasRealtime() {
			return "", setupCommand("opencli", "malware-realtime", "disable")
		}
		return "", nil
	})
	return nil
}

// setupNotifyKeys are the switches in notifications.ini behind each checkbox
var setupNotifyKeys = map[string]map[string][]string{
	"resources": {"DEFAULT": {"limit"}},
	"logins":    {"DEFAULT": {"login", "ssh"}},
	"attacks":   {"DEFAULT": {"attack"}},
	"version":   {"DEFAULT": {"update"}, "ACTIONS": {"docker_update"}},
	"backups":   {"ACTIONS": {"docker_backup"}},
	"mail":      {"DEFAULT": {"mail", "rbl", "smtp_block"}},
	"changes": {"ACTIONS": {"admin_create", "admin_delete", "admin_password", "admin_rename", "admin_suspend", "admin_unsuspend",
		"user_create", "user_delete", "user_status", "user_password", "user_rename"}},
}

// services that are checked when the list is empty
const setupNotifyServices = "panel,admin,caddy,podman,mysql,csf,phpmyadmin"

// sentinel has no switch for these, a limit of 100% is never passed
var setupNotifyLimits = map[string]string{"load": "20", "cpu": "90", "ram": "85", "du": "85"}

func setupSMTP(v map[string]string) (mailerSMTPConfig, error) {
	cfg := mailerSMTPConfig{Server: strings.TrimSpace(v["host"]), Username: strings.TrimSpace(v["username"]), Password: v["password"]}
	if cfg.Server == "" || strings.ContainsAny(cfg.Server, " /\r\n") {
		return cfg, setupBad("host", "Enter the address of the mail server, like smtp.example.com.")
	}
	if !isValidPort(v["port"]) {
		return cfg, setupBad("port", "The port has to be a number, usually 587 or 465.")
	}
	cfg.Port, _ = strconv.Atoi(v["port"])
	if cfg.Username != "" && !isValidSMTPUsername(cfg.Username) {
		return cfg, setupBad("username", "The username can't have spaces.")
	}
	if strings.ContainsAny(cfg.Password, "\r\n") {
		return cfg, setupBad("password", "The password can't have a line break.")
	}
	// the port says how the connection is protected, nobody has to know the difference
	cfg.UseSSL, cfg.UseTLS = cfg.Port == 465, cfg.Port != 465 && cfg.Port != 25
	saved := loadMailerSMTPConfig()
	if saved.Server == cfg.Server && saved.Port == cfg.Port {
		cfg.UseSSL, cfg.UseTLS = saved.UseSSL, saved.UseTLS
	}
	if cfg.Password == "" && saved.Server == cfg.Server && saved.Username == cfg.Username {
		cfg.Password = saved.Password
	}
	if isValidEmail(cfg.Username) {
		cfg.DefaultSender = cfg.Username
	} else if saved.Server == cfg.Server && saved.DefaultSender != "" {
		cfg.DefaultSender = saved.DefaultSender
	} else if d := generalAdminDomain(); isDomain(d) {
		cfg.DefaultSender = "openpanel@" + d
	}
	return cfg, nil
}

func applySetupNotifications(v map[string]string) error {
	panel := map[string]map[string]string{"DEFAULT": {}, "SMTP": {}}
	email, err := joinEmailList([]string{v["email"]})
	if err != nil {
		return setupBad("email", err.Error()+".")
	}
	panel["DEFAULT"]["email"] = email
	switch {
	case v["via"] == "local":
		for _, k := range []string{"mail_server", "mail_username", "mail_password"} {
			panel["SMTP"][k] = ""
		}
	case strings.TrimSpace(v["host"]) != "":
		cfg, err := setupSMTP(v)
		if err != nil {
			return err
		}
		title := map[bool]string{true: "True", false: "False"}
		panel["SMTP"] = map[string]string{
			"mail_server": cfg.Server, "mail_port": strconv.Itoa(cfg.Port), "mail_username": cfg.Username, "mail_password": cfg.Password,
			"mail_use_ssl": title[cfg.UseSSL], "mail_use_tls": title[cfg.UseTLS], "mail_default_sender": cfg.DefaultSender,
		}
	}
	hook, err := joinWebhookURLs([]string{v["webhook"]})
	if err != nil {
		return setupBad("webhook", "Enter an address that starts with https://.")
	}

	now := config.Load(NotificationsConfigPath)
	// a checkbox that wasn't touched leaves its settings alone, some of them can be on and some off
	v = maps.Clone(v)
	for box, is := range setupNotifyNow(now) {
		if v[box] == is {
			delete(v, box)
		}
	}
	ini := map[string]map[string]string{"DEFAULT": {"webhook_url": hook}, "ACTIONS": {}}
	for box, sections := range setupNotifyKeys {
		if _, sent := v[box]; !sent {
			continue
		}
		for sec, keys := range sections {
			for _, k := range keys {
				ini[sec][k] = onOffToYesNo(map[bool]string{true: "on"}[setupOn(v, box)])
			}
		}
	}
	if _, sent := v["resources"]; sent {
		for k, def := range setupNotifyLimits {
			cur := now.Get("DEFAULT", k, def)
			if !setupOn(v, "resources") {
				ini["DEFAULT"][k] = "100"
			} else if cur == "100" {
				ini["DEFAULT"][k] = def
			}
		}
	}
	// not a choice: the same check starts a stopped service again, so it always has its list
	if s := strings.TrimSpace(now.Get("DEFAULT", "services", "")); s == "" {
		ini["DEFAULT"]["services"] = setupNotifyServices
	}
	changed, err := setIniValues(config.OpenpanelConfigPath, panel)
	if err != nil {
		return err
	}
	if changed {
		setupReloadPanel()
	}
	_, err = setIniValues(NotificationsConfigPath, ini)
	return err
}

func applySetupDefaults(v map[string]string) error {
	raw, err := os.ReadFile(DefaultsEnvPath)
	if err != nil {
		return setupBad("", "The file with the defaults for new accounts was not found.")
	}
	want := map[string]string{}
	if ws := v["webserver"]; ws != "" {
		if ws == "litespeed" || !containsWebserver(availableWebservers(DefaultsComposeFilePath), ws) {
			return setupBad("webserver", "This webserver is not available here.")
		}
		want["WEB_SERVER"] = ws
	}
	db := v["database"]
	if db != "" {
		if !slices.Contains([]string{"mysql", "mariadb", "percona"}, db) {
			return setupBad("database", "This database is not available here.")
		}
		want["MYSQL_TYPE"] = strings.Replace(db, "percona", "mysql", 1)
	}
	if php := v["php"]; php != "" {
		if versions, err := discoverPHPVersions(phpIniDir); err != nil || !slices.Contains(versions, php) {
			return setupBad("php", "This PHP version is not available here.")
		}
		want["DEFAULT_PHP_VERSION"] = php
	}
	lines := strings.Split(string(raw), "\n")
	for i, line := range lines {
		key, cur, ok := strings.Cut(line, "=")
		if val, set := want[strings.TrimSpace(key)]; ok && set && strings.Trim(strings.TrimSpace(cur), `"'`) != val {
			lines[i] = strings.TrimSpace(key) + `="` + val + `"`
		}
	}
	if out := strings.Join(lines, "\n"); out != string(raw) {
		if err := safefile.Write(DefaultsEnvPath, []byte(out), 0644); err != nil {
			return err
		}
	}
	if db != "" {
		if compose, err := os.ReadFile(DefaultsComposeFilePath); err == nil && defaultsUsesPercona(string(compose)) != (db == "percona") {
			if out := setDefaultsComposePercona(string(compose), db == "percona"); out != string(compose) {
				if err := safefile.Write(DefaultsComposeFilePath, []byte(out), 0644); err != nil {
					return err
				}
			}
		}
	}
	if _, sent := v["wizard"]; sent {
		changed, err := setIniValues(config.OpenpanelConfigPath, map[string]map[string]string{"USERS": {"onboarding": onOffToYesNo(map[bool]string{true: "on"}[setupOn(v, "wizard")])}})
		if err != nil {
			return err
		}
		if changed {
			setupReloadPanel()
		}
	}
	return nil
}

// setupThemes are the themes on the Look step, graphite and default are built into OpenPanel
var setupThemes = []setupTheme{{"graphite", "Graphite"}, {"default", "Bootstrap"}, {"modern", "Modern"}, {"saturn", "Saturn"}, {"minimal", "Minimal"}}

type setupTheme struct{ Folder, Name string }

func applySetupLook(v map[string]string) error {
	def := map[string]string{"brand_name": "", "logo": "", "logo_dark": "", "favicon": ""}
	if setupOn(v, "brand") {
		name, _, _ := validateOpenpanelValue("brand_name", v["name"])
		if len(name) > 60 {
			return setupBad("name", "The name can have up to 60 characters.")
		}
		def["brand_name"] = strings.Join(strings.Fields(name), " ")
		now := config.Load(config.OpenpanelConfigPath)
		for _, k := range []string{"logo", "logo_dark", "favicon"} {
			// only a file uploaded here, or the address that was already in the settings
			if u := v[k]; u != "" && (brandURLRe.MatchString(u) || u == now.Get("DEFAULT", k, "")) {
				def[k] = u
			}
		}
		if !setupOn(v, "dark") {
			def["logo_dark"] = ""
		}
	}
	theme := v["theme"]
	if theme != "" && !slices.ContainsFunc(setupThemes, func(t setupTheme) bool { return t.Folder == theme }) && !validPanelThemeFolder(theme) {
		return setupBad("theme", "This theme is not on the list.")
	}
	want := map[string]map[string]string{"DEFAULT": def, "PANEL": {}}
	if _, sent := v["own_theme"]; sent {
		want["PANEL"]["allow_user_theme"] = onOffToYesNo(map[bool]string{true: "on"}[setupOn(v, "own_theme")])
	}
	later := ""
	if theme != "" {
		setupThemeWant.Store(theme)
	}
	switch {
	case theme == "default":
		want["PANEL"]["template"] = ""
	case theme != "" && validPanelThemeFolder(theme):
		want["PANEL"]["template"] = theme
	case theme != "":
		later = theme
	}
	changed, err := setIniValues(config.OpenpanelConfigPath, want)
	if err != nil {
		return err
	}
	if changed {
		for _, k := range brandUploadKeys {
			if !strings.HasPrefix(def[k], "/brand/"+k+".") {
				removeBrandUploads(k)
			}
		}
		setupBrandApps()
		setupReloadPanel()
	}
	if later != "" {
		startSetupJob("theme", func() (string, error) { return "", setupInstallTheme(later) })
	}
	return nil
}

var brandURLRe = regexp.MustCompile(`^/brand/(logo|logo_dark|favicon)\.(png|jpg|webp|gif|svg)\?v=[0-9a-f]{12}$`)

// setupInstallTheme downloads the theme and turns it on, OpenPanel keeps the old one until it's here
// setupThemeWant is the theme that was picked last
var setupThemeWant atomic.Value

func setupInstallTheme(folder string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	for _, t := range loadThemesList(ctx) {
		if t.Folder != folder {
			continue
		}
		if !validPanelThemeFolder(folder) {
			if err := installTheme(ctx, t, PanelThemesDir); err != nil {
				return fmt.Errorf("The %s theme could not be downloaded: %w", t.Name, err) //nolint:staticcheck // shown to the admin as it is
			}
			reapplyThemeSettings(folder)
		}
		if setupThemeWant.Load() != folder {
			// another theme was picked while this one was downloaded
			return nil
		}
		if _, err := setIniValues(config.OpenpanelConfigPath, map[string]map[string]string{"PANEL": {"template": folder}}); err != nil {
			return err
		}
		setupReloadPanel()
		return nil
	}
	return setupBad("", "The theme was not found in the theme list.")
}

func applySetupLanguages(v map[string]string) error {
	picked := setupList(v["installed"])
	def := localeBase(v["default"])
	if def == "" {
		def = "en"
	}
	var missing []string
	for _, l := range picked {
		if !localeDirRe.MatchString(l) {
			return setupBad("installed", "This language is not on the list.")
		}
		if base := localeBase(l); base != "en" && !dirExists(filepath.Join(TranslationsDir, base)) {
			missing = append(missing, l)
		}
	}
	if def != "en" && !slices.ContainsFunc(picked, func(l string) bool { return localeBase(l) == def }) {
		return setupBad("default", "Pick one of the installed languages.")
	}
	// languages that were taken off the list, never the one users have now by default before the new one is saved
	var gone []string
	entries, _ := os.ReadDir(TranslationsDir)
	for _, e := range entries {
		// one that isn't offered here was added by hand and stays
		listed := slices.ContainsFunc(setupLanguages, func(l setupLanguage) bool { return localeBase(l.Code) == e.Name() })
		if e.IsDir() && listed && e.Name() != "en" && !slices.ContainsFunc(picked, func(l string) bool { return localeBase(l) == e.Name() }) {
			gone = append(gone, e.Name())
		}
	}
	if len(missing) == 0 && len(gone) == 0 && readDefaultLocale() == def {
		return nil
	}
	startSetupJob("languages", func() (string, error) {
		if len(missing) > 0 {
			if err := localesInstallAllRun(missing); err != nil {
				return "", fmt.Errorf("The languages could not be downloaded: %w", err) //nolint:staticcheck // shown to the admin as it is
			}
			var failed []string
			for _, l := range missing {
				if !fileExists(localePoPath(l)) {
					failed = append(failed, l)
				}
			}
			if len(failed) > 0 {
				return "", errors.New("Not downloaded: " + strings.Join(failed, ", ") + ".")
			}
		}
		if readDefaultLocale() != def {
			if err := os.MkdirAll(filepath.Dir(DefaultLocaleFilePath), 0755); err != nil {
				return "", err
			}
			if err := safefile.Write(DefaultLocaleFilePath, []byte(def), 0644); err != nil {
				return "", err
			}
		}
		for _, base := range gone {
			if err := os.RemoveAll(filepath.Join(TranslationsDir, base)); err != nil {
				return "", err
			}
		}
		localesFlushCacheRun()
		return "", nil
	})
	return nil
}

func dirExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.IsDir()
}

// setupBackupEnv turns the fields of the chosen place into backup.env values
func setupBackupEnv(v map[string]string) (dest string, values map[string]string, err error) {
	get := func(k string) string {
		return strings.TrimSpace(strings.NewReplacer("\r", "", "\n", "").Replace(v[k]))
	}
	need := func(k, what string) string {
		x := get(k)
		if x == "" && err == nil {
			err = setupBad(k, "Fill in "+what+".")
		}
		return x
	}
	switch v["to"] {
	case "ssh":
		port := get("port")
		if port == "" {
			port = "22"
		}
		values = map[string]string{"SSH_HOST_NAME": need("host", "the host"), "SSH_PORT": port, "SSH_USER": need("user", "the username"), "SSH_PASSWORD": v["password"], "SSH_REMOTE_PATH": get("folder")}
		if !isValidPort(port) && err == nil {
			err = setupBad("port", "The port has to be a number, usually 22.")
		}
	case "s3":
		proto, host, ok := strings.Cut(need("endpoint", "the endpoint"), "://")
		if !ok {
			proto, host = "https", proto
		}
		values = map[string]string{"AWS_ENDPOINT": strings.TrimRight(host, "/"), "AWS_ENDPOINT_PROTO": proto, "AWS_S3_BUCKET_NAME": need("bucket", "the bucket"), "AWS_ACCESS_KEY_ID": need("access_key", "the access key"), "AWS_SECRET_ACCESS_KEY": v["secret"]}
	case "webdav":
		values = map[string]string{"WEBDAV_URL": need("url", "the address"), "WEBDAV_PATH": get("folder"), "WEBDAV_USERNAME": get("user"), "WEBDAV_PASSWORD": v["password"]}
		if err == nil && !isHTTPSURL(values["WEBDAV_URL"]) && !strings.HasPrefix(values["WEBDAV_URL"], "http://") {
			err = setupBad("url", "The address has to start with https://.")
		}
	case "azure":
		values = map[string]string{"AZURE_STORAGE_ACCOUNT_NAME": need("account", "the account name"), "AZURE_STORAGE_PRIMARY_ACCOUNT_KEY": v["secret"], "AZURE_STORAGE_CONTAINER_NAME": need("container", "the container")}
	case "dropbox":
		values = map[string]string{"DROPBOX_APP_KEY": need("access_key", "the app key"), "DROPBOX_APP_SECRET": v["secret"], "DROPBOX_REFRESH_TOKEN": v["token"], "DROPBOX_REMOTE_PATH": get("folder")}
	default:
		return "", nil, setupBad("to", "Pick where the backups go.")
	}
	if err != nil {
		return "", nil, err
	}
	// a secret left empty on a second visit keeps the saved one
	saved, _ := os.ReadFile(BackupEnvPath)
	have := backupEnvValues(string(saved))
	for k, x := range values {
		if x == "" && backupEnvSecretRe.MatchString(k) {
			if have[k] == "" {
				return "", nil, setupBad(map[string]string{"SSH_PASSWORD": "password", "WEBDAV_PASSWORD": "password", "DROPBOX_REFRESH_TOKEN": "token",
					"AWS_SECRET_ACCESS_KEY": "secret", "AZURE_STORAGE_PRIMARY_ACCOUNT_KEY": "secret", "DROPBOX_APP_SECRET": "secret"}[k], "Fill in the password or key too.")
			}
			values[k] = have[k]
		}
		if strings.ContainsAny(values[k], "\r\n") {
			return "", nil, setupBad("", "A value can't have a line break.")
		}
	}
	return v["to"], values, nil
}

func setupBackupSchedule(often string) error {
	job, found := backupsUserCronJob()
	if !found {
		return setupBad("", "The backup task was not found in the schedule of this server.")
	}
	if job.Schedule != backupScheduleChoices[often] {
		if err := addOrUpdateCron(job.LineNumber, backupScheduleChoices[often], true); err != nil {
			return err
		}
	}
	return setAdminBackupsSkeletonMarker(often != "disabled")
}

// setupReach tries a new SSH server first, reading its key alone waits 15 seconds for one that doesn't answer
var setupReach = func(before, after string) error {
	was, is := backupEnvValues(before), backupEnvValues(after)
	if is["SSH_HOST_NAME"] == "" || was["SSH_HOST_NAME"] == is["SSH_HOST_NAME"] && was["SSH_PORT"] == is["SSH_PORT"] {
		return nil
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(is["SSH_HOST_NAME"], cmp.Or(is["SSH_PORT"], "22")), 4*time.Second)
	if err != nil {
		return err
	}
	return conn.Close()
}

func applySetupBackups(v map[string]string) (complete bool, err error) {
	switch v["mode"] {
	case "":
		return false, nil
	case "users":
		if licenseType() != "Enterprise" {
			return false, needEnterprise("Backups by users")
		}
		if err := setupBackupSchedule("disabled"); err != nil {
			return false, err
		}
		_, err := setupModules([]string{"backups"}, nil)
		return err == nil, err
	case "admin":
	default:
		return false, setupBad("", "Unknown choice.")
	}
	if v["to"] == "later" || v["to"] == "" {
		return false, nil
	}
	often := v["often"]
	if often == "disabled" || backupScheduleChoices[often] == "" {
		return false, setupBad("often", "Pick how often.")
	}
	keep, convErr := strconv.Atoi(v["keep"])
	if convErr != nil || keep < 1 || keep > 365 {
		return false, setupBad("keep", "Pick how long to keep them.")
	}
	dest, values, err := setupBackupEnv(v)
	if err != nil {
		return false, err
	}
	raw, err := os.ReadFile(BackupEnvPath)
	if err != nil {
		return false, setupBad("", "The file with the backup settings was not found.")
	}
	env := setBackupEnvValue(renderBackupEnvForm(string(raw), dest, values, nil), "BACKUP_RETENTION_DAYS", strconv.Itoa(keep))
	pinErr := setupReach(string(raw), env)
	if pinErr == nil {
		env, pinErr = pinBackupSSHHostKey(string(raw), env)
	}
	if pinErr != nil {
		return false, setupBad("host", "The server could not be reached, check the host and the port.")
	}
	if _, err := writeBackupEnv([]byte(env)); err != nil {
		return false, err
	}
	return true, setupBackupSchedule(often)
}
