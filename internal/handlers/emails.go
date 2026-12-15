// This file implements mail server settings, account management, the
// delivery queue, reports, and webmail autologin. Domain rate-limiting
// (postfwd) is in email_domain_limits.go.
package handlers

import (
	"bufio"
	"context"
	"crypto/hmac"
	cryptorand "crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"openadmin/internal/auth"
	"openadmin/internal/config"
	"openadmin/internal/podman"
)

// Emails bundles all /emails/* handlers.
type Emails struct {
	Sessions   *auth.Manager
	PublicIP   string
	MasterPass string // dovecot master password, loaded once at startup
	MySQL      *sql.DB
}

const emailsMailserverContainerName = "openadmin_mailserver"
const emailsMasterUser = "openpanel"

var emailsRegex = regexp.MustCompile(`^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$`)

// EmailsDovecotSecretKeyPath is the dovecot master-password secret file, shared with the user panel which sets the same master user
var EmailsDovecotSecretKeyPath = "/etc/openpanel/openpanel/dovecot_master.key"

// LoadDovecotMasterPass reads the dovecot master-password secret from disk.
// Like auth.LoadSecretKey, this is unique-per-server secret material
// normally provisioned by the installer, so a from-source/dev/fresh-order
// build generates and persists one instead of refusing to start.
func LoadDovecotMasterPass() (string, error) {
	raw, err := os.ReadFile(EmailsDovecotSecretKeyPath)
	if err == nil {
		return strings.TrimSpace(string(raw)), nil
	}
	if !os.IsNotExist(err) {
		return "", fmt.Errorf("failed to read dovecot master secret file %s: %w", EmailsDovecotSecretKeyPath, err)
	}
	// the user panel may create the same file at the same time, O_EXCL makes one of them win and the other reads it
	b := make([]byte, 32)
	if _, err := cryptorand.Read(b); err != nil {
		return "", err
	}
	secret := hex.EncodeToString(b)
	f, err := os.OpenFile(EmailsDovecotSecretKeyPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if os.IsExist(err) {
		raw, err = os.ReadFile(EmailsDovecotSecretKeyPath)
		return strings.TrimSpace(string(raw)), err
	}
	if err != nil {
		return "", fmt.Errorf("failed to create dovecot master secret file %s: %w", EmailsDovecotSecretKeyPath, err)
	}
	defer f.Close()
	if _, err := f.WriteString(secret); err != nil {
		return "", err
	}
	return secret, nil
}

// EmailsMailComposeFile / EmailsMailserverEnvFile / EmailsCaddyRedirectsPath
// / EmailsCaddyConfigDir are the hardcoded paths used by the mail server
// integration.
var (
	EmailsMailComposeFile    = "/usr/local/mail/openmail/compose.yml"
	EmailsMailserverEnvFile  = "/usr/local/mail/openmail/mailserver.env"
	EmailsCaddyRedirectsPath = "/etc/openpanel/caddy/redirects.conf"
	EmailsCaddyConfigDir     = "/etc/openpanel/caddy/"
	EmailsReportsDataDir     = "/usr/local/admin/templates/emails/data"
	EmailsReportsIndexFile   = "/usr/local/admin/templates/emails/reports.html"
)

// mailReportJinjaExtendsRe/BlockRe/EndblockRe strip the Jinja2 wrapper lines
// still emitted by the mail-report generator, a holdover from OpenAdmin's
// pre-Go, Flask-based UI where these files used to extend that app's own
// base.html layout. That layout no longer exists, so left alone these three
// lines would render as literal text at the top/bottom of the report; the
// content between them is already plain, fully-rendered HTML (Tailwind
// classes + a small amount of Alpine.js) with no other Jinja directives, so
// stripping just these three fixed lines is enough to make the file usable
// as a standalone document.
var (
	mailReportJinjaExtendsRe  = regexp.MustCompile(`(?m)^\{%-?\s*extends\s+['"][^'"]*['"]\s*-?%\}\s*\n?`)
	mailReportJinjaBlockRe    = regexp.MustCompile(`(?m)^\{%-?\s*block\s+content\s*-?%\}\s*\n?`)
	mailReportJinjaEndblockRe = regexp.MustCompile(`(?m)^\{%-?\s*endblock\s*-?%\}\s*\n?`)
)

// mailReportDocTemplate wraps a stripped report fragment in a minimal
// standalone document that pulls in the same Tailwind build and Alpine.js
// bundle OpenAdmin's own chrome uses, plus the same dark-mode class toggle,
// so the report (which was authored against those same classes) renders
// correctly whether opened directly or embedded in an iframe.
const mailReportDocTemplate = `<!doctype html>
<html lang="en" class="h-full">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<script>if(localStorage.getItem('color-theme')==='dark'||(!('color-theme' in localStorage)&&window.matchMedia('(prefers-color-scheme: dark)').matches)){document.documentElement.classList.add('dark');}</script>
<link rel="stylesheet" href="/static/dist/output.css">
<script defer src="/static/dist/js/alpinejs3xx.min.js"></script>
</head>
<body class="h-full bg-white antialiased dark:bg-gray-950 text-gray-800 dark:text-white">
%s
</body>
</html>
`

// prepareMailReportHTML strips the Jinja wrapper lines if present and, only
// in that case, wraps the remaining content in a standalone document.
// Report-data fragments that were never Jinja-wrapped (e.g. the per-month
// day-index files fetched and parsed via innerHTML by reports.html's
// calendar picker) are returned unchanged, since wrapping those in a full
// document would break that innerHTML parsing.
func prepareMailReportHTML(raw []byte) []byte {
	if !mailReportJinjaExtendsRe.Match(raw) {
		return raw
	}
	content := mailReportJinjaExtendsRe.ReplaceAll(raw, nil)
	content = mailReportJinjaBlockRe.ReplaceAll(content, nil)
	content = mailReportJinjaEndblockRe.ReplaceAll(content, nil)
	return []byte(fmt.Sprintf(mailReportDocTemplate, content))
}

// emailsPodmanPsRun / emailsRestartMailserverRun are injectable so tests
// never shell out to real podman/bash.
var emailsPodmanPsRun = func(filterArgs ...string) (string, error) {
	args := append([]string{"ps"}, filterArgs...)
	cmd, err := podman.Command("default", args...)
	if err != nil {
		return "", err
	}
	out, err := cmd.Output()
	return string(out), err
}

// the webmail depends on the mailserver so it goes down too, otherwise podman keeps the old container and env changes never apply
const emailsRestartMailserverScript = `cd /usr/local/mail/openmail/ || exit 1
rc=$(podman ps --format '{{.Names}}' | grep -qx openadmin_roundcube && echo 1)
gl=$(podman ps --format '{{.Names}}' | grep -qx openadmin_golub && echo 1)
podman-compose down roundcube golub mailserver
podman-compose up -d mailserver
if [ -n "$rc" ]; then podman-compose up -d roundcube; fi
if [ -n "$gl" ]; then podman-compose up -d golub; fi`

// webmail clients the admin can pick, only one runs since both use port 8080
var (
	webmailClients     = map[string]bool{"roundcube": true, "golub": true}
	webmailClientNames = map[string]string{"roundcube": "Roundcube", "golub": "Golub"}
)

// emailsWebmailSwitchRun swaps only the webmail container, a few seconds unless the image has to be pulled first
var emailsWebmailSwitchRun = func(client string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "opencli", "email-webmail", "client", client).CombinedOutput()
	return string(out), err
}

// lastLine is the part of opencli output worth showing, its final message
func lastLine(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if l := strings.TrimSpace(lines[len(lines)-1]); l != "" {
		return l
	}
	return "unknown error"
}

var emailsRestartMailserverRun = func() {
	cmd := exec.Command("/bin/bash", "-c", emailsRestartMailserverScript)
	if cmd.Start() == nil {
		go cmd.Wait()
	}
}

// mailserver status is asked for on every email page, podman ps is ~50ms so it's reused for a few seconds
var (
	mailserverStatusMu  sync.Mutex
	mailserverStatusAt  time.Time
	mailserverStatusVal string
)

var mailserverStatusTTL = 5 * time.Second

func checkMailserverStatus() string {
	mailserverStatusMu.Lock()
	defer mailserverStatusMu.Unlock()
	if time.Since(mailserverStatusAt) < mailserverStatusTTL {
		return mailserverStatusVal
	}
	mailserverStatusVal, mailserverStatusAt = readMailserverStatus(), time.Now()
	return mailserverStatusVal
}

// resetMailserverStatus is for anything that starts or stops the mailserver
func resetMailserverStatus() {
	mailserverStatusMu.Lock()
	mailserverStatusAt = time.Time{}
	mailserverStatusMu.Unlock()
}

func readMailserverStatus() string {
	if _, err := os.Stat(EmailsMailComposeFile); err != nil {
		return "not_installed"
	}
	out, err := emailsPodmanPsRun("--filter", "name="+emailsMailserverContainerName, "--filter", "status=running", "--format", "{{.Names}}")
	if err != nil {
		return "unknown"
	}
	if strings.Contains(out, emailsMailserverContainerName) {
		return "running"
	}
	return "stopped"
}

func checkWebmailStatus() (string, []string) {
	if _, err := os.Stat(EmailsMailComposeFile); err != nil {
		return "not_installed", nil
	}
	services := []string{"sogo", "roundcube", "snappymail", "golub"}
	out, err := emailsPodmanPsRun("--filter", "status=running", "--format", "{{.Names}}")
	if err != nil {
		return "unknown", nil
	}
	names := map[string]bool{}
	for _, n := range strings.Split(out, "\n") {
		names[strings.TrimSpace(n)] = true
	}
	var running []string
	for _, s := range services {
		if names["openadmin_"+s] || (s != "golub" && s != "roundcube" && strings.Contains(out, s)) {
			running = append(running, s)
		}
	}
	if len(running) > 0 {
		return "running", running
	}
	return "stopped", nil
}

// parseMailserverEnvFile is shared by parse_env_file() (all keys) and
// update_env_variable() (single-key rewrite).
func parseMailserverEnvFile(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data := map[string]string{}
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, found := strings.Cut(line, "="); found {
			data[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return data, scanner.Err()
}

// parseEnvFile returns every key from mailserver.env, plus a synthetic
// ENABLE_POSTFWD derived from whether postfwd.cf exists.
func parseEnvFile() (map[string]string, error) {
	data, err := parseMailserverEnvFile(EmailsMailserverEnvFile)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(PostfwdConfigPath); err == nil {
		data["ENABLE_POSTFWD"] = "1"
	} else {
		data["ENABLE_POSTFWD"] = "0"
	}
	return data, nil
}

// updateEnvVariable rewrites a single existing key in mailserver.env,
// erroring if the file or key is missing.
func updateEnvVariable(key, newValue string) error {
	data, err := parseMailserverEnvFile(EmailsMailserverEnvFile)
	if err != nil {
		return err
	}
	if _, ok := data[key]; !ok {
		return fmt.Errorf("%s not found in the configuration", key)
	}
	return updateEnvVariables(map[string]string{key: newValue})
}

// updateEnvVariables sets keys in mailserver.env in one write, keeping comments and order, missing keys go at the end
func updateEnvVariables(vals map[string]string) error {
	raw, err := os.ReadFile(EmailsMailserverEnvFile)
	if err != nil {
		return err
	}
	mode := os.FileMode(0644)
	if st, err := os.Stat(EmailsMailserverEnvFile); err == nil {
		mode = st.Mode().Perm()
	}
	done := map[string]bool{}
	lines := strings.Split(strings.TrimRight(string(raw), "\n"), "\n")
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		k, _, found := strings.Cut(t, "=")
		k = strings.TrimSpace(k)
		if v, ok := vals[k]; found && ok {
			lines[i] = k + "=" + v
			done[k] = true
		}
	}
	keys := make([]string, 0, len(vals))
	for k := range vals {
		if !done[k] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		lines = append(lines, k+"="+vals[k])
	}
	return os.WriteFile(EmailsMailserverEnvFile, []byte(strings.Join(lines, "\n")+"\n"), mode)
}

// relayHostRe allows a host, an IP or postfix's [host]:port form
var relayHostRe = regexp.MustCompile(`^[A-Za-z0-9.\-\[\]:]*$`)

// relaySettingsFromForm validates the relay form, values go into an env file so no whitespace, quotes or $
func relaySettingsFromForm(r *http.Request) (map[string]string, string) {
	vals := map[string]string{}
	for _, key := range []string{"DEFAULT_RELAY_HOST", "RELAY_HOST", "RELAY_PORT", "RELAY_USER", "RELAY_PASSWORD"} {
		v := strings.TrimSpace(r.PostFormValue(key))
		if len(v) > 255 || strings.ContainsAny(v, "\"'`$\\") || strings.IndexFunc(v, func(c rune) bool { return c <= ' ' || c == 0x7f }) >= 0 {
			return nil, "Invalid " + key + ": no spaces, quotes, $ or backslashes, up to 255 characters."
		}
		vals[key] = v
	}
	for _, key := range []string{"DEFAULT_RELAY_HOST", "RELAY_HOST"} {
		if !relayHostRe.MatchString(vals[key]) {
			return nil, "Invalid " + key + ": use a hostname or IP, optionally as [host]:port."
		}
	}
	if p := vals["RELAY_PORT"]; p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return nil, "Invalid relay port."
		}
	} else if vals["RELAY_HOST"] != "" {
		return nil, "Relay port is required when a relay host is set."
	}
	return vals, ""
}

// updateWebmailRedirect is unused -- like dnsSlaveReachableViaSSH in
// dns_cluster.go, it's defined but never called anywhere in this package.
// Kept in place rather than removed.
var webmailRedirectRe = regexp.MustCompile(`(redir @webmail\s+)https?://[^/\s]+(:\d+)?(/\S*?)?\s+301`)

func updateWebmailRedirect(domain string) error {
	raw, err := os.ReadFile(EmailsCaddyRedirectsPath)
	if err != nil {
		return err
	}
	protocol := "https"
	if isIPv4(domain) {
		protocol = "http"
	}
	updated := webmailRedirectRe.ReplaceAllString(string(raw), "${1}"+protocol+"://"+domain+" 301")
	return os.WriteFile(EmailsCaddyRedirectsPath, []byte(updated), 0644)
}

// getEmailStorageLocation / isValidEmailStorageLocation / updateEmailStorageLocation
// mirror the "added in 1.7.58" storage-path settings, added to admin.ini's
// [EMAIL] section.
func getEmailStorageLocation() string {
	return config.Load(config.AdminConfigPath).Get("EMAIL", "email_storage_location", "/var/mail/")
}

func isValidEmailStorageLocation(value string) bool {
	if value == "" {
		return false
	}
	if value == "user_dir" {
		return true
	}
	if filepath.IsAbs(value) {
		if strings.Contains(value, "\x00") || strings.Contains(value, "..") {
			return false
		}
		return true
	}
	return false
}

func updateEmailStorageLocation(newValue string) error {
	data := config.Load(config.AdminConfigPath)
	data.Set("EMAIL", "email_storage_location", newValue)
	return config.Save(config.AdminConfigPath, data)
}

type emailQuota struct {
	Email string `json:"email"`
	Quota string `json:"quota"`
}

// emailsListAccountsRun tries opencli first, falling back to reading
// postfix-accounts.cf directly if that fails.
var emailsListAccountsRun = func() []emailQuota {
	out, err := exec.Command("opencli", "email-setup", "email", "list").Output()
	if err == nil {
		var result []emailQuota
		for _, line := range strings.Split(string(out), "\n") {
			if !strings.HasPrefix(line, "*") {
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			result = append(result, emailQuota{Email: fields[1], Quota: strings.Join(fields[2:], " ")})
		}
		return result
	}

	return emailAccountsFromFile()
}

// docker-mailserver's account and quota files, a changed mtime on either means the account list changed
var (
	EmailsAccountsFile = "/usr/local/mail/openmail/docker-data/dms/config/postfix-accounts.cf"
	EmailsQuotasFile   = "/usr/local/mail/openmail/docker-data/dms/config/dovecot-quotas.cf"
)

// emailAccountsFromFile lists accounts without the container, quota usage is unknown so it's left empty
func emailAccountsFromFile() []emailQuota {
	raw, err := os.ReadFile(EmailsAccountsFile)
	if err != nil {
		return nil
	}
	var result []emailQuota
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.Contains(line, "|") {
			continue
		}
		email := strings.TrimSpace(strings.SplitN(line, "|", 2)[0])
		if email != "" {
			result = append(result, emailQuota{Email: email, Quota: ""})
		}
	}
	return result
}

// emailAccountsCount counts accounts from the file, enough to know whether any exist without asking the container
func emailAccountsCount() int {
	return len(emailAccountsFromFile())
}

var (
	emailAccountsMu      sync.Mutex
	emailAccountsCache   []emailQuota
	emailAccountsKey     string
	emailAccountsFetched time.Time
)

// emailAccountsTTL bounds how stale the quota usage numbers get, adding or removing accounts invalidates right away
const emailAccountsTTL = time.Minute

func emailAccountsCacheKey() string {
	key := ""
	for _, p := range []string{EmailsAccountsFile, EmailsQuotasFile} {
		if info, err := os.Stat(p); err == nil {
			key += fmt.Sprintf("%d:%d;", info.ModTime().UnixNano(), info.Size())
		} else {
			key += "-;"
		}
	}
	return key
}

// cachedEmailAccounts is emailsListAccountsRun, which asks the container for every account's quota, reused until the account files change or a minute passes
func cachedEmailAccounts() []emailQuota {
	key := emailAccountsCacheKey()
	emailAccountsMu.Lock()
	if key == emailAccountsKey && time.Since(emailAccountsFetched) < emailAccountsTTL {
		defer emailAccountsMu.Unlock()
		return emailAccountsCache
	}
	emailAccountsMu.Unlock()
	// not under the lock, a page asking for the last known usage must never wait on the container
	accounts := emailsListAccountsRun()
	emailAccountsMu.Lock()
	emailAccountsCache, emailAccountsKey, emailAccountsFetched = accounts, key, time.Now()
	emailAccountsMu.Unlock()
	return accounts
}

var emailAccountsRefreshing bool

// emailUsageNow returns the last known quota usage per account right away, fresh is false when it's outdated and a refresh was started in the background
func emailUsageNow() (usage map[string]string, fresh bool) {
	key := emailAccountsCacheKey()
	emailAccountsMu.Lock()
	fresh = key == emailAccountsKey && time.Since(emailAccountsFetched) < emailAccountsTTL
	usage = make(map[string]string, len(emailAccountsCache))
	for _, a := range emailAccountsCache {
		usage[a.Email] = a.Quota
	}
	if !fresh && !emailAccountsRefreshing {
		emailAccountsRefreshing = true
		go func() {
			cachedEmailAccounts()
			emailAccountsMu.Lock()
			emailAccountsRefreshing = false
			emailAccountsMu.Unlock()
		}()
	}
	emailAccountsMu.Unlock()
	return usage, fresh
}

// emailQuotaLimits reads dovecot-quotas.cf, email:limit per line, accounts without a line are unlimited
func emailQuotaLimits() map[string]string {
	limits := map[string]string{}
	raw, err := os.ReadFile(EmailsQuotasFile)
	if err != nil {
		return limits
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if email, limit, ok := strings.Cut(strings.TrimSpace(line), ":"); ok && email != "" {
			limits[email] = strings.TrimSpace(limit)
		}
	}
	return limits
}

// emailAccountsQuick lists the accounts from the mailserver's own files with the last known usage, the same shape as the opencli list
func emailAccountsQuick() (accounts []emailQuota, fresh bool) {
	usage, fresh := emailUsageNow()
	limits := emailQuotaLimits()
	for _, a := range emailAccountsFromFile() {
		if q, ok := usage[a.Email]; ok {
			a.Quota = q
		} else {
			limit := limits[a.Email]
			if limit == "" {
				limit = "~"
			}
			a.Quota = "( - / " + limit + " ) [0%]"
			fresh = false
		}
		accounts = append(accounts, a)
	}
	return accounts, fresh
}

// resetEmailAccountsCache drops the cached list, after our own changes and in tests that swap emailsListAccountsRun
func resetEmailAccountsCache() {
	emailAccountsMu.Lock()
	defer emailAccountsMu.Unlock()
	emailAccountsCache, emailAccountsKey, emailAccountsFetched = nil, "", time.Time{}
}

// emailAccountsFor lists accounts from the container when it's up, from the account file when it's installed but not running
func emailAccountsFor(mailserverStatus string) (accounts []emailQuota, fromFile bool) {
	if mailserverStatus == "running" {
		return cachedEmailAccounts(), false
	}
	return emailAccountsFromFile(), true
}

// changesEmailAccounts is true for opencli email-setup calls that add or delete accounts or change a quota
func changesEmailAccounts(args []string) bool {
	if len(args) < 4 || args[1] != "email-setup" {
		return false
	}
	switch args[2] + " " + args[3] {
	case "email add", "email del", "quota set", "quota del":
		return true
	}
	return false
}

// emailQuotaPct pulls the usage percent out of quota text like "12M / 1G [1%]"
func emailQuotaPct(quota string) int {
	if m := emailQuotaPctRe.FindStringSubmatch(quota); m != nil {
		n, _ := strconv.Atoi(m[1])
		return n
	}
	return 0
}

var emailQuotaPctRe = regexp.MustCompile(`\[(\d+)%\]`)

// ServeEmailsSettings handles GET/POST /emails/settings.
func (e *Emails) ServeEmailsSettings(w http.ResponseWriter, r *http.Request) {
	totalCount := emailAccountsCount()

	if r.Method == http.MethodPost {
		r.ParseForm()
		webmailSoftware := r.PostFormValue("webmail-software")
		webmailDomain := r.PostFormValue("webmail-domain")
		storageType := r.PostFormValue("storage_type")
		emailStorageLocation := r.PostFormValue("email_storage_location")

		switch {
		case r.PostForm.Has("RELAY_HOST"):
			vals, errMsg := relaySettingsFromForm(r)
			if errMsg != "" {
				auth.AddFlash(w, r, e.Sessions, errMsg, "error")
			} else if err := updateEnvVariables(vals); err != nil {
				auth.AddFlash(w, r, e.Sessions, "Failed to update relay settings: "+err.Error(), "error")
			} else {
				emailsRestartMailserverRun()
				resetMailserverStatus()
				auth.AddFlash(w, r, e.Sessions, "Relay configuration updated! Mailserver will be restarted in the background to apply it.", "success")
			}
			http.Redirect(w, r, "/emails/settings", http.StatusSeeOther)
			return

		case storageType != "" && emailStorageLocation != "":
			if storageType != "user_dir" && storageType != "custom" {
				http.Error(w, "Invalid storage_type", http.StatusBadRequest)
				return
			}
			if storageType == "user_dir" {
				emailStorageLocation = storageType
			}
			if totalCount != 0 {
				auth.AddFlash(w, r, e.Sessions, "Error: Email storage location cannot be changed when email accounts already exist.", "error")
			} else if !isValidEmailStorageLocation(emailStorageLocation) {
				auth.AddFlash(w, r, e.Sessions, "Error: Invalid email storage location. Provide either 'user_dir' or full path.", "error")
			} else if err := updateEmailStorageLocation(emailStorageLocation); err != nil {
				auth.AddFlash(w, r, e.Sessions, "Error: "+err.Error(), "error")
			} else {
				auth.AddFlash(w, r, e.Sessions, "Email storage location updated successfully. Make sure to stop and start Mailserver for new storage to apply", "success")
			}
			http.Redirect(w, r, "/emails/settings", http.StatusSeeOther)
			return

		case webmailDomain != "":
			webmailDomain = strings.TrimPrefix(webmailDomain, "http://")
			webmailDomain = strings.TrimPrefix(webmailDomain, "https://")
			webmailDomain = strings.TrimSuffix(webmailDomain, "/")

			if webmailDomainAlreadyConfigured(webmailDomain) {
				auth.AddFlash(w, r, e.Sessions, fmt.Sprintf("Error setting webmail domain: '%s' already exists in Caddy configuration.", webmailDomain), "error")
			} else if err := exec.Command("opencli", "email-webmail", "domain", webmailDomain).Run(); err != nil {
				auth.AddFlash(w, r, e.Sessions, "Failed to update webmail domain.", "error")
			} else {
				auth.AddFlash(w, r, e.Sessions, "Webmail domain updated successfully!", "success")
				if webmailDomainUnresolved(webmailDomain) {
					_ = auth.AddFlash(w, r, e.Sessions, webmailDomain+" has no DNS record yet. Point it at this server, webmail links use http://"+e.PublicIP+":8080 until it resolves.", "warning")
				}
			}
			http.Redirect(w, r, "/emails/settings", http.StatusSeeOther)
			return

		case webmailSoftware != "":
			if webmailClients[webmailSoftware] {
				// the first switch to golub pulls its image, which can outlast the 30s write timeout
				longStream(w, 5*time.Minute)
				if out, err := emailsWebmailSwitchRun(webmailSoftware); err != nil {
					auth.AddFlash(w, r, e.Sessions, "Failed to switch the webmail client to "+webmailClientNames[webmailSoftware]+": "+lastLine(out), "danger")
				} else {
					auth.AddFlash(w, r, e.Sessions, "Webmail client is now "+webmailClientNames[webmailSoftware]+".", "success")
				}
			} else {
				auth.AddFlash(w, r, e.Sessions, "Invalid webmail client selected.", "danger")
			}
			http.Redirect(w, r, "/emails/settings", http.StatusSeeOther)
			return

		default:
			checkboxKeys := []string{
				"ENABLE_POSTFWD", "ENABLE_AMAVIS", "ENABLE_DNSBL", "ENABLE_RSPAMD",
				"ENABLE_SPAMASSASSIN", "ENABLE_MTA_STS", "ENABLE_OPENDKIM", "ENABLE_OPENDMARC",
				"ENABLE_POP3", "ENABLE_IMAP", "ENABLE_CLAMAV", "ENABLE_FAIL2BAN",
				"SMTP_ONLY", "ENABLE_SRS",
			}
			var triggeredServices []string
			for _, key := range checkboxKeys {
				value := r.PostFormValue(key)
				if value == "" {
					value = "0"
				}
				if key == "ENABLE_POSTFWD" {
					action := "disable"
					if value == "1" {
						action = "enable"
					}
					_ = exec.Command("opencli", "email-server", "postfwd", action).Start()
				} else {
					_ = updateEnvVariable(key, value)
				}
				if key == "ENABLE_FAIL2BAN" {
					triggeredServices = append(triggeredServices, "Fail2Ban")
				} else if key == "ENABLE_CLAMAV" {
					triggeredServices = append(triggeredServices, "ClamAV")
				}
			}

			emailsRestartMailserverRun()
			resetMailserverStatus()

			if len(triggeredServices) > 0 {
				auth.AddFlash(w, r, e.Sessions, fmt.Sprintf("Configuration updated! %s require Mailserver to be recreated. Make sure to stop&start the service.", strings.Join(triggeredServices, " and ")), "info")
			} else {
				auth.AddFlash(w, r, e.Sessions, "Configuration updated successfully! Mailserver will be restarted in the background to apply new configuration.", "success")
			}
		}
	}

	webmailStatus, webmailServices := checkWebmailStatus()
	mailserverStatus := checkMailserverStatus()
	webmailDomain := getWebmailDomain(e.PublicIP)
	configData, envErr := parseEnvFile()
	// without a hostname the compose file falls back to local.host, an unreadable env file is not that
	hostnameMissing := envErr == nil && strings.Trim(configData["OVERRIDE_HOSTNAME"], `"' `) == ""
	emailStorageLocation := getEmailStorageLocation()

	if r.URL.Query().Get("output") == "json" {
		writeJSON(w, map[string]interface{}{
			"webmail-status":         webmailStatus,
			"webmail-domain":         webmailDomain,
			"webmail-selected":       nonNilStrings(webmailServices),
			"mailserver-status":      mailserverStatus,
			"emails":                 totalCount,
			"config_data":            configData,
			"email_storage_location": emailStorageLocation,
		})
		return
	}

	renderGzip(w, r, "emails_settings.html", mergeChrome(map[string]interface{}{
		"MailserverStatus":     mailserverStatus,
		"Installing":           emailsInstallRunning(),
		"EmailsModuleEnabled":  hasModule(modulesEnabledList(ModulesConfigFilePath), "emails"),
		"WebmailStatus":        webmailStatus,
		"WebmailServices":      webmailServices,
		"WebmailDomain":        webmailDomain,
		"WebmailUnresolved":    webmailUnresolvedHost(webmailDomain),
		"WebmailFallback":      "http://" + e.PublicIP + ":8080",
		"ConfigData":           configData,
		"HostnameMissing":      hostnameMissing,
		"Emails":               totalCount,
		"EmailStorageLocation": emailStorageLocation,
		"Flashes":              auth.PopFlashes(w, r, e.Sessions),
	}, r, "Email settings"))
}

// runEmailsCmd is a 30s-timeout subprocess wrapper shared by the
// /emails/api/* endpoints.
var runEmailsCmd = func(args []string) (bool, string) {
	if changesEmailAccounts(args) {
		defer resetEmailAccountsCache()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	out, err := cmd.CombinedOutput()
	if ctx.Err() == context.DeadlineExceeded {
		return false, "Command timed out."
	}
	if err != nil {
		if _, isExit := err.(*exec.ExitError); !isExit {
			return false, err.Error()
		}
	}
	return err == nil, strings.TrimSpace(string(out))
}

type emailsAPIRequest struct {
	Email    string   `json:"email"`
	Password string   `json:"password"`
	Quota    string   `json:"quota"`
	Action   string   `json:"action"`
	Type     string   `json:"type"`
	Emails   []string `json:"emails"`
	// also remove the mailbox data, off by default so deleting an account keeps its emails
	DeleteEmails bool `json:"delete_emails"`
}

// ServeUpdatePassword, ServeQuotaSet, ServeQuotaDel, ServeRestrict, and
// ServeDeleteEmails handle POST /emails/api/*.
//
// SECURITY: these 5 routes require a logged-in session (auth.RequireLogin),
// matching every sibling /emails/* route. Without that check they'd be
// reachable completely unauthenticated, letting anyone who can reach the
// admin panel change any mailbox's password, quota, or send/receive
// restrictions, or delete accounts outright.
func (e *Emails) ServeUpdatePassword(w http.ResponseWriter, r *http.Request) {
	var body emailsAPIRequest
	json.NewDecoder(r.Body).Decode(&body)
	email := strings.TrimSpace(body.Email)
	password := strings.TrimSpace(body.Password)
	if email == "" || password == "" {
		writeJSONMessage(w, http.StatusBadRequest, "Email and password are required.")
		return
	}
	if !scopeFor(r, e.MySQL).AllowsEmail(email) {
		writeJSONMessage(w, http.StatusForbidden, "Email is not on a domain of your users.")
		return
	}
	ok, out := runEmailsCmd([]string{"opencli", "email-setup", "email", "update", email, password})
	if ok {
		writeJSON(w, map[string]string{"message": "Password updated."})
		return
	}
	writeJSONMessage(w, http.StatusInternalServerError, "Failed: "+out)
}

// emailQuotaRe is what docker-mailserver's setup quota set accepts
var emailQuotaRe = regexp.MustCompile(`^([0-9]+[BkMGT]|0)$`)

// normalizeEmailQuota fixes the unit's case so 2g or 512K still pass, then checks it against what the mailserver takes
func normalizeEmailQuota(q string) (string, bool) {
	q = strings.TrimSpace(q)
	if n := len(q); n > 1 {
		u := strings.ToUpper(q[n-1:])
		if u == "K" {
			u = "k"
		}
		q = q[:n-1] + u
	}
	return q, emailQuotaRe.MatchString(q)
}

func (e *Emails) ServeQuotaSet(w http.ResponseWriter, r *http.Request) {
	var body emailsAPIRequest
	json.NewDecoder(r.Body).Decode(&body)
	email := strings.TrimSpace(body.Email)
	quota := strings.TrimSpace(body.Quota)
	if email == "" || quota == "" {
		writeJSONMessage(w, http.StatusBadRequest, "Email and quota are required.")
		return
	}
	quota, valid := normalizeEmailQuota(quota)
	if !valid {
		writeJSONMessage(w, http.StatusBadRequest, "Invalid quota, use 0 for no limit or a whole number with B, k, M, G or T, like 512M or 2G.")
		return
	}
	if !scopeFor(r, e.MySQL).AllowsEmail(email) {
		writeJSONMessage(w, http.StatusForbidden, "Email is not on a domain of your users.")
		return
	}
	ok, out := runEmailsCmd([]string{"opencli", "email-setup", "quota", "set", email, quota})
	if ok {
		writeJSON(w, map[string]string{"message": "Quota updated."})
		return
	}
	writeJSONMessage(w, http.StatusInternalServerError, "Failed: "+out)
}

func (e *Emails) ServeQuotaDel(w http.ResponseWriter, r *http.Request) {
	var body emailsAPIRequest
	json.NewDecoder(r.Body).Decode(&body)
	email := strings.TrimSpace(body.Email)
	if email == "" {
		writeJSONMessage(w, http.StatusBadRequest, "Email is required.")
		return
	}
	if !scopeFor(r, e.MySQL).AllowsEmail(email) {
		writeJSONMessage(w, http.StatusForbidden, "Email is not on a domain of your users.")
		return
	}
	ok, out := runEmailsCmd([]string{"opencli", "email-setup", "quota", "del", email})
	if ok {
		writeJSON(w, map[string]string{"message": "Quota removed."})
		return
	}
	writeJSONMessage(w, http.StatusInternalServerError, "Failed: "+out)
}

func (e *Emails) ServeRestrict(w http.ResponseWriter, r *http.Request) {
	var body emailsAPIRequest
	json.NewDecoder(r.Body).Decode(&body)
	email := strings.TrimSpace(body.Email)
	action := strings.TrimSpace(body.Action)
	rtype := strings.TrimSpace(body.Type)
	if email == "" || (action != "add" && action != "del") || (rtype != "send" && rtype != "receive") {
		writeJSONMessage(w, http.StatusBadRequest, "Invalid parameters.")
		return
	}
	if !scopeFor(r, e.MySQL).AllowsEmail(email) {
		writeJSONMessage(w, http.StatusForbidden, "Email is not on a domain of your users.")
		return
	}
	ok, out := runEmailsCmd([]string{"opencli", "email-setup", "email", "restrict", action, rtype, email})
	if ok {
		writeJSON(w, map[string]string{"message": "Restriction updated."})
		return
	}
	writeJSONMessage(w, http.StatusInternalServerError, "Failed: "+out)
}

// emailDelArgs is the opencli call without the addresses: -y also removes the mailbox data, -n keeps it (without either the mailserver asks, and with no terminal it keeps it)
func emailDelArgs(deleteEmails bool) []string {
	flag := "-n"
	if deleteEmails {
		flag = "-y"
	}
	return []string{"opencli", "email-setup", "email", "del", flag}
}

func (e *Emails) ServeDeleteEmails(w http.ResponseWriter, r *http.Request) {
	var body emailsAPIRequest
	json.NewDecoder(r.Body).Decode(&body)
	if len(body.Emails) == 0 {
		writeJSONMessage(w, http.StatusBadRequest, "No emails provided.")
		return
	}
	if !scopeFor(r, e.MySQL).AllowsEmails(body.Emails) {
		writeJSONMessage(w, http.StatusForbidden, "Some of these emails are not on a domain of your users.")
		return
	}
	args := append(emailDelArgs(body.DeleteEmails), body.Emails...)
	ok, out := runEmailsCmd(args)
	if ok {
		writeJSON(w, map[string]string{"message": fmt.Sprintf("Deleted %d account(s).", len(body.Emails))})
		return
	}
	writeJSONMessage(w, http.StatusInternalServerError, "Failed: "+out)
}

// ServeEmailsAccounts handles GET/POST /emails/accounts. Note that POST is
// accepted but never actually branches on request method -- both verbs run
// identical logic. Preserved as-is rather than trimmed to GET-only.
func (e *Emails) ServeEmailsAccounts(w http.ResponseWriter, r *http.Request) {
	outputJSON := r.URL.Query().Get("output") == "json"
	mailserverStatus := checkMailserverStatus()

	var accounts []emailQuota
	fromFile := false
	usageFresh := true
	if mailserverStatus != "not_installed" {
		if mailserverStatus == "running" && !outputJSON {
			accounts, usageFresh = emailAccountsQuick()
		} else {
			accounts, fromFile = emailAccountsFor(mailserverStatus)
		}
		scope := scopeFor(r, e.MySQL)
		accounts = filterRows(scope, accounts, func(a emailQuota) bool { return scope.AllowsEmail(a.Email) })
	}
	// container down and nothing in the account file, the stopped page is all there is to show
	if mailserverStatus != "running" && len(accounts) == 0 {
		if outputJSON {
			writeJSON(w, map[string]string{"status": mailserverStatus})
			return
		}
		// docker-mailserver doesn't stay up without an account, so the first one has to be addable from here
		var domains []emailDomainOption
		if mailserverStatus != "not_installed" {
			domains = e.emailDomainOptions(r)
		}
		renderGzip(w, r, "emails_accounts.html", mergeChrome(map[string]interface{}{
			"MailserverStatus": mailserverStatus,
			"CanAddEmail":      mailserverStatus != "not_installed",
			"EmailDomains":     domains,
			"Installing":       emailsInstallRunning(),
			"Emails":           nil,
			"EmailPairs":       [][3]interface{}{},
			"Flashes":          auth.PopFlashes(w, r, e.Sessions),
		}, r, "Accounts"))
		return
	}

	if outputJSON {
		if fromFile {
			writeJSON(w, map[string]interface{}{"status": mailserverStatus, "emails": accounts, "from_file": true})
			return
		}
		writeJSON(w, map[string]interface{}{"emails": accounts})
		return
	}
	// the usage percent is worked out here once instead of a regex per row in the browser
	// slots 3-7 are filled in by the multi-server merge, then filters and the send/receive restrictions
	filters := e.emailFilterCounts(accounts)
	sendBlocked, receiveBlocked := emailRestricted(EmailsSendAccessFile), emailRestricted(EmailsReceiveAccessFile)
	owners := emailDomainOwners(e.MySQL)
	pairs := make([][]interface{}, 0, len(accounts))
	for _, a := range accounts {
		pairs = append(pairs, []interface{}{a.Email, a.Quota, emailQuotaPct(a.Quota), "", "", "", "", "", filters[a.Email], sendBlocked[strings.ToLower(a.Email)], receiveBlocked[strings.ToLower(a.Email)], owners[emailDomainOf(a.Email)]})
	}
	// mailboxes whose account was deleted with its emails kept, the header links to a list of them
	orphans := e.emailOrphanRows(r, owners)
	data := map[string]interface{}{
		"MailserverStatus": mailserverStatus,
		"CanAddEmail":      true,
		"EmailDomains":     e.emailDomainOptions(r),
		"FromFile":         fromFile,
		"Installing":       emailsInstallRunning(),
		"Emails":           accounts,
		"EmailPairs":       pairs,
		"UsagePending":     !usageFresh,
		"Orphans":          orphans,
		"Flashes":          auth.PopFlashes(w, r, e.Sessions),
	}
	// every bulk action goes through the container, so there's none to offer while it's down
	if !fromFile {
		data["BulkActions"] = EmailAccountsBulkActions()
	}
	// ?info=<address> shows the same connect-a-mail-app block as the user panel
	if info := r.URL.Query().Get("info"); info != "" {
		for _, a := range accounts {
			if strings.EqualFold(a.Email, info) {
				data["ConnInfo"] = emailConnectionInfo(a.Email, e.PublicIP)
				break
			}
		}
	}
	renderGzip(w, r, "emails_accounts.html", mergeChrome(data, r, "Accounts"))
}

// emailConnInfo is what a mail app needs to reach this server's mailserver
type emailConnInfo struct {
	Address  string
	Host     string
	IMAPPort int
	POP3Port int
	SMTPPort int
	Security string
	SSL      bool
}

// emailConnectionInfo follows mailserver.env, TLS only exists once opencli domain gave it a hostname with a cert, mail.<domain> once opencli email-sni got that one
var emailConnectionInfo = func(address, publicIP string) emailConnInfo {
	env, _ := parseMailserverEnvFile(EmailsMailserverEnvFile)
	if host := env["OVERRIDE_HOSTNAME"]; host != "" && env["SSL_TYPE"] != "" {
		return emailsDomainHost(emailConnInfo{Address: address, Host: host, IMAPPort: 993, POP3Port: 995, SMTPPort: 465, Security: "SSL/TLS", SSL: true}, publicIP)
	}
	return emailConnInfo{Address: address, Host: publicIP, IMAPPort: 143, POP3Port: 110, SMTPPort: 587, Security: "No encryption"}
}

// getEmailQueue is postqueue -j, a var so tests can hand it a queue
var getEmailQueue = func() []map[string]interface{} {
	cmd, err := podman.Command("default", "exec", emailsMailserverContainerName, "postqueue", "-j")
	if err != nil {
		return nil
	}
	out, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return nil
	}
	defer cmd.Wait()
	// decoded as it streams, a big queue is 100+ MB of json
	var queue []map[string]interface{}
	dec := json.NewDecoder(out)
	for {
		var entry map[string]interface{}
		if dec.Decode(&entry) != nil {
			break
		}
		queue = append(queue, entry)
	}
	return queue
}

// ServeEmailsQueue handles GET/POST /emails/queue. Like ServeEmailsAccounts,
// POST is accepted but never actually distinguished from GET.
func (e *Emails) ServeEmailsQueue(w http.ResponseWriter, r *http.Request) {
	mailserverStatus := checkMailserverStatus()
	if r.URL.Query().Get("output") == "json" {
		queue := scopeFor(r, e.MySQL).filterQueue(getEmailQueue())
		writeJSON(w, map[string]interface{}{"queue": queue, "mailserver_status": mailserverStatus})
		return
	}
	// the Refresh button skips the short cache
	if r.URL.Query().Get("refresh") == "1" {
		invalidateEmailQueueCache()
	}
	all := filterRows(scopeFor(r, e.MySQL), cachedEmailQueueRows(), scopeFor(r, e.MySQL).queueRowVisible)
	queueFilter := r.URL.Query().Get("queue")
	query := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	rows := make([]queueRow, 0, len(all))
	for _, row := range all {
		if (queueFilter == "" || row.Queue == queueFilter) && queueRowMatches(row, query) {
			rows = append(rows, row)
		}
	}
	sortCol, sortDirection := readSort(r, queueSortKeys)
	sortQueueRows(rows, sortCol, sortDirection)
	// a queue can hold tens of thousands of messages, only one page goes into the html
	pages := (len(rows) + emailQueuePageSize - 1) / emailQueuePageSize
	page, _ := strconv.Atoi(r.URL.Query().Get("page"))
	if page < 1 {
		page = 1
	}
	if pages > 0 && page > pages {
		page = pages
	}
	start := (page - 1) * emailQueuePageSize
	end := start + emailQueuePageSize
	if start > len(rows) {
		start = len(rows)
	}
	if end > len(rows) {
		end = len(rows)
	}
	pageRows := rows[start:end]
	queueIDs := make([]string, 0, len(pageRows))
	for _, row := range pageRows {
		queueIDs = append(queueIDs, row.ID)
	}
	// sort links and paging keep the search and the queue filter
	keep := url.Values{}
	if v := r.URL.Query().Get("q"); v != "" {
		keep.Set("q", v)
	}
	if queueFilter != "" {
		keep.Set("queue", queueFilter)
	}
	pageURL := func(n int) string {
		v := url.Values{}
		for k, vs := range keep {
			v[k] = vs
		}
		if sortCol != "" {
			v.Set("sort", sortCol)
			v.Set("direction", sortDirection)
		}
		v.Set("page", strconv.Itoa(n))
		return "/emails/queue?" + v.Encode()
	}
	data := map[string]interface{}{
		"MailserverStatus": mailserverStatus,
		"Installing":       emailsInstallRunning(),
		"SortExtra":        keep,
		"PrevURL":          map[bool]string{true: pageURL(page - 1)}[page > 1],
		"NextURL":          map[bool]string{true: pageURL(page + 1)}[page < pages],
		"Queue":            pageRows,
		"QueueIDs":         queueIDs,
		"Total":            len(all),
		"Matched":          len(rows),
		"Counts":           queueCounts(all),
		"QueueFilter":      queueFilter,
		"Query":            r.URL.Query().Get("q"),
		"Page":             page,
		"Pages":            pages,
		"FirstRow":         start + 1,
		"LastRow":          end,
		"SortCol":          sortCol,
		"SortDirection":    sortDirection,
		"Flashes":          auth.PopFlashes(w, r, e.Sessions),
	}
	// ?view=<queue id> opens the details of one message above the table, only for ids this admin can see
	if id := r.URL.Query().Get("view"); id != "" {
		for _, row := range all {
			if row.ID == id {
				data["Detail"] = row
				data["DetailHeaders"] = queueMessageHeaders(id)
				break
			}
		}
		if data["Detail"] == nil {
			data["DetailGone"] = id
		}
	}
	renderGzip(w, r, "emails_queue.html", mergeChrome(data, r, "Email queue"))
}

// ServeEmailsQueueAction handles POST /emails/queue/action.
func (e *Emails) ServeEmailsQueueAction(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	action := r.PostFormValue("action")
	scope := r.PostFormValue("scope")
	queueIDs := r.PostForm["queue_ids"]

	run := func(args ...string) error {
		cmd, err := podman.Command("default", args...)
		if err != nil {
			return err
		}
		return cmd.Run()
	}

	// a reseller never gets the whole-queue commands, only their own message ids
	if rs := scopeFor(r, e.MySQL); rs != nil {
		if (action != "retry" && action != "delete") || (scope != "all" && scope != "selected") {
			writeJSONError2(w, http.StatusBadRequest, "Invalid action.")
			return
		}
		targets, ok := rs.queueTargets(getEmailQueue(), scope, queueIDs)
		if !ok {
			writeJSONError2(w, http.StatusForbidden, "Some of these messages are not from or to your users.")
			return
		}
		scope, queueIDs = "selected", targets
	}

	var err error
	switch {
	case action == "retry" && scope == "all":
		err = run("exec", emailsMailserverContainerName, "postqueue", "-f")
	case action == "retry" && scope == "selected":
		for _, qid := range queueIDs {
			if e := run("exec", emailsMailserverContainerName, "postqueue", "-i", qid); e != nil {
				err = e
			}
		}
	case action == "delete" && scope == "all":
		err = run("exec", emailsMailserverContainerName, "postsuper", "-d", "ALL")
	case action == "delete" && scope == "selected":
		for _, qid := range queueIDs {
			if e := run("exec", emailsMailserverContainerName, "postsuper", "-d", qid); e != nil {
				err = e
			}
		}
	}

	invalidateEmailQueueCache()
	if err != nil {
		writeJSONError2(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]bool{"success": true})
}

// writeJSONError2 writes {"success": false, "error": ...} -- a distinct
// shape from writeJSONError's {"error": ...}.
func writeJSONError2(w http.ResponseWriter, status int, errMsg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]interface{}{"success": false, "error": errMsg})
}

// writeJSONMessage writes {"message": ...} -- the shape used by the
// /emails/api/* endpoints (distinct from writeJSONError's {"error": ...}
// shape used elsewhere in this package).
func writeJSONMessage(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"message": message})
}

// ServeEmailsReports handles GET /emails/reports.
func (e *Emails) ServeEmailsReports(w http.ResponseWriter, r *http.Request) {
	status := checkMailserverStatus()
	flashes := auth.PopFlashes(w, r, e.Sessions)
	switch status {
	case "not_installed":
		renderGzip(w, r, "emails_mailserver_not_installed_with_header.html", mergeChrome(map[string]interface{}{
			"Flashes":    flashes,
			"Installing": emailsInstallRunning(),
		}, r, "Email reports"))
	case "stopped":
		renderGzip(w, r, "emails_mailserver_stopped_with_header.html", mergeChrome(map[string]interface{}{
			"Flashes": flashes,
		}, r, "Email reports"))
	default:
		_, err := os.Stat(EmailsReportsIndexFile)
		renderGzip(w, r, "emails_reports.html", mergeChrome(map[string]interface{}{
			"Flashes":      flashes,
			"ReportsExist": err == nil,
		}, r, "Email reports"))
	}
}

// ServeShowReport handles GET /emails/data/{filename}. No response caching
// is applied, since these reports should always be served fresh. Reports
// are dynamically generated HTML files (not part of this Go binary's
// embedded template set), so they're served as raw bytes (after stripping
// any leftover Jinja wrapper, see prepareMailReportHTML) rather than run
// through html/template.
func (e *Emails) ServeShowReport(w http.ResponseWriter, r *http.Request) {
	filename := r.PathValue("filename")
	safeName := filepath.Base(filename)
	if safeName != filename {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	raw, err := os.ReadFile(filepath.Join(EmailsReportsDataDir, safeName))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(prepareMailReportHTML(raw))
}

// ServeReportsIndex handles GET /emails/reports/view -- the iframe target
// embedded by emails_reports.html (same pattern as the imunify/CSF iframes),
// serving the report generator's own calendar-picker index page.
func (e *Emails) ServeReportsIndex(w http.ResponseWriter, r *http.Request) {
	raw, err := os.ReadFile(EmailsReportsIndexFile)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(prepareMailReportHTML(raw))
}

func isIPv4(value string) bool {
	parts := strings.Split(value, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for _, c := range p {
			if c < '0' || c > '9' {
				return false
			}
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}

// webmailDomainRun is swapped out in tests
var webmailDomainRun = func() (string, error) {
	out, err := exec.Command("opencli", "email-webmail").Output()
	return string(out), err
}

func getWebmailDomain(publicIP string) string {
	out, err := webmailDomainRun()
	if err != nil {
		return ""
	}
	output := strings.TrimRight(strings.TrimSpace(out), "/")
	if output != "" {
		if isIPv4(output) {
			return "http://" + output + ":8080/"
		}
		return "https://" + output + "/"
	}
	return "http://" + publicIP + ":8080/"
}

func mailserverExistsAndRunning() bool {
	out, err := emailsPodmanPsRun("-a", "--format", "{{.Names}}")
	if err != nil {
		return false
	}
	found := false
	for _, line := range strings.Split(out, "\n") {
		if line == emailsMailserverContainerName {
			found = true
		}
	}
	if !found {
		return false
	}
	cmd, err := podman.Command("default", "inspect", "-f", "{{.State.Running}}", emailsMailserverContainerName)
	if err != nil {
		return false
	}
	out2, err := cmd.Output()
	if err != nil {
		return false
	}
	return strings.ToLower(strings.TrimSpace(string(out2))) == "true"
}

// EnsureMasterUser is called once at process startup. It returns false
// (and logs) on any failure rather than propagating an error -- there is
// nothing to propagate to at startup.
func EnsureMasterUser(masterPass string) bool {
	if !mailserverExistsAndRunning() {
		return false
	}
	listCmd, err := podman.Command("default", "exec", emailsMailserverContainerName, "setup", "dovecot-master", "list")
	if err != nil {
		return false
	}
	out, err := listCmd.Output()
	if err != nil {
		return false
	}

	action := "add"
	if strings.Contains(string(out), emailsMasterUser) {
		// every update writes a new salt, the mailserver then regenerates all accounts and chown -Rs every mailbox, so skip it when the password already matches
		if masterPassMatches(masterPass) {
			return true
		}
		action = "update"
	}

	setCmd, err := podman.Command("default", "exec", emailsMailserverContainerName, "setup", "dovecot-master", action, emailsMasterUser, masterPass)
	if err != nil {
		return false
	}
	return setCmd.Run() == nil
}

// masterPassMatches checks the stored master hash with doveadm, which only reads
func masterPassMatches(masterPass string) bool {
	script := `h=$(grep "^` + emailsMasterUser + `|" /tmp/docker-mailserver/dovecot-masters.cf | cut -d"|" -f2-); [ -n "$h" ] && doveadm pw -t "$h" -p "$1" >/dev/null 2>&1`
	cmd, err := podman.Command("default", "exec", emailsMailserverContainerName, "sh", "-c", script, "sh", masterPass)
	if err != nil {
		return false
	}
	return cmd.Run() == nil
}

// webmailToken generates 32 cryptographically random bytes, base64url-
// encoded with no padding. (autologin.go's generateRandomToken is
// intentionally NOT reused here -- it's math/rand-based, which is fine for
// its own non-cryptographic use case, but this token guards an actual IMAP
// credential handoff and must stay CSPRNG-backed.)
func webmailToken() (string, error) {
	b := make([]byte, 32)
	if _, err := cryptorand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// createWebmailToken writes a short-lived signed session payload into a
// file inside the roundcube container for its autologin.php to consume.
var createWebmailToken = func(email, masterPass string) (string, bool) {
	token, err := webmailToken()
	if err != nil {
		return "", false
	}
	payload := map[string]interface{}{
		"email":     email,
		"imap_user": email + "*" + emailsMasterUser,
		"imap_pass": masterPass,
		"expires":   time.Now().UTC().Add(30 * time.Second).Format(time.RFC3339),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return "", false
	}
	tokenFile := "/tmp/wmt_" + token

	cmd, err := podman.Command("default", "exec", "-i", "openadmin_roundcube", "sh", "-c",
		fmt.Sprintf("tee %s && chown www-data:www-data %s", tokenFile, tokenFile))
	if err != nil {
		return "", false
	}
	cmd.Stdin = strings.NewReader(string(body))
	if err := cmd.Run(); err != nil {
		return "", false
	}
	return token, true
}

// EmailsGolubSSOKeyPath is the secret golub verifies SSO tokens with, opencli makes it when switching to golub and the user panel signs with it too
var EmailsGolubSSOKeyPath = "/etc/openpanel/openpanel/golub_sso.key"

// golub refuses tokens that live longer than a minute
const golubTokenTTL = 30 * time.Second

// golubSSOToken signs email|expires|nonce|lang|theme the way golub verifies it, golub then logs in as email*openpanel
func golubSSOToken(secret, email string, now time.Time) (string, error) {
	if len(secret) < 32 {
		return "", fmt.Errorf("golub SSO key is missing or too short")
	}
	nonce := make([]byte, 16)
	if _, err := cryptorand.Read(nonce); err != nil {
		return "", err
	}
	payload := strings.Join([]string{email, strconv.FormatInt(now.Add(golubTokenTTL).Unix(), 10), hex.EncodeToString(nonce), "", ""}, "|")
	m := hmac.New(sha256.New, []byte(secret))
	m.Write([]byte(payload))
	enc := base64.RawURLEncoding
	return enc.EncodeToString([]byte(payload)) + "." + enc.EncodeToString(m.Sum(nil)), nil
}

// createGolubToken reads the shared SSO key and signs a token for email
var createGolubToken = func(email string) (string, bool) {
	secret, err := os.ReadFile(EmailsGolubSSOKeyPath)
	if err != nil {
		return "", false
	}
	token, err := golubSSOToken(strings.TrimSpace(string(secret)), email, time.Now())
	if err != nil {
		return "", false
	}
	return token, true
}

// runningWebmailClient says which webmail client runs, golub, roundcube or "" for none
var runningWebmailClient = func() string {
	_, running := checkWebmailStatus()
	for _, c := range running {
		if c == "golub" || c == "roundcube" {
			return c
		}
	}
	return ""
}

// ServeEmailsWebmailLink handles GET /emails/webmail/{email}.
func (e *Emails) ServeEmailsWebmailLink(w http.ResponseWriter, r *http.Request) {
	email := r.PathValue("email")
	webmailURL := webmailLinkBase(e.PublicIP)

	if !emailsRegex.MatchString(email) {
		http.Error(w, "Invalid email format", http.StatusInternalServerError)
		return
	}
	if !scopeFor(r, e.MySQL).AllowsEmail(email) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	base := strings.TrimRight(webmailURL, "/")
	if runningWebmailClient() == "golub" {
		token, ok := createGolubToken(email)
		if !ok {
			auth.AddFlash(w, r, e.Sessions, "Error creating a Golub session for user. Check that "+EmailsGolubSSOKeyPath+" exists.", "danger")
			http.Redirect(w, r, webmailURL, http.StatusSeeOther)
			return
		}
		http.Redirect(w, r, base+"/sso?token="+token, http.StatusSeeOther)
		return
	}

	if e.MasterPass == "" {
		http.Redirect(w, r, webmailURL, http.StatusSeeOther)
		return
	}

	token, ok := createWebmailToken(email, e.MasterPass)
	if !ok {
		auth.AddFlash(w, r, e.Sessions, "Error creating a session for user. Check if the webmail service is running.", "danger")
		http.Redirect(w, r, webmailURL, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, base+"/autologin.php?token="+token, http.StatusSeeOther)
}

func emailDomainOf(address string) string {
	if at := strings.LastIndex(address, "@"); at > 0 {
		return strings.ToLower(address[at+1:])
	}
	return ""
}

// emailDomainOwners maps each domain to its user so the accounts search can match by owner
func emailDomainOwners(db *sql.DB) map[string]string {
	out := map[string]string{}
	if db == nil {
		return out
	}
	rows, err := db.Query(`SELECT d.domain_url, u.username FROM domains d JOIN users u ON d.user_id = u.id`)
	if err != nil {
		return out
	}
	defer rows.Close()
	for rows.Next() {
		var d, u string
		if rows.Scan(&d, &u) == nil {
			out[strings.ToLower(d)] = stripSuspendedPrefix(u)
		}
	}
	return out
}
