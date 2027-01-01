package handlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/config"
	"openadmin/internal/safefile"
	"openadmin/internal/webtemplates"
)

// NotificationSettings bundles the /settings/notifications handlers.
type NotificationSettings struct {
	Sessions *auth.Manager
	// panel DB, only used for the domain count behind the traffic recommendations
	MySQL *sql.DB
}

var (
	NotificationsConfigPath = "/etc/openpanel/openadmin/config/notifications.ini"
	SSHWhitelistPath        = "/etc/openpanel/openadmin/ssh_whitelist.conf"
)

var (
	notifNumericKeys = []string{"load", "cpu", "ram", "du", "swap", "mail_bounce", "mail_defer"}
	httpNumericKeys  = []string{"max_total_conn", "max_conn_per_ip"}
	defaultToggles   = []string{"update", "attack", "ratelimit", "limit", "login", "ssh", "reboot", "dns", "mail", "rbl", "smtp_block", "mail_hold", "smart"}
	// emails waiting before sentinel warns, 0 turns the check off
	mailQueueKey     = "mail_queue"
	mailQueueDefault = "500"
	mailQueueMax     = 1000000
	actionToggles    = []string{
		"admin_status", "admin_api", "admin_create", "reseller_create",
		"admin_password", "admin_rename", "admin_suspend", "admin_unsuspend",
		"admin_delete", "admin_port", "reseller_rename",
		"waf_domain", "waf_status",
		"user_status", "user_create", "user_delete", "user_email",
		"user_ip", "user_password", "user_rename", "user_plan", "user_transfer", "user_quota",
		"ftp_create", "ftp_delete", "ftp_password",
		"domains_add", "domains_delete", "domains_status", "domains_ssl", "domains_hsts",
		"imunify_scan", "realtime_scan", "docker_backup", "docker_update",
	}
)

type notificationSettingsPageData struct {
	webtemplates.Chrome
	MailServer        string
	MailPort          string
	MailUseSSL        string
	MailUseTLS        string
	MailDebug         string
	MailUsername      string
	MailPassword      string
	MailDefaultSender string
	// nothing saved yet, the form shows the local mailserver that's used instead
	MailLocalDefault   bool
	EmailAddress       string
	EmailAddressesJSON string
	WebhookURLs        []string
	WebhookURLsJSON    string
	SSHWhitelist       string
	ConfigData         config.Data
	Services           []notifServiceView
	Thresholds         []notifThresholdView
	ServerActions      []notifToggleView
	UserActions        []notifToggleView
	UserActionGroups   []notifActionGroup
	TotalConnAdvice    connAdvice
	PerIPConnAdvice    connAdvice
	WhitelistIdeas     []whitelistSuggestion
	AttackEnabled      bool
	MaxTotalConn       string
	MaxConnPerIP       string
	MailQueue          string
	MailHold           bool
	CSRFToken          string
	Flashes            []auth.Flash
}

type notifServiceView struct {
	Key, Name, Desc string
	Enabled         bool
	WhenOff, WhenOn string
}

type notifThresholdView struct {
	Key, Label, Value         string
	ShowPercent               bool
	Hint                      string
	WarnBelow, WarnAbove      int
	WarnLowText, WarnHighText string
}

type notifToggleView struct {
	Key, Label, Tooltip string
	Checked             bool
	IsAttack            bool
}

var notifServiceOrder = []struct{ Key, Name, Desc string }{
	{"panel", "OpenPanel", "Receive a notification when OpenPanel UI fails."},
	{"admin", "OpenAdmin", "Receive a notification when OpenAdmin UI fails."},
	{"caddy", "Caddy", "Receive a notification when webserver is not responding."},
	{"mysql", "MySQL", "Receive a notification when database is unreachable."},
	{"phpmyadmin", "phpMyAdmin", "Receive a notification when phpMyAdmin is down and users can't open their databases."},
	{"podman", "Podman", "Receive a notification when Podman service is down."},
	{"named", "BIND9", "Receive a notification when DNS service is down or not responding to requests."},
	{"csf", "Sentinel Firewall", "Receive a notification when CSF is disabled."},
}

var notifThresholdOrder = []struct{ Key, Label string }{
	{"load", "Load Avg."},
	{"cpu", "CPU"},
	{"ram", "Memory"},
	{"du", "Disk Usage"},
	{"swap", "SWAP"},
	{"mail_bounce", "Mail bounced"},
	{"mail_defer", "Mail deferred"},
}

var notifServerActionOrder = []struct{ Key, Label, Tooltip string }{
	{"reboot", "Server reboot", "Triggered when the server is restarted."},
	{"attack", "Unusual traffic or SYN flood", "Fires when suspicious traffic or DDoS attacks are detected."},
	{"ratelimit", "Visitors blocked by rate limit", "Checked every 6 hours: fires when visitors to a domain got 429 Too Many Requests from the rate limits. Users who turned on this alert in OpenPanel > Account > Notifications also get an email for their own domains."},
	{"limit", "Out of Memory (OOM) errors", "Check journal logs for system services and user processes killed by OOM in the last 24 hours."},
	{"smart", "Disk problems (SMART)", "Only on dedicated servers, checked once an hour: fires when a disk reports that it's failing, has bad or unreadable sectors, is almost worn out, too hot, stops answering or disappears. When this is off, Server > Resource usage still shows the health of the disks."},
	{"dns", "DNS issue detected", "Triggered when the panel domain or nameservers are misconfigured or not resolving to this server. Disable if using external nameservers or Cloudflare proxy."},
	{"login", "OpenAdmin login from new IP", `Triggered when the OpenAdmin panel is accessed from an unrecognized IP address. IP can be whitelisted in "Login Whitelist" below.`},
	{"ssh", "SSH login from new IP", `Triggered when root SSH access is detected from an unknown IP address. IP can be whitelisted in "Login Whitelist" below.`},
	{"update", "New update available", "Triggered when a new version of OpenPanel is available for update."},
	{"mail", "Mail delivery problems", "Checked once a day from yesterday's mail log, the same numbers as Emails > Summary reports: fires when bounced or deferred mail goes over the Mail bounced / Mail deferred thresholds, or when the mail server isn't running."},
	{"rbl", "Server IP on a mail blocklist", "Checked once a day when this server sends its own mail (mail server running, email accounts, no relay host): fires when the server IP is on one of the blocklists in /etc/openpanel/openadmin/config/rbl.txt. The result also shows in the daily summary."},
	{"smtp_block", "Blocked outgoing mail on port 25", "Only checked while Security > SMTP restrictions is enabled: fires when an account tried to connect straight to other mail servers, which is how malware on a hacked website sends spam. Every detection is also written to /var/log/openpanel/admin/smtp_block.log."},
}

var notifUserActionOrder = []struct{ Key, Label, Tooltip string }{
	{"admin_status", "OpenAdmin enabled/disabled", `Triggered when OpenAdmin is toggled on or off from "OpenAdmin > Settings > Disable OpenAdmin" page.`},
	{"admin_api", "API access enabled/disabled", `Fires when API status changes on "OpenAdmin > Settings > API Access" page.`},
	{"admin_create", "Admin account created", "Triggered when a new OpenAdmin account is created."},
	{"reseller_create", "Reseller account created", "Triggered when a new reseller account is created."},
	{"admin_password", "Admin password changed", "Fires when password is changed for an Administrator or Reseller accounts."},
	{"admin_rename", "Admin/Reseller renamed", "Fires when an Administrator or Reseller account is renamed."},
	{"admin_suspend", "Admin/Reseller suspended", "Fires when an Administrator or Reseller account is suspended."},
	{"admin_unsuspend", "Admin/Reseller unsuspended", "Fires when an Administrator or Reseller account is unsuspended."},
	{"admin_delete", "Admin/Reseller deleted", "Fires when an Administrator or Reseller account is deleted."},
	{"reseller_rename", "Reseller renamed", "Fires when a Reseller account is renamed."},
	{"admin_port", "OpenAdmin port changed", `Fires when the OpenAdmin port is changed on "OpenAdmin > Settings > General".`},
	{"waf_domain", "WAF enabled/disabled for a domain", "Triggered when WAF is toggled for a domain."},
	{"waf_status", "WAF enabled/disabled on the server", "Fires when WAF status changes on the server."},
	{"user_create", "User added", "Fires when a new OpenPanel user is added or imported from cPanel backup."},
	{"user_delete", "User deleted", "Fires when a OpenPanel user is deleted."},
	{"user_status", "User suspended/unsuspended", "Fires when a user is suspended or unsuspended."},
	{"user_email", "User email changed", "Triggered when email is updated for an OpenPanel user."},
	{"user_ip", "User IP changed", "Fires when IP is changed for OpenPanel user."},
	{"user_password", "User password changed", "Fires when password is changed for an OpenPanel user."},
	{"user_rename", "User renamed", "Fires when the username is changed for an OpenPanel account."},
	{"user_plan", "User plan changed", "Fires when an OpenPanel account gets another plan."},
	{"user_quota", "User near or over disk limit", "Fires when a user's disk usage gets close to or goes over the plan's disk limit."},
	{"user_transfer", "User transferred", "Fires on the destination server when accounts are transferred to it with Transfer to another server or Migrate server, with a summary of what was moved."},
	{"ftp_create", "FTP account created", "Fires when a new FTP account is added."},
	{"ftp_delete", "FTP account deleted", "Fires when an FTP account is deleted."},
	{"ftp_password", "FTP account password change", "Triggered when an FTP password changes."},
	{"domains_add", "Domain added", "Fires when a new domain is added."},
	{"domains_delete", "Domain deleted", "Fires when a domain is deleted."},
	{"domains_status", "Domain suspended/unsuspended", "Triggered when a domain status changes."},
	{"domains_ssl", "SSL type changed", "Fires when SSL type is changed to AutoSSL or Custom SSL is configured."},
	{"domains_hsts", "HSTS enabled/disabled", "Triggered when HSTS is toggled for a domain name."},
	{"imunify_scan", "ImunifyAV scan started/finished", "Fires when an ImunifyAV malware scan starts, finishes or finds malware."},
	{"realtime_scan", "Real-time malware scan", "Fires when real-time malware scanning finds infected files. Detections that follow within 30 minutes update the same notification."},
	{"docker_backup", "Backup failed", "Fires when the scheduled admin backup fails for one or more users."},
	{"docker_update", "Docker image update failed", "Fires when the scheduled Docker image update has problems."},
}

// ServeSettings handles GET /settings/notifications.
func (n *NotificationSettings) ServeSettings(w http.ResponseWriter, r *http.Request) {
	if reseller := actingReseller(r); reseller != "" {
		n.serveResellerSettings(w, r, reseller)
		return
	}
	mainConfig := config.Load(config.OpenpanelConfigPath)
	notifConfig := config.Load(NotificationsConfigPath)

	enabledServices := map[string]bool{}
	for _, s := range strings.Split(notifConfig.Get("DEFAULT", "services", ""), ",") {
		enabledServices[strings.TrimSpace(s)] = true
	}
	// sentinel still reads docker as podman from configs older than the podman switch
	if enabledServices["docker"] {
		enabledServices["podman"] = true
	}
	modules := modulesEnabledList(ModulesConfigFilePath)
	services := make([]notifServiceView, 0, len(notifServiceOrder))
	for _, s := range notifServiceOrder {
		v := notifServiceView{Key: s.Key, Name: s.Name, Desc: s.Desc, Enabled: enabledServices[s.Key]}
		v.WhenOff, v.WhenOn = serviceAdvice(s.Key, modules)
		services = append(services, v)
	}

	host := thresholdHostRun()
	thresholds := make([]notifThresholdView, 0, len(notifThresholdOrder))
	for _, t := range notifThresholdOrder {
		v := notifThresholdView{
			Key: t.Key, Label: t.Label, Value: notifConfig.Get("DEFAULT", t.Key, notifNumericDefaults[t.Key]),
			ShowPercent: t.Key != "load",
		}
		thresholdAdvice(&v, host)
		thresholds = append(thresholds, v)
	}

	serverActions := make([]notifToggleView, 0, len(notifServerActionOrder))
	for _, a := range notifServerActionOrder {
		serverActions = append(serverActions, notifToggleView{
			Key: a.Key, Label: a.Label, Tooltip: a.Tooltip,
			Checked: notifConfig.Get("DEFAULT", a.Key, "yes") != "no", IsAttack: a.Key == "attack",
		})
	}

	userActions := make([]notifToggleView, 0, len(notifUserActionOrder))
	for _, a := range notifUserActionOrder {
		userActions = append(userActions, notifToggleView{
			Key: a.Key, Label: a.Label, Tooltip: a.Tooltip,
			Checked: notifConfig.Get("ACTIONS", a.Key, "yes") != "no",
		})
	}

	maxTotalConn := notifConfig.Get("HTTP", "max_total_conn", "")
	if maxTotalConn == "" {
		maxTotalConn = "5000"
	}
	maxConnPerIP := notifConfig.Get("HTTP", "max_conn_per_ip", "")
	if maxConnPerIP == "" {
		// same default sentinel.sh uses
		maxConnPerIP = "500"
	}

	mailQueue := notifConfig.Get("DEFAULT", mailQueueKey, "")
	if mailQueue == "" {
		mailQueue = mailQueueDefault
	}

	peaks := readTrafficPeaks(SentinelSnapshotsPath)
	domains := notifDomainCountRun(n.MySQL)
	if domains < 0 && peaks.Total > 0 {
		// no DB answer, traffic in the snapshots is proof enough there are sites
		domains = 1
	}

	data := notificationSettingsPageData{
		Chrome:            buildChrome(r, "Notification settings"),
		MailServer:        mainConfig.Get("SMTP", "mail_server", ""),
		MailPort:          mainConfig.Get("SMTP", "mail_port", "465"),
		MailUseSSL:        mainConfig.Get("SMTP", "mail_use_ssl", ""),
		MailUseTLS:        mainConfig.Get("SMTP", "mail_use_tls", ""),
		MailDebug:         mainConfig.Get("SMTP", "mail_debug", ""),
		MailUsername:      mainConfig.Get("SMTP", "mail_username", ""),
		MailPassword:      mainConfig.Get("SMTP", "mail_password", ""),
		MailDefaultSender: mainConfig.Get("SMTP", "mail_default_sender", ""),
		EmailAddress:      mainConfig.Get("DEFAULT", "email", ""),
		WebhookURLs:       strings.Fields(notifConfig.Get("DEFAULT", "webhook_url", "")),
		SSHWhitelist:      readSSHWhitelist(),
		ConfigData:        notifConfig,
		Services:          services,
		Thresholds:        thresholds,
		ServerActions:     serverActions,
		UserActions:       userActions,
		UserActionGroups:  groupUserActions(userActions),
		TotalConnAdvice:   trafficAdvice(peaks.Total, peaks.TotalAt, peaks.TotalSpan, 500, domains, "total connections"),
		PerIPConnAdvice:   trafficAdvice(peaks.PerIP, peaks.PerIPAt, peaks.PerIPSpan, 50, domains, "connections from one IP"),
		WhitelistIdeas:    whitelistSuggestions(clientIP(r), LoginLogPath, strings.Fields(readSSHWhitelist())),
		AttackEnabled:     notifConfig.Get("DEFAULT", "attack", "") == "yes",
		MaxTotalConn:      maxTotalConn,
		MaxConnPerIP:      maxConnPerIP,
		MailQueue:         mailQueue,
		MailHold:          notifConfig.Get("DEFAULT", "mail_hold", "yes") != "no",
		CSRFToken:         csrf.Token(r),
		Flashes:           auth.PopFlashes(w, r, n.Sessions),
	}
	if data.MailServer == "" {
		if local, ok := localMailserverSMTP(); ok {
			data.MailServer, data.MailPort = local.Server, strconv.Itoa(local.Port)
			data.MailUseSSL, data.MailUseTLS = "False", "False"
			if local.UseTLS {
				data.MailUseTLS = "True"
			}
			data.MailLocalDefault = true
		}
	}

	data.WebhookURLsJSON = jsonStringList(data.WebhookURLs)
	data.EmailAddressesJSON = jsonStringList(splitEmailList(data.EmailAddress))

	if r.URL.Query().Get("output") == "json" {
		writeJSON(w, map[string]interface{}{
			"email_address":       data.EmailAddress,
			"mail_server":         data.MailServer,
			"mail_port":           data.MailPort,
			"mail_use_tls":        data.MailUseTLS,
			"mail_debug":          data.MailDebug,
			"mail_use_ssl":        data.MailUseSSL,
			"mail_username":       data.MailUsername,
			"mail_password":       data.MailPassword,
			"mail_default_sender": data.MailDefaultSender,
			"ssh_whitelist":       data.SSHWhitelist,
			"settings":            data.ConfigData,
		})
		return
	}

	webtemplates.Render(w, "notification_settings.html", data)
}

// sends a test email with the SMTP fields from the form, maybe not saved yet, so admins can check before saving
func (n *NotificationSettings) TestSMTP(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()

	cfg := mailerSMTPConfig{
		Server:        strings.TrimSpace(r.FormValue("mail_server")),
		UseSSL:        strings.EqualFold(r.FormValue("mail_use_ssl"), "true"),
		UseTLS:        strings.EqualFold(r.FormValue("mail_use_tls"), "true"),
		Username:      strings.TrimSpace(r.FormValue("mail_username")),
		Password:      r.FormValue("mail_password"),
		DefaultSender: strings.TrimSpace(r.FormValue("mail_default_sender")),
	}

	if cfg.Server == "" {
		writeJSONError(w, http.StatusBadRequest, "SMTP server is required.")
		return
	}
	if !isValidPort(r.FormValue("mail_port")) {
		writeJSONError(w, http.StatusBadRequest, "A valid SMTP port is required.")
		return
	}
	cfg.Port, _ = strconv.Atoi(r.FormValue("mail_port"))

	recipient := cfg.DefaultSender
	if recipient == "" {
		recipient = cfg.Username
	}
	if recipient == "" {
		recipient = config.Load(config.OpenpanelConfigPath).Get("DEFAULT", "email", "")
	}
	if !isValidEmailList(recipient) {
		writeJSONError(w, http.StatusBadRequest, "Set a default sender, username, or notification email to send the test to.")
		return
	}

	body := "This is a test email from OpenAdmin confirming your SMTP settings are working."
	err := mailerSendRun(cfg, recipient, "OpenAdmin SMTP test", body)
	if isPartialSend(err) {
		writeJSON(w, map[string]interface{}{"success": true, "message": "Test email sent to " + recipient + ", but some addresses were skipped: " + err.Error()})
		return
	}
	if err != nil {
		writeJSON(w, map[string]interface{}{"success": false, "error": err.Error()})
		return
	}

	writeJSON(w, map[string]interface{}{"success": true, "message": "Test email sent to " + recipient + "."})
}

// TestWebhook handles POST /settings/notifications/test-webhook, it posts a sample alert to the URL from the form (saved or not).
func (n *NotificationSettings) TestWebhook(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	target := strings.TrimSpace(r.FormValue("url"))
	if !isValidWebhookURL(target) {
		writeJSONError(w, http.StatusBadRequest, "Enter a valid http(s) webhook URL.")
		return
	}

	hostname, _ := os.Hostname()
	title := "OpenAdmin test notification"
	message := "This is a test notification from OpenAdmin confirming your webhook is working."
	if err := webhookSendRun(target, hostname, title, message); err != nil {
		writeJSON(w, map[string]interface{}{"success": false, "error": err.Error()})
		return
	}
	writeJSON(w, map[string]interface{}{"success": true, "message": "Test notification sent."})
}

// same payload sentinel.sh sends, text for Slack and content for Discord
func webhookPayload(hostname, title, message string) []byte {
	content := "**" + title + "**\n" + message
	if len(content) > 2000 {
		content = content[:1997] + "..."
	}
	b, _ := json.Marshal(map[string]string{
		"text":     "*" + title + "*\n" + message,
		"username": "OpenAdmin-" + hostname,
		"content":  content,
	})
	return b
}

// webhookSendRun is swapped out in tests
var webhookSendRun = func(target, hostname, title, message string) error {
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Post(target, "application/json", bytes.NewReader(webhookPayload(hostname, title, message)))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		msg := fmt.Sprintf("Webhook responded with %s", resp.Status)
		// Discord/Slack explain errors in JSON or text, an HTML page is just noise
		if b := strings.TrimSpace(string(body)); b != "" && !strings.Contains(resp.Header.Get("Content-Type"), "html") {
			msg += ": " + b
		}
		return fmt.Errorf("%s", msg)
	}
	return nil
}

func readSSHWhitelist() string {
	raw, err := os.ReadFile(SSHWhitelistPath)
	if err != nil {
		return ""
	}
	var lines []string
	for _, l := range strings.Split(string(raw), "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") {
			lines = append(lines, l)
		}
	}
	return strings.Join(lines, "\n")
}

// HandleUpdate handles POST /settings/notifications.
func (n *NotificationSettings) HandleUpdate(w http.ResponseWriter, r *http.Request) {
	if reseller := actingReseller(r); reseller != "" {
		n.saveResellerSettings(w, r, reseller)
		return
	}
	mainConfig := config.Load(config.OpenpanelConfigPath)
	notifConfig := config.Load(NotificationsConfigPath)

	var errMsgs []string
	for _, key := range notifNumericKeys {
		if err := updateNumericIfChanged(r, key, notifConfig.Get("DEFAULT", key, "")); err != nil {
			errMsgs = append(errMsgs, err.Error())
		}
	}
	for _, key := range httpNumericKeys {
		if err := updateNumericIfChanged(r, key, notifConfig.Get("HTTP", key, "")); err != nil {
			errMsgs = append(errMsgs, err.Error())
		}
	}
	if v := formValueOrNil(r, mailQueueKey); v != nil {
		if n, ok := mailQueueValue(*v); !ok {
			if strings.TrimSpace(*v) != "" {
				errMsgs = append(errMsgs, fmt.Sprintf("Emails waiting must be between 0 and %d.", mailQueueMax))
			}
		} else if strconv.Itoa(n) != strings.TrimSpace(notifConfig.Get("DEFAULT", mailQueueKey, "")) {
			runOpenCLINotificationUpdate(mailQueueKey, strconv.Itoa(n))
		}
	}

	r.ParseForm()
	if vals, ok := r.PostForm["webhook_url"]; ok {
		newWebhook, err := joinWebhookURLs(vals)
		if err != nil {
			errMsgs = append(errMsgs, err.Error())
		} else if newWebhook != normalizeWebhookURLs(notifConfig.Get("DEFAULT", "webhook_url", "")) {
			runOpenCLINotificationUpdate("webhook_url", newWebhook)
		}
	}

	if vals, ok := r.PostForm["email"]; ok {
		newEmail, err := joinEmailList(vals)
		if err != nil {
			errMsgs = append(errMsgs, err.Error())
		} else if newEmail != strings.Join(splitEmailList(mainConfig.Get("DEFAULT", "email", "")), ",") {
			runOpenCLI("", "opencli", "config", "update", "email", newEmail)
		}
	}

	updateSMTPFieldIfChanged(r, mainConfig, "mail_server", nil)
	updateSMTPFieldIfChanged(r, mainConfig, "mail_port", isValidPort)
	updateSMTPFieldIfChanged(r, mainConfig, "mail_use_tls", isValidBool)
	updateSMTPFieldIfChanged(r, mainConfig, "mail_use_ssl", isValidBool)
	updateSMTPFieldIfChanged(r, mainConfig, "mail_debug", isValidBool)
	updateSMTPFieldIfChanged(r, mainConfig, "mail_username", isValidSMTPUsername)
	updateSMTPFieldIfChanged(r, mainConfig, "mail_password", nil)
	updateSMTPFieldIfChanged(r, mainConfig, "mail_default_sender", isValidEmail)

	if newServices := formValueOrNil(r, "services"); newServices != nil {
		current := notifConfig.Get("DEFAULT", "services", "")
		if !validNotifServices(*newServices) {
			errMsgs = append(errMsgs, "Invalid services value, use service names like panel,admin,caddy.")
		} else if merged := mergeNotifServices(*newServices, current); merged != current {
			runOpenCLINotificationUpdate("services", merged)
		}
	}

	for _, toggle := range defaultToggles {
		newVal := onOffToYesNo(r.FormValue(toggle))
		if newVal != notifConfig.Get("DEFAULT", toggle, "") {
			runOpenCLINotificationUpdate(toggle, newVal)
		}
	}
	for _, toggle := range actionToggles {
		newVal := onOffToYesNo(r.FormValue(toggle))
		if newVal != notifConfig.Get("ACTIONS", toggle, "") {
			runOpenCLINotificationUpdate(toggle, newVal)
		}
	}

	if err := n.updateSSHWhitelist(w, r); err != nil {
		errMsgs = append(errMsgs, err.Error())
	}
	if len(errMsgs) > 0 {
		for _, msg := range errMsgs {
			auth.AddFlash(w, r, n.Sessions, msg, "error")
		}
	} else {
		auth.AddFlash(w, r, n.Sessions, "Settings updated successfully.", "success")
	}

	http.Redirect(w, r, "/settings/notifications", http.StatusSeeOther)
}

func (n *NotificationSettings) updateSSHWhitelist(w http.ResponseWriter, r *http.Request) error {
	raw := r.FormValue("ssh_whitelist")
	var validIPs []string
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if _, _, err := net.ParseCIDR(withCIDRSuffix(line)); err != nil {
			return &invalidCIDRError{ip: line}
		}
		validIPs = append(validIPs, line)
	}

	current := strings.Split(readSSHWhitelist(), "\n")
	if len(current) == 1 && current[0] == "" {
		current = nil
	}
	if slicesEqual(validIPs, current) {
		return nil
	}

	var b strings.Builder
	b.WriteString("# SSH Whitelist\n")
	for _, ip := range validIPs {
		b.WriteString(ip + "\n")
	}
	return safefile.Write(SSHWhitelistPath, []byte(b.String()), 0644)
}

type invalidCIDRError struct{ ip string }

func (e *invalidCIDRError) Error() string { return "Invalid IP/CIDR: " + e.ip }

// withCIDRSuffix adds /32 or /128 to a bare IP so ParseCIDR handles IPs and ranges the same
func withCIDRSuffix(ip string) string {
	if strings.Contains(ip, "/") {
		return ip
	}
	if strings.Contains(ip, ":") {
		return ip + "/128"
	}
	return ip + "/32"
}

func slicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// formValueOrNil is nil when the field wasn't sent and "" when it was sent empty, FormValue can't tell
func formValueOrNil(r *http.Request, key string) *string {
	if r.PostForm == nil {
		r.ParseForm()
	}
	vals, ok := r.PostForm[key]
	if !ok || len(vals) == 0 {
		return nil
	}
	return &vals[0]
}

func onOffToYesNo(v string) string {
	if v == "on" {
		return "yes"
	}
	return "no"
}

// mailQueueValue accepts 0 (check off) up to mailQueueMax, anything else is left unsaved
func mailQueueValue(v string) (int, bool) {
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 || n > mailQueueMax {
		return 0, false
	}
	return n, true
}

// sentinel's defaults, it uses them when a threshold is missing or out of range
var notifNumericDefaults = map[string]string{
	"load": "20", "cpu": "90", "ram": "85", "du": "85", "swap": "40", "mail_bounce": "20", "mail_defer": "20",
}

// same ranges sentinel accepts, anything else it silently swaps for its default
func notifNumberRange(key string) (int, int) {
	if key == "max_total_conn" || key == "max_conn_per_ip" {
		return 1, 9999999
	}
	return 1, 100
}

func notifNumberLabel(key string) string {
	for _, t := range notifThresholdOrder {
		if t.Key == key {
			return t.Label
		}
	}
	switch key {
	case "max_total_conn":
		return "Max total connections"
	case "max_conn_per_ip":
		return "Max connections per IP"
	}
	return key
}

func checkNotifNumber(key string, n int) error {
	if lo, hi := notifNumberRange(key); n < lo || n > hi {
		return fmt.Errorf("%s must be between %d and %d.", strings.TrimSuffix(notifNumberLabel(key), "."), lo, hi)
	}
	return nil
}

func updateNumericIfChanged(r *http.Request, key, currentVal string) error {
	newVal := formValueOrNil(r, key)
	if newVal == nil || strings.TrimSpace(*newVal) == "" {
		return nil
	}
	n, err := strconv.Atoi(strings.TrimSpace(*newVal))
	if err != nil {
		return fmt.Errorf("%s must be a whole number.", strings.TrimSuffix(notifNumberLabel(key), "."))
	}
	if err := checkNotifNumber(key, n); err != nil {
		return err
	}
	if strconv.Itoa(n) != strings.TrimSpace(currentVal) {
		runOpenCLI("", "opencli", "admin", "notifications", "update", key, strconv.Itoa(n))
	}
	return nil
}

func updateSMTPFieldIfChanged(r *http.Request, mainConfig config.Data, field string, validate func(string) bool) {
	newVal := formValueOrNil(r, field)
	if newVal == nil || *newVal == mainConfig.Get("SMTP", field, "") {
		return
	}
	if validate != nil && !validate(*newVal) {
		return
	}
	runOpenCLI("", "opencli", "config", "update", field, *newVal)
}

var notifServiceNameRe = regexp.MustCompile(`^[a-z0-9_]+$`)

// validNotifServices is a comma list of service names, empty means none
func validNotifServices(v string) bool {
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" && !notifServiceNameRe.MatchString(s) {
			return false
		}
	}
	return true
}

func runOpenCLINotificationUpdate(key, value string) {
	// opencli writes the value into notifications.ini as is, a line break would add lines of its own
	if strings.ContainsAny(value, "\r\n") {
		log.Printf("notification setting %s not saved, the value has a line break", key)
		return
	}
	runOpenCLI("", "opencli", "admin", "notifications", "update", key, value)
}

var emailRe = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)

func isValidPort(v string) bool {
	n, err := strconv.Atoi(v)
	return err == nil && n >= 1 && n <= 65535
}

func isValidBool(v string) bool { return v == "True" || v == "False" }

func isValidEmail(v string) bool { return emailRe.MatchString(v) }

// the notification email field can hold several addresses separated by commas
func splitEmailList(v string) []string {
	var out []string
	for _, a := range strings.Split(v, ",") {
		if a = strings.TrimSpace(a); a != "" {
			out = append(out, a)
		}
	}
	return out
}

func isValidEmailList(v string) bool {
	list := splitEmailList(v)
	for _, a := range list {
		if !isValidEmail(a) {
			return false
		}
	}
	return len(list) > 0
}

// the form sends one email field per address, they're stored comma separated
func joinEmailList(vals []string) (string, error) {
	list := splitEmailList(strings.Join(vals, ","))
	for _, a := range list {
		if !isValidEmail(a) {
			return "", fmt.Errorf("Invalid email address: %s", a)
		}
	}
	return strings.Join(list, ","), nil
}

func jsonStringList(v []string) string {
	if len(v) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// webhook_url holds several URLs separated by spaces
func joinWebhookURLs(vals []string) (string, error) {
	var out []string
	for _, v := range vals {
		for _, u := range strings.Fields(v) {
			if !isValidWebhookURL(u) {
				return "", fmt.Errorf("Invalid webhook URL: %s", u)
			}
			out = append(out, u)
		}
	}
	return strings.Join(out, " "), nil
}

func normalizeWebhookURLs(v string) string { return strings.Join(strings.Fields(v), " ") }

func isValidWebhookURL(v string) bool {
	u, err := url.Parse(v)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// looser than isValidEmailList since local senders may use addresses like root@hostname
func isRecipientList(v string) bool {
	list := splitEmailList(v)
	for _, a := range list {
		if !strings.Contains(a, "@") {
			return false
		}
	}
	return len(list) > 0
}

// SMTP usernames aren't always email addresses, e.g. SES access key IDs like AKIA..., so just reject blank/whitespace.
func isValidSMTPUsername(v string) bool { return v != "" && !strings.ContainsAny(v, " \t\n") }

// mergeNotifServices keeps services the page has no switch for, so saving the form can't silently stop sentinel checking them
func mergeNotifServices(posted, current string) string {
	onPage := map[string]bool{"docker": true}
	for _, s := range notifServiceOrder {
		onPage[s.Key] = true
	}
	var out []string
	seen := map[string]bool{}
	add := func(s string) {
		if s = strings.TrimSpace(s); s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, s := range strings.Split(posted, ",") {
		add(s)
	}
	for _, s := range strings.Split(current, ",") {
		// a broken entry already in the file is dropped, not written back
		if s = strings.TrimSpace(s); !onPage[s] && notifServiceNameRe.MatchString(s) {
			add(s)
		}
	}
	return strings.Join(out, ",")
}
