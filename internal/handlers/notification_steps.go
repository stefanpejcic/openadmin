// What a notification means and what to do about it, shown under the notification when it's opened.

package handlers

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// notifHelp is a short explanation and a few steps, Open shows them right away
type notifHelp struct {
	Why   string
	Steps []notifStep
	Open  bool
}

// notifStep has a link, a command or neither
type notifStep struct {
	Text string
	Link *notifLink
	Cmd  string
}

func step(text string) notifStep { return notifStep{Text: text} }
func stepLink(text, link, href string) notifStep {
	return notifStep{Text: text, Link: &notifLink{Text: link, Href: href, External: strings.HasPrefix(href, "https://")}}
}
func stepCmd(text, cmd string) notifStep { return notifStep{Text: text, Cmd: cmd} }

const notifDocs = "https://openpanel.com/docs/"

// notifService is a service Sentinel watches, Container and Unit are also what the live check asks about
type notifService struct {
	Kind, Name, Container, Unit, Log string
	Why                              string
	Extra                            []notifStep
}

var notifServices = []struct {
	title string
	notifService
}{
	{"Caddy not active", notifService{Kind: "caddy", Name: "Caddy", Container: "caddy", Log: "Caddy Logs",
		Why: "Caddy is the web server in front of every website and the panels. While it's down no website on this server opens.",
		Extra: []notifStep{
			stepCmd("Check that nothing else took ports 80 and 443, like an Apache or Nginx installed on the server itself", "ss -ltnp '( sport = :80 or sport = :443 )'"),
			stepLink("If the log names a configuration file, correct it", "Caddy settings", "/settings/caddy")}}},
	{"OpenPanel container not running", notifService{Kind: "openpanel", Name: "OpenPanel", Container: "openpanel", Log: "OpenPanel Error Log",
		Why: "Users can't log in to OpenPanel. Their websites, email and databases keep working.",
		Extra: []notifStep{
			step("If it stopped right after an update, the log usually says which setting or file it can't read")}}},
	{"OpenPanel can't log users in", notifService{Kind: "helpers", Name: "OpenPanel's helper service", Log: "OpenPanel Error Log",
		Why: "A small service that OpenPanel uses to log users in and open their files doesn't answer. Websites keep working."}},
	{"OpenAdmin service not accessible", notifService{Kind: "admin", Name: "OpenAdmin", Unit: "admin", Log: "OpenAdmin Error Log",
		Why: "This panel stopped. Websites and OpenPanel don't depend on it. If you can read this, it's already working again."}},
	{"MariaDB service not active", notifService{Kind: "mysql", Name: "MariaDB", Container: "openpanel_mysql", Log: "MySQL Logs",
		Why: "This is the database of OpenPanel itself: nobody can log in and accounts can't be changed until it works. Users' own databases run separately.",
		Extra: []notifStep{
			stepLink("A full disk is the most common reason a database stops", "Resource usage", "/server/resource-usage"),
			step("Don't delete files from its data folder. If the log mentions corruption, take a copy first")}}},
	{"Redis service not active", notifService{Kind: "redis", Name: "Redis", Container: "openpanel_redis",
		Why: "OpenPanel keeps logins in Redis, so users can't log in while it's down. Websites keep working.",
		Extra: []notifStep{
			stepLink("Check that the server isn't out of memory", "Resource usage", "/server/resource-usage")}}},
	{"Redis container stuck", notifService{Kind: "redis", Name: "Redis", Container: "openpanel_redis",
		Why: "OpenPanel keeps logins in Redis, so users can't log in while it's down. Websites keep working."}},
	{"BIND9 not active", notifService{Kind: "dns", Name: "The DNS server", Container: "openpanel_dns",
		Why: "Domains that use this server's nameservers stop opening as soon as other DNS servers forget them, usually within a few hours.",
		Extra: []notifStep{
			stepCmd("Check that nothing else took port 53", "ss -lunp 'sport = :53'"),
			stepLink("If the log names a zone, correct that domain's records", "DNS", "/domains/dns")}}},
	{"phpmyadmin not active", notifService{Kind: "phpmyadmin", Name: "phpMyAdmin", Container: "phpmyadmin",
		Why: "Users can't open their databases in phpMyAdmin. The databases and the websites work."}},
	{"CSF Firewall not active", notifService{Kind: "csf", Name: "The firewall", Unit: "csf",
		Why: "The server has no firewall right now, every open port can be reached from the internet.",
		Extra: []notifStep{
			stepCmd("If you turned it off for a test, turn it on again", "csf -e")}}},
	{"Podman not active", notifService{Kind: "podman", Name: "Podman", Unit: "podman.socket",
		Why: "Podman runs the services of this server. Running ones keep working, but none can be started or restarted until it's back."}},
}

func notifServiceOf(title string) (notifService, bool) {
	for _, s := range notifServices {
		if strings.HasPrefix(title, s.title) {
			return s.notifService, true
		}
	}
	return notifService{}, false
}

var notifPortRe = regexp.MustCompile(`:(\d{1,5}): bind: address already in use`)

// errorText is what podman said when it couldn't start the container, or its log
func (n Notification) errorText() string {
	if n.Details != nil && n.Details.Error != "" {
		return n.Details.Error
	}
	return n.Message
}

func logStep(text, name string) notifStep {
	return stepLink(text, "Open the log", "/services/logs?log_name="+url.QueryEscape(name))
}

// serviceSteps starts with the log, the reason is almost always there
func serviceSteps(s notifService) []notifStep {
	var out []notifStep
	text := "Read the last lines of the log, the first error there is usually the reason"
	switch {
	case s.Log != "":
		out = append(out, logStep(text, s.Log))
	case s.Unit != "":
		out = append(out, stepCmd(text, "journalctl -u "+s.Unit+" -n 50 --no-pager"))
	case s.Container != "":
		out = append(out, stepCmd(text, "podman logs --tail 50 "+s.Container))
	}
	out = append(out, s.Extra...)
	switch {
	case s.Container != "":
		out = append(out, stepCmd("When the reason is gone, start it again. Sentinel also tries on every check", "cd /root && podman-compose up -d "+s.Container))
	case s.Unit != "":
		out = append(out, stepCmd("When the reason is gone, start it again. Sentinel also tries on every check", "systemctl restart "+s.Unit))
	}
	return out
}

// exitMeaning explains the exit codes that mean the same for every program
func exitMeaning(code int, oom bool) string {
	switch {
	case oom:
		return "killed, it ran out of memory"
	case code == 125:
		return "Podman could not start the container"
	case code == 126:
		return "the program could not be run"
	case code == 127:
		return "the program was not found"
	case code == 137:
		return "killed, often because memory ran out"
	case code == 139:
		return "the program crashed"
	case code == 143:
		return "it was told to stop"
	case code == 0:
		return "it stopped without an error"
	}
	return "the program stopped with an error, the log says which"
}

// notifHelpFor is the table of kinds, a kind that isn't in it gets the general steps
func notifHelpFor(n Notification) notifHelp {
	t := strings.TrimSpace(n.Title)
	if n.Source == newLookSource {
		return notifHelp{}
	}
	if n.Source == resellerNotificationSource {
		return resellerHelp(n)
	}
	h := notifHelp{Open: n.ResolvedAt == "" && (n.Severity == "critical" || n.Severity == "warning")}
	if s, ok := notifServiceOf(t); ok {
		if d := n.Details; d != nil && d.Service != "" && s.Unit == "" && s.Container == "" && notifUnitRe.MatchString(d.Service) {
			s.Unit, s.Log = d.Service, ""
		}
		h.Why, h.Steps = s.Why, serviceSteps(s)
		if p := notifPortRe.FindStringSubmatch(n.errorText()); p != nil {
			h.Why = "Another program on the server uses port " + p[1] + ", so it can't start. " + h.Why
			h.Steps = append([]notifStep{stepCmd("See which program has the port, then stop it or move it to another one", "ss -ltnup 'sport = :"+p[1]+"'")}, h.Steps...)
		}
		if n.ResolvedAt != "" {
			h.Why = "Nothing more to do. If this happens often, the log says why it stops."
			h.Steps = h.Steps[:1]
		}
		return h
	}
	if n.Source != "" && n.Source != "sentinel" && n.Source != "collect_stats" {
		h.Why, h.Steps = actionHelp(n, t)
	} else {
		h.Why, h.Steps = alertHelp(n, t)
	}
	if n.ResolvedAt != "" {
		h.Why = "It's over, nothing more to do. The steps are here in case it comes back."
	}
	if h.Why == "" && len(h.Steps) == 0 && h.Open {
		h.Steps = []notifStep{step("Read the message above and check the page it's about"),
			logStep("Look for more around the same time", "OpenCLI Logs")}
	}
	return h
}

// alertHelp is for what Sentinel finds on its own
func alertHelp(n Notification, t string) (string, []notifStep) {
	has := func(s string) bool { return strings.Contains(t, s) }
	switch {
	case t == "Running out of Disk Space!":
		return "When the disk is full, databases stop, mail is refused and websites can't save anything.", []notifStep{
			stepLink("See which folders take the space", "Resource usage", "/server/resource-usage"),
			stepLink("Delete images that no service uses", "Images", "/services/podman"),
			stepLink("See if backups are kept on this disk", "Backups", "/backups/system"),
			stepCmd("Or list the biggest folders in a terminal", "du -xh / --max-depth=2 | sort -rh | head -20"),
		}
	case strings.HasPrefix(t, "OOM Alert"):
		return "A program asked for more memory than it's allowed and the system stopped it. A container starts again on its own.", []notifStep{
			step("If it's an account, its plan has too little memory for its websites, or one website needs too much"),
			stepLink("Give the plan more memory", "Plans", "/plans"),
			stepLink("If it's a service of the server, raise its limit", "Service limits", "/services/limits"),
		}
	case t == "High Memory Usage!":
		return "When memory runs out, the system starts stopping programs, often a database first.", []notifStep{
			stepLink("See who uses the most right now", "Processes", "/server/processes"),
			stepLink("Check whether it's a short peak or grows for days", "History", "/server/resource-usage/history"),
			step("If one account stands out, look at its websites or its plan. If all are alike, the server needs more memory"),
		}
	case t == "High CPU Usage!", t == "High System Load!", t == "High load from an account at its CPU limit":
		return "More work is waiting than the processors can do, so websites open slower.", []notifStep{
			stepLink("See who uses the most right now", "Processes", "/server/processes"),
			stepLink("A lot of visits at once can be bots", "Bot control", "/security/bot-control"),
			stepLink("If it's always the same account, give its plan a lower limit", "Plans", "/plans"),
		}
	case has("SWAP"):
		return "The server uses the disk as memory, which is much slower. It usually means that there's too little memory for everything that runs.", []notifStep{
			stepLink("See who uses the most memory", "Processes", "/server/processes"),
			stepLink("Check the size of swap, or clear it", "Swap", "/server/swap"),
			step("If swap fills up again within a day, the server needs more memory"),
		}
	case n.Details != nil && n.Details.Kind == "smart":
		return "The disk itself reports a problem. Disks in this state can stop working without another warning.", []notifStep{
			stepLink("Make a backup of everything now", "Backups", "/backups/system"),
			stepLink("See what the disk reports today", "Disk health", "/server/resource-usage#disk"),
			step("Ask your server provider to replace the disk, the serial number above tells which one"),
		}
	case strings.HasPrefix(t, "Admin ") && has(" accessed from new IP"):
		name, _, _ := strings.Cut(strings.TrimPrefix(t, "Admin "), " accessed from new IP")
		return "This account was never used from this address before. That's normal on a new network, phone or computer.", []notifStep{
			stepLink("If you don't know the address, see what was done", "Activity", "/administrators/activity/"+url.PathEscape(name)),
			stepLink("Change the password", "Administrators", "/administrators"),
			stepLink("Turn on two-factor login", "Two-factor", "/security/2fa"),
		}
	case t == "Suspicious SSH login detected":
		return "Someone logged in to the server itself from an address that isn't on your list.", []notifStep{
			stepCmd("See who is logged in now and the last logins", "who; last -n 20 -i"),
			stepLink("If it wasn't you, change the root password", "Root password", "/server/root-password"),
			stepLink("Allow logins with a key only", "SSH", "/server/ssh"),
		}
	case t == "SYSTEM REBOOT!":
		return "The server was restarted. Services and websites start on their own.", []notifStep{
			stepLink("Check that everything runs", "Services", "/services"),
			stepCmd("If nobody planned it, read the end of the log from before the restart", "journalctl -b -1 -n 100 --no-pager"),
		}
	case t == "Possible SYN flood", t == "High total connections", strings.HasPrefix(t, "High traffic from"):
		return "One or more addresses open a lot of connections. It can be an attack, a bot, or only a busy website.", []notifStep{
			step("Check the addresses above, your own office, a monitor or a proxy is not an attack"),
			stepLink("Block an address for longer", "Firewall", "/security/firewall"),
			stepLink("Limit how many requests a visitor can send", "Rate limiting", "/domains/ratelimit"),
			stepLink("Turn known bots away", "Bot control", "/security/bot-control"),
		}
	case t == "Rate limit reached":
		return "These visitors sent more requests than the limit allows and got an error instead of the page.", []notifStep{
			step("One address with many requests is usually a bot, then the limit did its job"),
			stepLink("If real visitors were stopped, raise the limit", "Rate limiting", "/domains/ratelimit"),
		}
	case t == "Large mail queue!":
		return "Many messages wait to be sent. Often a stolen mailbox password or a contact form is used to send spam.", []notifStep{
			stepLink("See who sends them and what they are", "Mail queue", "/emails/queue"),
			stepLink("Change the password of that mailbox", "Accounts", "/emails/accounts"),
			stepLink("Limit how much one domain can send in an hour", "Limits", "/emails/domain-limits"),
			stepCmd("When the reason is gone, try the waiting messages again", "opencli email-server flush"),
		}
	case t == "Mail delivery problems" && strings.Contains(n.Message, "is not running"):
		return "No mail is sent or received until the mail server runs. Other servers usually try again for a few days, so mail isn't lost yet.", []notifStep{
			logStep("Read the last lines of its log", "MailServer Log"),
			stepCmd("Start it", "opencli email-server start"),
			stepLink("Or start it here", "Services", "/services"),
		}
	case t == "Mail delivery problems":
		return "More messages than usual were refused by other servers or are still waiting.", []notifStep{
			stepLink("Look up why other servers refused them", "Mail reports", "/emails/reports"),
			stepLink("Check SPF, DKIM, DMARC and the server's reverse DNS", "Deliverability", "/emails/deliverability"),
			stepLink("Follow one message", "Track delivery", "/emails/track"),
		}
	case t == "Server IP is on a mail blocklist":
		return "Servers that use these lists refuse mail from this server or put it in spam.", []notifStep{
			stepLink("Find the mailbox or website that sends spam first, otherwise the address is listed again", "Mail queue", "/emails/queue"),
			stepLink("Check the other reasons for a listing", "Deliverability", "/emails/deliverability"),
			step("Then ask for removal on the website of each list above"),
		}
	case strings.HasPrefix(t, "Websites tried to send mail on port 25"):
		return "A program on these websites tried to send mail past the mail server. The firewall stopped it. Spam scripts do this.", []notifStep{
			stepLink("Scan those accounts", "ImunifyAV", "/security/imunify/"),
			step("If it's the website's own mail, set it to use SMTP with a mailbox on port 587"),
		}
	case has(" does not resolve to "):
		return "The domain of the panels points to another server, so logins on it and its certificate can fail.", []notifStep{
			step("Correct its A record where the domain's DNS is, it can take a few hours until everyone sees it"),
			stepLink("If the domain is not used anymore, set another one", "Domain", "/settings/general"),
			stepLink("If it goes through Cloudflare, you can turn this alert off", "Alerts", "/settings/notifications#dns"),
		}
	case t == "Nameservers do not resolve to local IPs":
		return "Domains that use these nameservers ask the wrong server for their records.", []notifStep{
			step("At the company where you registered the nameservers' domain, set their addresses (glue records) to this server"),
			stepLink("Or set the right nameservers here", "OpenPanel settings", "/settings/open-panel"),
		}
	case t == "DNSSEC zones could not be signed":
		return "Changes of these domains are not published, and they stop opening when their signatures expire.", []notifStep{
			stepLink("Correct the zone, a wrong record is the usual reason", "DNS", "/domains/dns"),
			stepCmd("Then check it again", "opencli domains-dnssec DOMAIN --check"),
		}
	case strings.HasPrefix(t, "License expires"):
		return "After this date the Enterprise features turn off. Websites keep working.", []notifStep{
			stepLink("Renew it in your account", "my.openpanel.com", "https://my.openpanel.com/clientarea.php?action=services"),
			stepLink("Then check the license here", "License", "/license"),
		}
	case t == "Sentinel checks timed out!", t == "Sentinel checks did not finish":
		return "Until this works again nobody watches the services of this server.", []notifStep{
			stepCmd("See if Podman answers", "timeout 10 podman ps"),
			stepCmd("If it doesn't, restart it", "systemctl restart podman.socket"),
			stepCmd("Then run the checks by hand", "opencli sentinel"),
		}
	case t == "A domain transfer was interrupted":
		return "Websites of this domain can be down until the transfer is finished or undone.", []notifStep{
			stepLink("Open the domain and choose Transfer to another user", "Domains", "/domains"),
		}
	case strings.HasPrefix(t, "Podman socket restarted for "):
		return "The services of these accounts were not manageable for a short time. Sentinel started what it could.", []notifStep{
			step("If one is still down, open the account and check its services"),
			stepLink("If it happens to the same account again, look at its memory", "Service limits", "/services/limits"),
		}
	case n.Category == "update":
		return updateHelp(n, t)
	case n.Category == "bandwidth":
		return "Accounts with a port speed in their plan now have no limit.", []notifStep{
			logStep("See what failed", "OpenCLI Logs"),
			stepLink("Save the plan again to set the limit", "Plans", "/plans"),
		}
	}
	return "", nil
}

func updateHelp(n Notification, t string) (string, []notifStep) {
	switch {
	case t == "OpenPanel update failed!":
		return "The server still runs the version it had, nothing was lost.", []notifStep{
			stepLink("Read the end of the update log", "Updates", "/settings/updates"),
			stepLink("A full disk or no connection to Docker Hub are the usual reasons", "Resource usage", "/server/resource-usage"),
			stepCmd("Then try again", "opencli update --force"),
		}
	case t == "OpenPanel update completed with errors":
		return "The new version runs, but the steps above didn't finish.", []notifStep{
			stepLink("Read what each step said in the update log", "Updates", "/settings/updates"),
			stepCmd("Run the update again, finished steps are skipped", "opencli update --force"),
		}
	case t == "New OpenPanel update is available":
		return "Websites stay up during the update.", []notifStep{
			stepLink("Read what changes", "Changelog", notifDocs+"changelog/"),
			stepLink("Update now, or let it update on its own", "Updates", "/settings/updates"),
		}
	case t == "Update check failed":
		return "The server could not ask Docker Hub for the newest version.", []notifStep{
			stepCmd("Check the connection", "curl -sI https://hub.docker.com | head -1"),
			step("If it happened once, there's nothing to do, it's checked again tomorrow"),
		}
	}
	return "", nil
}

// actionHelp is for what people and background jobs do through opencli
func actionHelp(n Notification, t string) (string, []notifStep) {
	a, q := n.Source, quotedValues(n.Message)
	first, last := "", ""
	if len(q) > 0 {
		first, last = q[0], q[len(q)-1]
	}
	user := func(name string) string { return "/users/" + url.PathEscape(name) }
	notYou := func(text string) notifStep { return stepLink(text, "Administrators", "/administrators") }
	switch a {
	case "update":
		if t == "Reboot required" {
			return "The fixes in the new kernel work only after a restart. Websites are down for a few minutes while it restarts.", []notifStep{
				stepLink("Restart when there are the fewest visitors", "Reboot", "/server/reboot"),
				stepLink("Or patch the running kernel", "Livepatch", notifDocs+"articles/security/kernel-livepatch/"),
			}
		}
		if strings.HasPrefix(t, "Recreate ") {
			return "The service runs with the old image until it's made again.", []notifStep{
				step("Run the command above when a few seconds without the service don't matter"),
				stepLink("See if it runs after that", "Services", "/services"),
			}
		}
		return updateHelp(n, t)
	case "user_create":
		if first == "" {
			return "", nil
		}
		return "", []notifStep{
			stepLink("Add the first domain", "Domains", "/domains"),
			stepLink("See the login, plan and limits", "Open the account", user(first)),
			notYou("If nobody should have created it, check who can log in here"),
		}
	case "user_delete":
		return "The account, its websites, databases and mailboxes are gone from this server.", []notifStep{
			stepLink("If it was a mistake, restore it from a backup", "Import", "/user/import"),
			notYou("If nobody should have deleted it, check who can log in here"),
		}
	case "user_status":
		if strings.HasSuffix(t, " suspended") && first != "" {
			return "Its websites show the suspended page. Files, databases and mail are kept.", []notifStep{
				stepLink("Unsuspend it when the reason is gone", "Open the account", user(first)),
			}
		}
		return "Its websites and logins work again.", nil
	case "user_plan":
		if first == "" {
			return "", nil
		}
		return "The limits of the new plan already apply.", []notifStep{
			stepLink("If the new plan is smaller, check that the account still fits in it", "Open the account", user(first)),
			stepLink("See what the plan has", "Plans", "/plans"),
		}
	case "user_password", "user_email", "user_rename", "user_ip":
		if last == "" {
			return "", nil
		}
		name := first
		if a == "user_rename" {
			name = last
		}
		return "", []notifStep{
			stepLink("If the owner didn't ask for it, see what else was done on the account", "Open the account", user(name)),
			notYou("And check who can log in here"),
		}
	case "user_quota":
		if first == "" {
			return "", nil
		}
		return "", []notifStep{
			stepLink("See what takes the space", "Open the account", user(first)),
			stepLink("Or give it a bigger plan", "Plans", "/plans"),
			step("Old backups, logs and mail in Trash are the quickest to delete"),
		}
	case "admin_create", "admin_rename", "admin_password", "admin_delete", "admin_suspend", "admin_unsuspend", "reseller_create", "reseller_rename":
		return "", []notifStep{
			notYou("If you don't know about this, check the list of administrators"),
			stepLink("And change your own password and turn on two-factor login", "Two-factor", "/security/2fa"),
		}
	case "admin_api":
		if strings.HasSuffix(t, " on") {
			return "Programs with an administrator's login can now manage accounts on this server.", []notifStep{
				stepLink("If you don't use it for billing or your own scripts, turn it off", "API", "/settings/api"),
			}
		}
		return "WHMCS, other billing systems and your scripts can't reach this server until it's on again.", []notifStep{
			stepLink("Turn it on if something still uses it", "API", "/settings/api"),
		}
	case "domains_add":
		return "", []notifStep{
			stepLink("The domain opens when its DNS points to this server", "DNS", "/domains/dns"),
		}
	case "domains_ssl":
		if first == "" {
			return "", nil
		}
		return "", []notifStep{
			stepLink("See which certificate it has and until when", "SSL", "/domains/"+url.PathEscape(first)+"/ssl"),
		}
	case "domains_delete":
		return "The website's files stay in the account.", []notifStep{
			stepLink("If it was a mistake, add the domain again with the same folder", "Domains", "/domains"),
		}
	case "domains_status":
		if strings.HasSuffix(t, " suspended") {
			return "Visitors see the suspended page. Files and databases are kept.", []notifStep{
				stepLink("Unsuspend it when the reason is gone", "Domains", "/domains")}
		}
	case "docker_backup":
		return "This account has no new backup, the older ones are kept.", []notifStep{
			logStep("See why it failed", "OpenAdmin Backups Log"),
			stepLink("Check the place where backups go and its password", "Backup settings", "/backups/user"),
			stepCmd("Then run it again for this account", "opencli docker-backup --account="+placeholder(first, "USERNAME")),
		}
	case "docker_update":
		return "Services with a problem still run the image they had.", []notifStep{
			stepLink("See which images are old", "Images", "/services/podman"),
			stepCmd("Try again", "opencli docker-update -y"),
		}
	case "imunify_scan", "realtime_scan":
		if n.Severity != "warning" && n.Severity != "critical" {
			return "", nil
		}
		return "A hacked website usually has an old plugin or a stolen password, cleaning only the files isn't enough.", []notifStep{
			stepLink("See the files and clean them", "ImunifyAV", "/security/imunify/"),
			step("Update WordPress, its plugins and themes, and delete those that aren't used"),
			step("Change the passwords of the website, its FTP and the account"),
		}
	case "cluster":
		if n.Severity == "warning" || n.Severity == "critical" {
			return "", []notifStep{stepLink("See which server has a problem", "Cluster", "/server/cluster")}
		}
	}
	if strings.HasPrefix(a, "waf") && strings.Contains(t, "isabled") {
		return "Attacks on this website are no longer stopped before they reach it.", []notifStep{
			stepLink("Turn it on again when you're done", "WAF", "/security/waf/domains"),
		}
	}
	return "", nil
}

// placeholder only lets a real account name into a command that is copied to a terminal
func placeholder(name, or string) string {
	if transferAccountNameRe.MatchString(name) && !strings.HasPrefix(name, "-") {
		return name
	}
	return or
}

// resellerHelp has no commands and no server pages, a reseller can't use them
func resellerHelp(n Notification) notifHelp {
	h := notifHelp{Open: n.ResolvedAt == ""}
	_, href := resellerNotificationLink(n)
	open := func(text string) notifStep { return stepLink(text, "Open", href) }
	switch n.Category {
	case "disk":
		h.Why = "Websites and email of the account can stop working when it has no space left."
		h.Steps = []notifStep{open("See what takes the space and ask the owner to delete old backups, logs and mail"), stepLink("Or move the account to a bigger plan", "Accounts", "/users")}
	case "malware":
		h.Why = "A hacked website usually has an old plugin or a stolen password."
		h.Steps = []notifStep{open("Delete or clean the files named above"), step("Update WordPress, its plugins and themes, and change the passwords of the account")}
	case "ssl":
		h.Why = "Visitors see a warning in place of the website when the certificate expires."
		h.Steps = []notifStep{open("Check the certificate"), step("It's renewed on its own when the domain points to this server, so check the domain's DNS first")}
	case "limits":
		h.Why = "When the limit is reached you can't add new accounts."
		h.Steps = []notifStep{stepLink("Delete accounts you don't need", "Accounts", "/users"), step("Or ask your provider for a higher limit")}
	default:
		h.Steps = []notifStep{open("See the account this is about")}
	}
	return h
}

// notifServiceFacts is what Sentinel saw when the service didn't start
func notifServiceFacts(n Notification) []notifItem {
	d := n.Details
	if d == nil || d.Kind != "service" {
		return nil
	}
	var out []notifItem
	if d.State != "" {
		state := d.State
		if state == "created" {
			state = "made, but it never started"
		}
		out = append(out, notifItem{Name: "State", Text: state})
	}
	if d.ExitCode != nil && d.State != "created" {
		out = append(out, notifItem{Name: "Exit code", Text: strconv.Itoa(*d.ExitCode) + ", " + exitMeaning(*d.ExitCode, d.OOMKilled)})
	}
	if d.Error != "" {
		out = append(out, notifItem{Name: "Error", Text: d.Error})
	}
	now := time.Now()
	text := "Once, " + notificationWhen(n.Time, now)
	if n.Count > 1 {
		text = strconv.Itoa(n.Count) + " times, first " + notificationWhen(n.Time, now) + ", last " + notificationWhen(n.LastSeen, now)
	}
	return append(out, notifItem{Name: "Restart tried", Text: text})
}

var notifActorPlace = map[string]string{"openadmin": "OpenAdmin", "api": "API", "whmcs": "WHMCS", "panel": "OpenPanel",
	"cluster": "Master server", "webterminal": "Terminal in OpenAdmin", "terminal": "Terminal (SSH)"}

// Text is who did it, where and from which address
func (a *NotificationActor) Text() string {
	if a == nil || notifActorPlace[a.Via] == "" {
		return ""
	}
	parts := []string{notifActorPlace[a.Via]}
	if a.Name != "" {
		parts = append([]string{a.Name}, parts...)
	}
	if a.IP != "" {
		parts = append(parts, a.IP)
	}
	return strings.Join(parts, " · ")
}
