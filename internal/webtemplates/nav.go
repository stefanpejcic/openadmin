package webtemplates

import (
	"html/template"
	"strings"
)

// NavItem is one modern-menu sidebar link, opening its area's first tab
type NavItem struct {
	Label   string
	Icon    template.HTML
	MenuID  string
	Href    string
	Active  bool
	Section string // heading rendered above this item, set only on the first item of a section

	Alert      string // "error" or "warning" shows a colored dot next to the label
	AlertTitle string // tooltip for that dot
}

// NavLink is one tab in the modern menu's page tab bar
type NavLink struct {
	Href   string
	Label  string
	Active bool
	// Dot marks a tab that has something to look at
	Dot bool
}

func hasAnyPrefix(path string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

func hasModule(modules []string, name string) bool {
	for _, m := range modules {
		if strings.TrimSpace(m) == name {
			return true
		}
	}
	return false
}

// navArea is one modern-menu area: a sidebar link plus the tabs across its pages
type navArea struct {
	label   string
	icon    template.HTML
	menuID  string
	section string
	show    func(c *Chrome) bool
	match   func(c *Chrome, path string) bool
	tabs    func(c *Chrome, path string) []NavLink
}

type tabSpec struct {
	show   bool
	href   string
	label  string
	active bool
}

func buildTabs(specs ...tabSpec) []NavLink {
	var tabs []NavLink
	for _, s := range specs {
		if s.show {
			tabs = append(tabs, NavLink{Href: s.href, Label: s.label, Active: s.active})
		}
	}
	return tabs
}

func isEnterprise(c *Chrome) bool { return c.LicenseType == "Enterprise" }

func adminOnly(c *Chrome) bool { return !c.IsReseller }

// pages whose handler lets only the Super Admin in, hidden from the menu, tabs, search and tour for everyone else
var superAdminPaths = []string{"/security/disable-admin", "/server/root-password"}

func SuperAdminOnly(path string) bool {
	for _, p := range superAdminPaths {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

func isAccountsPath(c *Chrome, path string) bool {
	return (strings.HasPrefix(path, "/user") && !strings.HasPrefix(path, "/user/import")) ||
		hasAnyPrefix(path, "/resellers", "/administrators", "/account", "/reports/usage", "/containers/", "/php/") ||
		(c.IsReseller && hasAnyPrefix(path, "/security/2fa", "/security/passkeys"))
}

func isServerPath(path string) bool {
	return hasAnyPrefix(path, "/server/", "/terminal", "/tasks") && !strings.HasPrefix(path, "/server/cluster")
}

// modernAreas is the modern sidebar in display order, with the same role/license/module gating as the classic menu
var modernAreas = []navArea{
	{label: "Accounts", icon: accountsIcon, menuID: "accounts-menu",
		show:  func(c *Chrome) bool { return true },
		match: isAccountsPath,
		tabs: func(c *Chrome, path string) []NavLink {
			return buildTabs(
				tabSpec{true, "/users", "Users", (strings.HasPrefix(path, "/user") && !strings.HasPrefix(path, "/user/import")) || hasAnyPrefix(path, "/containers/", "/php/")},
				tabSpec{isEnterprise(c) && !c.IsReseller, "/resellers", "Resellers", strings.HasPrefix(path, "/resellers")},
				tabSpec{!c.IsReseller, "/administrators", "Administrators", strings.HasPrefix(path, "/administrators")},
				tabSpec{c.IsReseller, "/reports/usage", "Usage report", strings.HasPrefix(path, "/reports/usage")},
				tabSpec{c.IsReseller, "/account", "Reseller account", strings.HasPrefix(path, "/account")},
				tabSpec{c.IsReseller, "/security/2fa", "Two-factor authentication", strings.HasPrefix(path, "/security/2fa")},
				tabSpec{c.IsReseller, "/security/passkeys", "Passkeys", strings.HasPrefix(path, "/security/passkeys")},
			)
		}},
	{label: "Hosting plans", icon: plansIcon, menuID: "plans-menu",
		show:  func(c *Chrome) bool { return true },
		match: func(c *Chrome, path string) bool { return hasAnyPrefix(path, "/plans", "/plan/", "/features") },
		tabs: func(c *Chrome, path string) []NavLink {
			return buildTabs(
				tabSpec{true, "/plans", "User packages", hasAnyPrefix(path, "/plans", "/plan/") && !strings.HasPrefix(path, "/plans/resellers")},
				tabSpec{isEnterprise(c) && !c.IsReseller, "/plans/resellers", "Reseller packages", strings.HasPrefix(path, "/plans/resellers")},
				tabSpec{true, "/features", "Feature manager", strings.HasPrefix(path, "/features")},
			)
		}},
	{label: "Domains", icon: domainsIcon, menuID: "domains-menu", show: func(c *Chrome) bool { return true },
		match: func(c *Chrome, path string) bool { return hasAnyPrefix(path, "/domains", "/dns/") },
		tabs: func(c *Chrome, path string) []NavLink {
			dns := hasModule(c.EnabledModules, "dns")
			isDNS := strings.HasPrefix(path, "/domains/dns") && !strings.HasPrefix(path, "/domains/dns-cluster")
			isCluster := hasAnyPrefix(path, "/domains/dns-cluster", "/dns/cluster")
			isZone := hasAnyPrefix(path, "/domains/zone-templates", "/dns/zone-templates")
			isFile := strings.HasPrefix(path, "/domains/file-templates")
			isVhost := strings.HasPrefix(path, "/domains/vhost-templates")
			isRateLimit := strings.HasPrefix(path, "/domains/ratelimit")
			isLog := strings.HasPrefix(path, "/domains/log")
			admin := !c.IsReseller
			return buildTabs(
				tabSpec{true, "/domains", "Domains", !isDNS && !isCluster && !isZone && !isFile && !isVhost && !isRateLimit && !isLog},
				tabSpec{dns, "/domains/dns", "DNS zone editor", isDNS},
				tabSpec{admin && dns && isEnterprise(c), "/domains/dns-cluster", "DNS Cluster", isCluster},
				tabSpec{true, "/domains/ratelimit", "Rate limiting", isRateLimit},
				tabSpec{admin, "/domains/log", "Access logs", isLog},
				tabSpec{admin && dns, "/domains/zone-templates", "Zone templates", isZone},
				tabSpec{admin, "/domains/file-templates", "Domain templates", isFile},
				tabSpec{admin, "/domains/vhost-templates", "VirtualHost Templates", isVhost},
			)
		}},
	{label: "Websites", icon: websitesIcon, menuID: "websites-menu", show: func(c *Chrome) bool { return true },
		match: func(c *Chrome, path string) bool { return strings.HasPrefix(path, "/websites") },
		tabs: func(c *Chrome, path string) []NavLink {
			return buildTabs(tabSpec{true, "/websites", "Websites", true})
		}},
	{label: "Databases", icon: databaseIcon, menuID: "databases-menu", show: func(c *Chrome) bool { return true },
		match: func(c *Chrome, path string) bool { return strings.HasPrefix(path, "/databases") },
		tabs: func(c *Chrome, path string) []NavLink {
			isPG := strings.HasPrefix(path, "/databases/postgresql")
			isMongo := strings.HasPrefix(path, "/databases/mongodb")
			return buildTabs(
				tabSpec{true, "/databases", "MySQL", !isPG && !isMongo},
				tabSpec{true, "/databases/postgresql", "PostgreSQL", isPG},
				tabSpec{true, "/databases/mongodb", "MongoDB", isMongo},
			)
		}},
	{label: "Emails", icon: emailsIcon, menuID: "emails-menu",
		show:  isEnterprise,
		match: func(c *Chrome, path string) bool { return strings.HasPrefix(path, "/emails") },
		tabs: func(c *Chrome, path string) []NavLink {
			admin := !c.IsReseller
			return buildTabs(
				tabSpec{true, "/emails/accounts", "Accounts", strings.HasPrefix(path, "/emails/accounts")},
				tabSpec{true, "/emails/queue", "Queue", strings.HasPrefix(path, "/emails/queue")},
				tabSpec{admin, "/emails/reports", "Summary reports", hasAnyPrefix(path, "/emails/reports", "/emails/data")},
				tabSpec{admin, "/emails/domain-limits", "Domain limits", strings.HasPrefix(path, "/emails/domain-limits")},
				tabSpec{true, "/emails/deliverability", "Email deliverability", strings.HasPrefix(path, "/emails/deliverability")},
				tabSpec{true, "/emails/track", "Track delivery", strings.HasPrefix(path, "/emails/track")},
				tabSpec{admin, "/emails/rspamd", "Rspamd", strings.HasPrefix(path, "/emails/rspamd")},
				tabSpec{admin, "/emails/settings", "Settings", strings.HasPrefix(path, "/emails/settings")},
			)
		}},
	{label: "Backups", icon: backupsIcon, menuID: "backups-menu", show: func(c *Chrome) bool { return !c.IsReseller || isEnterprise(c) },
		match: func(c *Chrome, path string) bool {
			return hasAnyPrefix(path, "/backups", "/user/import", "/import/")
		},
		tabs: func(c *Chrome, path string) []NavLink {
			return buildTabs(
				tabSpec{!c.IsReseller, "/backups/user", "User backups", strings.HasPrefix(path, "/backups/user")},
				tabSpec{!c.IsReseller, "/backups/system", "System backups", strings.HasPrefix(path, "/backups/system")},
				tabSpec{isEnterprise(c), "/user/import", "Import Account", hasAnyPrefix(path, "/user/import", "/import/")},
			)
		}},

	{label: "Services", icon: servicesIcon, menuID: "services-menu", section: "Server", show: func(c *Chrome) bool { return !c.IsReseller || isEnterprise(c) },
		match: func(c *Chrome, path string) bool { return strings.HasPrefix(path, "/services") },
		tabs: func(c *Chrome, path string) []NavLink {
			isLimits := strings.HasPrefix(path, "/services/limits")
			isLogs := strings.HasPrefix(path, "/services/logs")
			isPodman := strings.HasPrefix(path, "/services/podman")
			isFTP := strings.HasPrefix(path, "/services/ftp")
			admin := !c.IsReseller
			return buildTabs(
				tabSpec{admin, "/services", "Service status", !isLimits && !isLogs && !isPodman && !isFTP},
				tabSpec{admin, "/services/limits", "Service limits", isLimits},
				tabSpec{admin, "/services/logs", "Log files", isLogs},
				tabSpec{admin, "/services/podman", "Podman", isPodman},
				tabSpec{isEnterprise(c), "/services/ftp", "FTP", isFTP},
			)
		}},
	{label: "Security", icon: securityIcon, menuID: "security-menu", show: func(c *Chrome) bool { return true },
		match: func(c *Chrome, path string) bool {
			return strings.HasPrefix(path, "/security/") && !isAccountsPath(c, path)
		},
		tabs: func(c *Chrome, path string) []NavLink {
			admin, reseller := !c.IsReseller, c.IsReseller
			waf := strings.HasPrefix(path, "/security/waf")
			return buildTabs(
				tabSpec{admin, "/security/center", "Security center", strings.HasPrefix(path, "/security/center")},
				tabSpec{admin, "/security/firewall", "Firewall", strings.HasPrefix(path, "/security/firewall")},
				tabSpec{admin, "/security/smtp-restrictions", "SMTP restrictions", strings.HasPrefix(path, "/security/smtp-restrictions")},
				tabSpec{admin, "/security/waf", "Web firewall (Coraza)", waf},
				// resellers don't get the WAF overview, their WAF pages start at their domains
				tabSpec{reseller, "/security/waf/domains", "Web firewall (Coraza)", waf},
				tabSpec{admin || (reseller && hasModule(c.EnabledModules, "bot_control")), "/security/bot-control", "AI & Bot Control", strings.HasPrefix(path, "/security/bot-control")},
				tabSpec{admin, "/security/crowdsec", "CrowdSec", strings.HasPrefix(path, "/security/crowdsec")},
				tabSpec{true, "/security/imunify", "ImunifyAV", strings.HasPrefix(path, "/security/imunify")},
				tabSpec{admin, "/security/basic_auth", "Basic auth", strings.HasPrefix(path, "/security/basic_auth")},
				tabSpec{admin, "/security/2fa", "Two-factor authentication", strings.HasPrefix(path, "/security/2fa")},
				tabSpec{admin, "/security/passkeys", "Passkeys", strings.HasPrefix(path, "/security/passkeys")},
				tabSpec{admin, "/security/blacklist-useragents", "Blocked user agents", strings.HasPrefix(path, "/security/blacklist-useragents")},
				tabSpec{c.IsAdmin, "/security/disable-admin", "Disable OpenAdmin", strings.HasPrefix(path, "/security/disable-admin")},
			)
		}},
	{label: "Server", icon: serverIcon, menuID: "server-menu", show: func(c *Chrome) bool { return true },
		match: func(c *Chrome, path string) bool { return isServerPath(path) },
		tabs: func(c *Chrome, path string) []NavLink {
			return buildTabs(
				tabSpec{true, "/server/resource-usage", "Resource usage", strings.HasPrefix(path, "/server/resource-usage")},
				tabSpec{!c.IsReseller, "/server/processes", "Process manager", strings.HasPrefix(path, "/server/processes")},
				tabSpec{!c.IsReseller, "/server/swap", "Swap", strings.HasPrefix(path, "/server/swap")},
				tabSpec{!c.IsReseller, "/terminal", "Terminal", strings.HasPrefix(path, "/terminal")},
				tabSpec{!c.IsReseller, "/server/ssh", "SSH Access", strings.HasPrefix(path, "/server/ssh")},
				tabSpec{c.IsAdmin, "/server/root-password", "Root password", strings.HasPrefix(path, "/server/root-password")},
				tabSpec{!c.IsReseller, "/server/crons", "Scheduled actions", strings.HasPrefix(path, "/server/crons")},
				tabSpec{!c.IsReseller, "/tasks", "Tasks", strings.HasPrefix(path, "/tasks")},
				tabSpec{!c.IsReseller, "/server/timezone", "Server time", strings.HasPrefix(path, "/server/timezone")},
				tabSpec{!c.IsReseller, "/server/reboot", "Server reboot", strings.HasPrefix(path, "/server/reboot")},
				tabSpec{!c.IsReseller, "/server/migrate", "Migrate", strings.HasPrefix(path, "/server/migrate")},
			)
		}},

	{label: "Settings", icon: settingsIcon, menuID: "settings-menu", section: "Settings", show: func(c *Chrome) bool { return true },
		match: func(c *Chrome, path string) bool { return strings.HasPrefix(path, "/settings/") },
		tabs: func(c *Chrome, path string) []NavLink {
			admin := !c.IsReseller
			return buildTabs(
				tabSpec{admin, "/settings/general", "General", strings.HasPrefix(path, "/settings/general")},
				tabSpec{admin, "/settings/open-panel", "OpenPanel", strings.HasPrefix(path, "/settings/open-panel")},
				tabSpec{admin, "/settings/defaults", "User defaults", strings.HasPrefix(path, "/settings/defaults")},
				tabSpec{admin, "/settings/modules", "Modules", strings.HasPrefix(path, "/settings/modules")},
				tabSpec{admin && isEnterprise(c), "/settings/api", "API Access", strings.HasPrefix(path, "/settings/api")},
				tabSpec{admin, "/settings/php", "PHP", strings.HasPrefix(path, "/settings/php")},
				tabSpec{admin, "/settings/notifications", "Notifications", strings.HasPrefix(path, "/settings/notifications")},
				tabSpec{admin, "/settings/updates", "Updates", strings.HasPrefix(path, "/settings/updates")},
				tabSpec{true, "/settings/locales", "Locales", strings.HasPrefix(path, "/settings/locales")},
				// after Locales, so the Settings menu still opens a page that is always there
				tabSpec{c.ResellerAPI, "/settings/api", "API Access", strings.HasPrefix(path, "/settings/api")},
				tabSpec{c.IsReseller, "/settings/notifications", "Notifications", strings.HasPrefix(path, "/settings/notifications")},
				tabSpec{admin, "/settings/custom-code", "Custom code", strings.HasPrefix(path, "/settings/custom-code")},
			)
		}},
	{label: "License & Support", icon: licenseIcon, menuID: "license-menu", show: adminOnly,
		match: func(c *Chrome, path string) bool { return hasAnyPrefix(path, "/license", "/support/") },
		tabs: func(c *Chrome, path string) []NavLink {
			return buildTabs(tabSpec{true, "/license", "License & Support", true})
		}},
}

// BuildModernNav returns the modern sidebar items and the tab bar for the current page, tabs are nil when the page's area has fewer than two unless that one tab has docs
func BuildModernNav(c *Chrome) ([]NavItem, []NavLink) {
	path := c.CurrentPath
	var items []NavItem
	var tabs []NavLink
	pendingSection := ""
	for _, a := range modernAreas {
		if a.section != "" {
			pendingSection = a.section
		}
		if !a.show(c) {
			continue
		}
		areaTabs := a.tabs(c, path)
		if len(areaTabs) == 0 {
			continue
		}
		active := a.match(c, path)
		items = append(items, NavItem{Label: a.label, Icon: a.icon, MenuID: a.menuID, Href: areaTabs[0].Href, Active: active, Section: pendingSection})
		pendingSection = ""
		if active && tabs == nil && (len(areaTabs) > 1 || helpDocs[areaTabs[0].Href] != "") {
			tabs = areaTabs
		}
	}
	return items, tabs
}

// ResellerPages is every page a reseller has in the menu, the search box offers only these
func ResellerPages(c *Chrome) map[string]bool {
	pages := map[string]bool{}
	for _, a := range modernAreas {
		if !a.show(c) {
			continue
		}
		for _, tab := range a.tabs(c, "") {
			pages[strings.TrimSuffix(tab.Href, "/")] = true
		}
	}
	return pages
}

// helpDocs maps a tab's href to its docs page (website/docs/<doc>.md), so every page under that tab gets the tab bar's Documentation button
var helpDocs = map[string]string{
	"/users":                         "admin/accounts/users",
	"/reports/usage":                 "admin/accounts/usage-report",
	"/resellers":                     "admin/accounts/resellers",
	"/administrators":                "admin/accounts/administrators",
	"/plans":                         "admin/plans/hosting_plans",
	"/plans/resellers":               "admin/plans/reseller_packages",
	"/features":                      "admin/plans/feature-manager",
	"/domains":                       "admin/domains",
	"/domains/dns":                   "admin/domains/dns",
	"/domains/dns-cluster":           "admin/domains/dns-cluster",
	"/domains/zone-templates":        "admin/domains/dns_templates",
	"/domains/file-templates":        "admin/domains/file_templates",
	"/domains/vhost-templates":       "admin/domains/vhost_templates",
	"/domains/ratelimit":             "admin/domains/ratelimit",
	"/domains/log":                   "admin/domains/access-logs",
	"/websites":                      "admin/websites/websites",
	"/databases":                     "admin/databases/mysql",
	"/databases/postgresql":          "admin/databases/postgresql",
	"/databases/mongodb":             "admin/databases/mongodb",
	"/emails/accounts":               "admin/emails",
	"/emails/queue":                  "admin/emails/queue",
	"/emails/reports":                "admin/emails/summary",
	"/emails/domain-limits":          "admin/emails/domain-limits",
	"/emails/deliverability":         "admin/emails/deliverability",
	"/emails/track":                  "admin/emails/track_delivery",
	"/emails/rspamd":                 "admin/emails/rspamd",
	"/emails/settings":               "admin/emails/settings",
	"/backups/user":                  "admin/backups/user",
	"/backups/system":                "admin/backups/system",
	"/user/import":                   "admin/backups/import",
	"/services":                      "admin/services/status",
	"/services/limits":               "admin/services/limits",
	"/services/logs":                 "admin/services/logs",
	"/services/podman":               "admin/services/podman",
	"/services/ftp":                  "admin/services/ftp",
	"/security/center":               "admin/security/center",
	"/security/firewall":             "admin/security/firewall",
	"/security/waf":                  "admin/security/waf",
	"/security/waf/domains":          "admin/security/waf",
	"/security/bot-control":          "admin/security/waf",
	"/security/imunify":              "admin/security/imunify",
	"/security/crowdsec":             "admin/security/crowdsec",
	"/security/smtp-restrictions":    "admin/security/smtp-restrictions",
	"/security/basic_auth":           "admin/security/basic_auth",
	"/security/2fa":                  "admin/security/2fa",
	"/security/passkeys":             "admin/security/passkeys",
	"/security/blacklist-useragents": "admin/security/blacklist-useragents",
	"/security/disable-admin":        "admin/security/disable-admin",
	"/server/resource-usage":         "admin/advanced/resource-usage",
	"/server/crons":                  "admin/advanced/crons",
	"/tasks":                         "admin/advanced/tasks",
	"/account":                       "admin/accounts/resellers",
	"/terminal":                      "admin/advanced/terminal",
	"/server/processes":              "admin/advanced/processes",
	"/server/timezone":               "admin/advanced/timezone",
	"/server/root-password":          "admin/advanced/root-password",
	"/server/ssh":                    "admin/advanced/ssh",
	"/server/reboot":                 "admin/advanced/reboot",
	"/server/swap":                   "admin/advanced/swap",
	"/server/migrate":                "admin/advanced/migrate",
	"/server/cluster":                "admin/multi-server",
	"/settings/general":              "admin/settings/general",
	"/settings/open-panel":           "admin/settings/openpanel",
	"/settings/defaults":             "admin/settings/defaults",
	"/settings/modules":              "admin/settings/modules",
	"/settings/api":                  "admin/settings/api",
	"/settings/php":                  "admin/settings/php",
	"/settings/notifications":        "admin/settings/notifications",
	"/settings/updates":              "admin/settings/updates",
	"/settings/locales":              "admin/settings/locales",
	"/settings/custom-code":          "admin/settings/custom_code",
	"/license":                       "admin/license",
	"/dashboard":                     "admin/dashboard",
	"/notifications":                 "admin/notifications",
	"/dashboard/summary":             "admin/daily-summary",
}

// helpSection is the heading in doc that a page belongs to, "" for the top of the doc
func helpSection(doc, path string) string {
	switch doc {
	case "admin/accounts/resellers":
		if strings.HasPrefix(path, "/account") {
			return "#reseller-account"
		}
	case "admin/accounts/users":
		if strings.HasPrefix(path, "/users/") && strings.Trim(path, "/") != "users" {
			return "#single-user"
		}
	case "admin/security/waf":
		// per-domain and per-user rule pages live under the Domains tab
		switch {
		case strings.HasPrefix(path, "/security/waf/logs"):
			return "#logs"
		case strings.HasPrefix(path, "/security/waf/domains"), strings.HasPrefix(path, "/security/waf/rules/"):
			return "#domains"
		case strings.HasPrefix(path, "/security/waf/rules"):
			return "#rules"
		}
	}
	return ""
}

// HelpURL links the active tab to its page on openpanel.com/docs, "" when there's none
func HelpURL(tabs []NavLink, path string) string {
	for _, t := range tabs {
		if doc := helpDocs[t.Href]; t.Active && doc != "" {
			return "https://openpanel.com/docs/" + doc + "/" + helpSection(doc, path)
		}
	}
	return ""
}

// DashboardTabs puts the dashboard, notifications, daily summary, multi-server and license pages under one tab bar, nil on other pages
func DashboardTabs(c *Chrome) []NavLink {
	path := c.CurrentPath
	if path != "/" && !hasAnyPrefix(path, "/dashboard", "/notifications", "/server/cluster", "/license", "/support/") {
		return nil
	}
	tabs := buildTabs(
		tabSpec{true, "/dashboard", "Dashboard", path == "/" || path == "/dashboard"},
		tabSpec{true, "/notifications", "Notifications", strings.HasPrefix(path, "/notifications")},
		tabSpec{c.SummaryTab, "/dashboard/summary", "Daily summary", strings.HasPrefix(path, "/dashboard/summary")},
		tabSpec{!c.IsReseller && isEnterprise(c), "/server/cluster", "Multi-server", strings.HasPrefix(path, "/server/cluster")},
		tabSpec{!c.IsReseller && isEnterprise(c), "/license", "License", hasAnyPrefix(path, "/license", "/support/")},
		tabSpec{!c.IsReseller && !isEnterprise(c), "/license", "Upgrade", hasAnyPrefix(path, "/license", "/support/")},
	)
	for i := range tabs {
		if tabs[i].Href == "/dashboard/summary" {
			tabs[i].Dot = c.SummaryAttention
		}
	}
	return tabs
}
