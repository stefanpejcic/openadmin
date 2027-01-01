package webtemplates

import (
	"net/http/httptest"
	"strings"
	"testing"
)

func labels(items []NavItem) string {
	var out []string
	for _, i := range items {
		out = append(out, i.Label)
	}
	return strings.Join(out, ",")
}

func tabLabels(tabs []NavLink) (string, string) {
	var out []string
	active := ""
	for _, t := range tabs {
		out = append(out, t.Label)
		if t.Active {
			active = t.Label
		}
	}
	return strings.Join(out, ","), active
}

func TestBuildModernNavAdmin(t *testing.T) {
	c := &Chrome{CurrentPath: "/domains/dns", IsAdmin: true, LicenseType: "Enterprise", EnabledModules: []string{"dns"}}
	items, tabs := BuildModernNav(c)

	if got := labels(items); got != "Accounts,Hosting plans,Domains,Websites,Databases,Emails,Backups,Services,Security,Server,Settings,License & Support" {
		t.Errorf("unexpected sidebar: %s", got)
	}
	for _, i := range items {
		if i.Active != (i.Label == "Domains") {
			t.Errorf("%s active=%v on /domains/dns", i.Label, i.Active)
		}
		if i.Label == "Services" && i.Section != "Server" || i.Label == "Settings" && i.Section != "Settings" {
			t.Errorf("%s has section %q", i.Label, i.Section)
		}
	}
	got, active := tabLabels(tabs)
	if got != "Domains,DNS zone editor,DNS Cluster,Rate limiting,Access logs,Zone templates,Domain templates,VirtualHost Templates" || active != "DNS zone editor" {
		t.Errorf("unexpected domain tabs: %s (active %s)", got, active)
	}
}

func TestBuildModernNavGating(t *testing.T) {
	// community license, no dns module
	items, tabs := BuildModernNav(&Chrome{CurrentPath: "/domains", IsAdmin: true})
	if strings.Contains(labels(items), "Emails") {
		t.Error("did not expect Emails without Enterprise")
	}
	if got, _ := tabLabels(tabs); got != "Domains,Rate limiting,Access logs,Domain templates,VirtualHost Templates" {
		t.Errorf("unexpected domain tabs without dns/Enterprise: %s", got)
	}
}

func TestBuildModernNavReseller(t *testing.T) {
	items, tabs := BuildModernNav(&Chrome{CurrentPath: "/security/2fa", IsReseller: true, LicenseType: "Enterprise"})
	if got := labels(items); got != "Accounts,Hosting plans,Domains,Websites,Databases,Emails,Backups,Services,Security,Server,Settings" {
		t.Errorf("unexpected reseller sidebar: %s", got)
	}
	got, active := tabLabels(tabs)
	if got != "Users,Usage report,Reseller account,Two-factor authentication,Passkeys" || active != "Two-factor authentication" {
		t.Errorf("unexpected reseller tabs: %s (active %s)", got, active)
	}
	for _, it := range items {
		if it.Active && it.Label != "Accounts" {
			t.Errorf("%s should not be active on /security/2fa for a reseller", it.Label)
		}
	}
}

// resellers only get the scoped pages in each area
func TestBuildModernNavResellerTabs(t *testing.T) {
	cases := map[string]string{
		"/domains":               "Domains,DNS zone editor,Rate limiting",
		"/websites":              "Websites",
		"/emails/queue":          "Accounts,Queue,Email deliverability,Track delivery",
		"/databases/mongodb":     "MySQL,PostgreSQL,MongoDB",
		"/user/import":           "Account backups,Backup settings,Import Account",
		"/security/waf/domains":  "Web firewall (Coraza),ImunifyAV",
		"/server/resource-usage": "Resource usage",
		"/settings/locales":      "Locales,Notifications",
	}
	for path, want := range cases {
		_, tabs := BuildModernNav(&Chrome{CurrentPath: path, IsReseller: true, LicenseType: "Enterprise", EnabledModules: []string{"dns"}})
		if got, _ := tabLabels(tabs); got != want {
			t.Errorf("%s: got tabs %q, want %q", path, got, want)
		}
	}
}

func TestBuildModernNavServerAndSystem(t *testing.T) {
	c := &Chrome{IsAdmin: true}
	for path, want := range map[string]string{
		"/server/resource-usage": "Server",
		"/terminal":              "Server",
		"/tasks":                 "Server",
		"/server/timezone":       "Server",
		"/user/import":           "Backups",
		"/users/alice":           "Accounts",
		"/settings/updates/log":  "Settings",
	} {
		c.CurrentPath = path
		items, _ := BuildModernNav(c)
		var active []string
		for _, i := range items {
			if i.Active {
				active = append(active, i.Label)
			}
		}
		if len(active) != 1 || active[0] != want {
			t.Errorf("%s: expected only %s active, got %v", path, want, active)
		}
	}
}

func TestBuildModernNavSingleTabKeepsBarForDocs(t *testing.T) {
	_, tabs := BuildModernNav(&Chrome{CurrentPath: "/license", IsAdmin: true})
	if len(tabs) != 1 || HelpURL(tabs, "/license") != "https://openpanel.com/docs/admin/license/" {
		t.Errorf("expected License & Support to keep its tab bar for the docs button, got %+v", tabs)
	}
}

func TestBuildModernNavServerHasTheSystemPages(t *testing.T) {
	items, tabs := BuildModernNav(&Chrome{CurrentPath: "/server/ssh", IsAdmin: true, LicenseType: "Enterprise"})
	got, active := tabLabels(tabs)
	if got != "Resource usage,Process manager,Swap,Terminal,SSH Access,Root password,Scheduled actions,Tasks,Server time,Server reboot,Migrate" || active != "SSH Access" {
		t.Errorf("unexpected Server tabs: %s (active %s)", got, active)
	}
	if strings.Contains(labels(items), "System") {
		t.Errorf("System should be gone from the sidebar: %s", labels(items))
	}
}

func TestMultiServerTabIsNextToLicense(t *testing.T) {
	c := &Chrome{CurrentPath: "/server/cluster", IsAdmin: true, LicenseType: "Enterprise"}
	if got, active := tabLabels(DashboardTabs(c)); got != "Dashboard,Notifications,Multi-server,License" || active != "Multi-server" {
		t.Errorf("unexpected tabs: %s (active %s)", got, active)
	}
	c.LicenseType = "Community"
	if got, _ := tabLabels(DashboardTabs(c)); strings.Contains(got, "Multi-server") {
		t.Errorf("Multi-server needs Enterprise: %s", got)
	}
}

func TestHelpURLOpensThePagesSection(t *testing.T) {
	for path, want := range map[string]string{
		"/users":                          "accounts/users/",
		"/user/new":                       "accounts/users/",
		"/users/stefan":                   "accounts/users/#single-user",
		"/security/waf":                   "security/waf/",
		"/security/waf/rules":             "security/waf/#rules",
		"/security/waf/rules/example.com": "security/waf/#domains",
		"/security/waf/logs/alice":        "security/waf/#logs",
	} {
		_, tabs := BuildModernNav(&Chrome{CurrentPath: path, IsAdmin: true})
		if got := HelpURL(tabs, path); got != "https://openpanel.com/docs/admin/"+want {
			t.Errorf("%s: got %q", path, got)
		}
	}
	if got := HelpURL([]NavLink{{Href: "/account", Active: true}}, "/account"); got != "https://openpanel.com/docs/admin/accounts/resellers/#reseller-account" {
		t.Errorf("/account: got %q", got)
	}
}

func TestAccessLogsTabIsAdminOnly(t *testing.T) {
	for _, reseller := range []bool{false, true} {
		found, active := false, 0
		for _, item := range modernAreas {
			if item.label != "Domains" {
				continue
			}
			for _, l := range item.tabs(&Chrome{IsReseller: reseller}, "/domains/log/example.com") {
				if l.Href == "/domains/log" {
					found = true
				}
				if l.Active {
					active++
				}
			}
		}
		if found == reseller {
			t.Errorf("reseller=%v: access logs tab shown=%v", reseller, found)
		}
		if !reseller && active != 1 {
			t.Errorf("expected one active tab, got %d", active)
		}
	}
}

func TestDocumentationIsOnlyInTheUserMenu(t *testing.T) {
	for help, want := range map[string]string{"https://openpanel.com/docs/admin/license/": "https://openpanel.com/docs/admin/license/", "": "https://openpanel.com/docs/admin/"} {
		w := httptest.NewRecorder()
		_ = Render(w, "settings_license.html", map[string]interface{}{"Title": "License", "CurrentPath": "/license", "HelpURL": help, "Key": ""})
		body := w.Body.String()
		if n := strings.Count(body, "Documentation\n"); n != 1 || !strings.Contains(body, `href="`+want) {
			t.Errorf("HelpURL %q: %d Documentation links, want one to %s", help, n, want)
		}
	}
}
