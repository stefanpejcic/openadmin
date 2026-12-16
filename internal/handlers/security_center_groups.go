package handlers

import (
	"fmt"
	"html/template"
	"sort"
	"strings"
)

// SecLink is a page that manages an area
type SecLink struct{ Name, Href string }

// SecCheck is a row inside an area, with the tone and icon the template shows
type SecCheck struct {
	SecRow
	Tone       string
	StatusIcon template.HTML
}

var secStatusIcons = map[string]string{"risk": "error-warning-fill", "todo": "alert-fill", "ok": "checkbox-circle-fill", "quiet": "indeterminate-circle-fill"}

// SecGroup is one area of the page, it matches a security page and holds that page's checks
type SecGroup struct {
	ID, Name, Does string
	Icon           template.HTML
	Pages          []SecLink
	Rows           []SecCheck
	// Tone is the worst check: risk, todo, ok or quiet
	Tone, Label string
	// Sub is the one line under the name in the list, Count the tally in the details header
	Sub, Count string
	// Open is the check that starts expanded, empty when nothing needs attention
	Open string
}

// SecSection is a heading in the list
type SecSection struct {
	Title  string
	Groups []SecGroup
}

type secGroupDef struct {
	section, id, name, icon, does string
	pages                         []SecLink
	checks                        []string
}

var secGroupDefs = []secGroupDef{
	{"Security tools", "firewall", "Firewall", "shield-line", "CSF keeps unused ports closed and blocks IP addresses that flood the server or guess passwords.",
		[]SecLink{{"Firewall", "/security/firewall"}}, []string{"firewall", "flood", "brute_force", "blocklists"}},
	{"Security tools", "crowdsec", "CrowdSec", "radar-line", "Blocks IP addresses the CrowdSec community reports, and the ones it catches on this server.",
		[]SecLink{{"CrowdSec", "/security/crowdsec"}}, []string{"crowdsec"}},
	{"Security tools", "waf", "Web firewall", "shield-flash-line", "Coraza filters attacks out of web requests, and rate limits cap requests per domain.",
		[]SecLink{{"CorazaWAF", "/security/waf"}}, []string{"waf", "waf_rules", "web_ratelimit"}},
	{"Security tools", "bots", "AI & bot control", "robot-2-line", "Allows, rate limits or blocks crawlers and unwanted user agents.",
		[]SecLink{{"AI & Bot Control", "/security/bot-control"}, {"Blocklist UA", "/security/blacklist-useragents"}}, []string{"bot_control", "user_agents"}},
	{"Security tools", "malware", "Malware scanning", "virus-line", "Finds malware and vulnerable WordPress code in user files.",
		[]SecLink{{"ImunifyAV", "/security/imunify"}}, []string{"realtime_scan", "malware_scan", "wp_vulns"}},
	{"Security tools", "email", "Email", "mail-line", "Stops the server from sending spam and helps its mail get delivered.",
		[]SecLink{{"SMTP restrictions", "/security/smtp-restrictions"}, {"Email settings", "/emails/settings"}},
		[]string{"smtp_block", "mail_filter", "mail_fail2ban", "mail_auth", "ptr", "rbl_server", "email_ratelimit", "mail_queue"}},
	{"Security tools", "admin", "OpenAdmin access", "admin-line", "Who can reach this panel and the API, and how administrators sign in.",
		[]SecLink{{"Two-factor authentication", "/security/2fa"}, {"Passkeys", "/security/passkeys"}, {"Basic auth", "/security/basic_auth"}},
		[]string{"admin_2fa", "admin_access", "api_access", "login_alerts"}},
	{"Hardening", "php", "PHP security", "code-s-slash-line", "PHP versions, and the settings that limit what a hacked site can do.",
		[]SecLink{{"PHP settings", "/settings/php"}}, []string{"default_php", "eol_php", "php_snuffleupagus", "php_url_include", "php_display_errors", "php_disable_functions"}},
	{"Hardening", "updates", "Updates & vulnerabilities", "upload-cloud-2-line", "Operating system, kernel, OpenPanel, the container runtime and service images.",
		[]SecLink{{"Updates", "/settings/updates"}, {"Podman", "/services/podman"}},
		[]string{"os_updates", "kernel", "known_vulns", "image_mailserver", "image_roundcube", "image_phpmyadmin", "os", "panel_updates", "cluster"}},
	{"Hardening", "sites", "Websites & SSL", "window-line", "Certificates, and what each website exposes to visitors.",
		nil, []string{"ssl", "hidden_files", "cloudflare"}},
	{"Hardening", "logins", "Server logins", "terminal-line", "SSH, FTP and sudo access to the server itself.",
		[]SecLink{{"FTP", "/services/ftp"}}, []string{"ssh", "ftp", "sudo", "panel_logins"}},
	{"Hardening", "users", "User accounts", "group-line", "Password rules and resource limits for OpenPanel users.",
		[]SecLink{{"Plans", "/plans"}}, []string{"user_passwords", "user_limits"}},
}

// secTone is how loud a check is: an at-risk label beats any other todo
func secTone(r SecRow) string {
	switch {
	case r.Label == "At risk":
		return "risk"
	case r.Status == "todo":
		return "todo"
	case r.Status == "ok":
		return "ok"
	}
	return "quiet"
}

func secCheck(r SecRow) SecCheck {
	t := secTone(r)
	return SecCheck{SecRow: r, Tone: t, StatusIcon: secIcons[secStatusIcons[t]]}
}

var secToneRank = map[string]int{"risk": 0, "todo": 1}

// secGroups puts every row into its area, rows no area lists end up in Other so nothing drops off the page
func secGroups(rows []SecRow) []SecSection {
	byID := map[string]SecRow{}
	for _, r := range rows {
		byID[r.ID] = r
	}
	used := map[string]bool{}
	var groups []SecGroup
	var sections []string
	add := func(section string, g SecGroup) {
		if len(g.Rows) == 0 {
			return
		}
		secFinishGroup(&g)
		groups = append(groups, g)
		if len(sections) == 0 || sections[len(sections)-1] != section {
			sections = append(sections, section)
		}
	}
	for _, d := range secGroupDefs {
		g := SecGroup{ID: d.id, Name: d.name, Does: d.does, Icon: secIcons[d.icon], Pages: d.pages}
		for _, id := range d.checks {
			if r, ok := byID[id]; ok {
				g.Rows = append(g.Rows, secCheck(r))
				used[id] = true
			}
		}
		add(d.section, g)
	}
	other := SecGroup{ID: "other", Name: "Other", Does: "Checks that don't belong to one of the areas above.", Icon: secIcons["stack-line"]}
	for _, r := range rows {
		if !used[r.ID] {
			other.Rows = append(other.Rows, secCheck(r))
		}
	}
	add("Hardening", other)

	out := make([]SecSection, 0, len(sections))
	for _, s := range sections {
		sec := SecSection{Title: s}
		for _, d := range groups {
			if secGroupSection(d.ID) == s {
				sec.Groups = append(sec.Groups, d)
			}
		}
		out = append(out, sec)
	}
	return out
}

func secGroupSection(id string) string {
	for _, d := range secGroupDefs {
		if d.id == id {
			return d.section
		}
	}
	return "Hardening"
}

// secFinishGroup puts problems first and fills in the label and the summary lines
func secFinishGroup(g *SecGroup) {
	sort.SliceStable(g.Rows, func(i, j int) bool {
		ri, iok := secToneRank[g.Rows[i].Tone]
		rj, jok := secToneRank[g.Rows[j].Tone]
		if !iok {
			ri = 2
		}
		if !jok {
			rj = 2
		}
		return ri < rj
	})
	n := map[string]int{}
	var unknown int
	var bad []string
	for _, r := range g.Rows {
		t := r.Tone
		n[t]++
		if r.Status == "unknown" {
			unknown++
		}
		if t == "risk" || t == "todo" {
			bad = append(bad, r.Name)
		}
	}
	optional := n["quiet"] - unknown
	switch {
	case n["risk"] > 0:
		g.Tone, g.Label = "risk", "At risk"
	case n["todo"] > 0:
		g.Tone, g.Label = "todo", "Review"
	case n["ok"] > 0:
		g.Tone, g.Label = "ok", "OK"
	case unknown > 0:
		g.Tone, g.Label = "quiet", "Unknown"
	default:
		g.Tone, g.Label = "quiet", "Optional"
	}
	var parts []string
	for _, p := range []struct {
		n    int
		what string
	}{{n["risk"], "at risk"}, {n["todo"], "to review"}, {n["ok"], "OK"}, {optional, "optional"}, {unknown, "unknown"}} {
		if p.n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", p.n, p.what))
		}
	}
	g.Count = strings.Join(parts, " · ")
	switch {
	case len(bad) == 1:
		g.Sub = bad[0] + " needs attention."
	case len(bad) == 2:
		g.Sub = bad[0] + " and " + bad[1] + " need attention."
	case len(bad) > 2:
		g.Sub = fmt.Sprintf("%s, %s and %d more need attention.", bad[0], bad[1], len(bad)-2)
	case len(g.Rows) == 1:
		g.Sub = g.Rows[0].Now
	case optional+unknown > 0:
		g.Sub = strings.Join(parts, ", ") + "."
	default:
		g.Sub = fmt.Sprintf("All %d checks OK.", len(g.Rows))
	}
	if len(bad) > 0 {
		g.Open = g.Rows[0].ID
	}
}

// secFirstGroup opens the page on the worst area, the first one when all is well
func secFirstGroup(sections []SecSection) string {
	for _, tone := range []string{"risk", "todo"} {
		for _, s := range sections {
			for _, g := range s.Groups {
				if g.Tone == tone {
					return g.ID
				}
			}
		}
	}
	for _, s := range sections {
		for _, g := range s.Groups {
			return g.ID
		}
	}
	return ""
}
