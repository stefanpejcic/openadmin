package handlers

import (
	"database/sql"
	"path/filepath"
	"sort"
	"strings"
)

// secPHPIni is the part of one account's php.ini for one PHP version the Security center looks at
type secPHPIni struct {
	User, Version string
	DisplayErrors bool
	URLInclude    bool
	Disabled      []string
}

// secShellFuncs are what a web shell needs to run commands; exec and shell_exec aren't here because php-fpm can't start without them
var secShellFuncs = []string{"system", "passthru", "proc_open", "popen", "pcntl_exec"}

// secFPMStartupFuncs match fpmStartupFunctions in the user panel, disabling one stops PHP-FPM
var secFPMStartupFuncs = []string{"exec", "shell_exec", "ini_get_all"}

// secIniValues returns the last active value of each wanted key, php.ini lets a later line win
func secIniValues(content string, keys ...string) map[string]string {
	want := map[string]bool{}
	for _, k := range keys {
		want[k] = true
	}
	out := map[string]string{}
	for _, line := range strings.Split(content, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == ';' || line[0] == '#' || line[0] == '[' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		if !want[k] {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) > 1 && (v[0] == '"' || v[0] == '\'') {
			// a quoted value ends at its closing quote, anything after is a comment
			if end := strings.IndexByte(v[1:], v[0]); end >= 0 {
				v = v[1 : end+1]
			}
		} else if i := strings.IndexByte(v, ';'); i >= 0 {
			v = v[:i]
		}
		out[k] = strings.TrimSpace(v)
	}
	return out
}

// secIniOn reads a php.ini boolean, stderr only goes to the PHP-FPM log so it isn't shown to visitors
func secIniOn(v string) bool {
	switch strings.ToLower(v) {
	case "1", "on", "true", "yes", "stdout":
		return true
	}
	return false
}

func secParsePHPIni(user, version, content string) secPHPIni {
	v := secIniValues(content, "display_errors", "allow_url_include", "disable_functions")
	p := secPHPIni{User: user, Version: version, DisplayErrors: secIniOn(v["display_errors"]), URLInclude: secIniOn(v["allow_url_include"])}
	for _, f := range strings.Split(v["disable_functions"], ",") {
		if f = strings.ToLower(strings.TrimSpace(f)); f != "" {
			p.Disabled = append(p.Disabled, f)
		}
	}
	return p
}

// phpInis reads the php.ini of every PHP version a domain uses, per account
func (s *SecurityCenter) phpInis() []secPHPIni {
	if s.MySQL == nil {
		return nil
	}
	rows, err := s.MySQL.Query(`SELECT u.username, u.server, d.php_version FROM domains d JOIN users u ON d.user_id = u.id`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	type key struct{ user, ctx, version string }
	seen := map[key]bool{}
	var keys []key
	for rows.Next() {
		var user string
		var server, version sql.NullString
		if rows.Scan(&user, &server, &version) != nil || version.String == "" {
			continue
		}
		ctx := user
		if server.Valid && server.String != "" && server.String != "default" {
			ctx = server.String
		}
		// both end up in a path
		if strings.ContainsAny(ctx, "/.") || strings.ContainsAny(version.String, "/") || strings.Contains(version.String, "..") {
			continue
		}
		k := key{user, ctx, version.String}
		if !seen[k] {
			seen[k] = true
			keys = append(keys, k)
		}
	}
	out := []secPHPIni{}
	for _, k := range keys {
		b, err := secReadTenantFile(filepath.Join(SecHomeRoot, k.ctx, "php.ini", k.version+".ini"), 1<<20)
		if err != nil {
			continue
		}
		out = append(out, secParsePHPIni(k.user, k.version, string(b)))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].User != out[j].User {
			return out[i].User < out[j].User
		}
		return out[i].Version < out[j].Version
	})
	return out
}

// secAccountVersions turns matching inis into "alice (8.3), bob (8.2, 8.4)" and counts the accounts
func secAccountVersions(inis []secPHPIni, match func(secPHPIni) bool) (string, int) {
	var users []string
	versions := map[string][]string{}
	for _, p := range inis {
		if !match(p) {
			continue
		}
		if _, ok := versions[p.User]; !ok {
			users = append(users, p.User)
		}
		versions[p.User] = append(versions[p.User], p.Version)
	}
	parts := make([]string, 0, len(users))
	for _, u := range users {
		parts = append(parts, u+" ("+strings.Join(versions[u], ", ")+")")
	}
	return secShortList(parts), len(users)
}

const secPHPOptionsDocs = "https://openpanel.com/docs/panel/php/options/"

const secPHPOptionsHow = "Users change it on the PHP options page of their panel; to do it for them, log in as the user from [Users](/users)."

func secDisplayErrorsRow(inis []secPHPIni) (SecRow, bool) {
	if inis == nil {
		return SecRow{}, false
	}
	r := SecRow{ID: "php_display_errors", Stage: "web", Docs: secPHPOptionsDocs, Name: "PHP error display", Tool: "display_errors",
		Does: "Checks that PHP errors go to the error log and are not shown to visitors.",
		Why:  "Error messages on a page show file paths, database names and sometimes queries, which tells an attacker where to look.",
		Rec:  "Turn display_errors off for these PHP versions, errors are still written to the error log. " + secPHPOptionsHow}
	list, n := secAccountVersions(inis, func(p secPHPIni) bool { return p.DisplayErrors })
	if n == 0 {
		r.State = "on"
		r.Now = "Off for every PHP version a domain uses."
	} else {
		r.State = "partial"
		r.Now = "Errors are shown to visitors for " + secPlural(n, "account", "accounts") + "."
		r.ActLines = []string{"On for: " + list + "."}
	}
	secStatus(&r)
	return r, true
}

func secURLIncludeRow(inis []secPHPIni) (SecRow, bool) {
	if inis == nil {
		return SecRow{}, false
	}
	r := SecRow{ID: "php_url_include", Stage: "web", Docs: secPHPOptionsDocs, Name: "Remote file include", Tool: "allow_url_include",
		Does: "Checks that PHP can't include and run code from another server.",
		Why:  "With allow_url_include on, a single bug in a site can be used to load and run PHP code from an attacker's server.",
		Rec:  "Turn allow_url_include off for these PHP versions, almost no current application needs it. " + secPHPOptionsHow}
	list, n := secAccountVersions(inis, func(p secPHPIni) bool { return p.URLInclude })
	if n == 0 {
		r.State = "on"
		r.Now = "Off for every PHP version a domain uses."
	} else {
		r.State = "warn"
		r.Now = "PHP can run code from other servers for " + secPlural(n, "account", "accounts") + "."
		r.ActLines = []string{"On for: " + list + "."}
	}
	secStatus(&r)
	return r, true
}

func secHasAny(list, want []string) []string {
	var hit []string
	for _, w := range want {
		for _, f := range list {
			if f == w {
				hit = append(hit, w)
				break
			}
		}
	}
	return hit
}

// secDisabledFunctionsRow counts accounts that keep shell functions away from PHP, Snuffleupagus in block mode counts too
func secDisabledFunctionsRow(inis []secPHPIni, snuffle map[string]map[string]string) (SecRow, bool) {
	if inis == nil {
		return SecRow{}, false
	}
	r := SecRow{ID: "php_disable_functions", Stage: "web", Docs: secPHPOptionsDocs, Name: "Disabled PHP functions", Tool: "disable_functions", Optional: true,
		Does: "Checks which accounts stop PHP from running shell commands, with disable_functions or with Snuffleupagus in Block mode.",
		Why:  "A web shell uploaded through a vulnerable plugin uses functions like system() and passthru() to run commands as the account.",
		Rec:  "Optional, some plugins and cron scripts need these functions. Add system, passthru, proc_open, popen and pcntl_exec to disable_functions, or use Snuffleupagus, which can log calls first. Don't add exec, shell_exec or ini_get_all, PHP-FPM can't start without them. " + secPHPOptionsHow}
	guarded := map[string]bool{}
	accounts := map[string]bool{}
	for _, p := range inis {
		ok := len(secHasAny(p.Disabled, secShellFuncs)) > 0 || snuffle[p.User][p.Version] == "block"
		if _, seen := accounts[p.User]; !seen {
			accounts[p.User] = true
			guarded[p.User] = true
		}
		guarded[p.User] = guarded[p.User] && ok
	}
	n := 0
	for _, g := range guarded {
		if g {
			n++
		}
	}
	total := len(accounts)
	broken, nb := secAccountVersions(inis, func(p secPHPIni) bool { return len(secHasAny(p.Disabled, secFPMStartupFuncs)) > 0 })
	switch {
	case total == 0:
		r.State = "off"
		r.Now = "No domain uses PHP yet."
	case n == total:
		r.State = "on"
		r.Now = "Every account blocks shell functions."
	case n == 0:
		r.State = "off"
		r.Now = "No account blocks shell functions, the PHP default."
	default:
		r.State = "partial"
		r.Now = secPlural(n, "account blocks", "accounts block") + " shell functions, " + secPlural(total-n, "account doesn't", "accounts don't") + "."
	}
	if nb > 0 {
		// this one is broken, not just loose
		r.Optional = false
		r.State = "partial"
		r.Now = "PHP-FPM can't start for " + secPlural(nb, "account", "accounts") + ", a function it needs is disabled."
		r.ActLines = append(r.ActLines, "PHP-FPM can't start, exec, shell_exec or ini_get_all is disabled: "+broken+".")
	}
	secStatus(&r)
	return r, true
}
