package handlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"

	"openadmin/internal/activity"
	"openadmin/internal/auth"
)

// pages that don't change an account, or that opencli checks itself; everything else is checked, new pages too
var suspendedGuardSkips = []string{
	"account", "administrators", "backups", "dashboard", "features", "imav", "import", "license", "notifications", "plan", "plans", "quickstart",
	"resellers", "security", "send_email", "server", "service", "services", "terminal", "tour",
}

// what still works for a suspended account: unsuspend, delete, plan, password, notes and looking at it
func suspendedMay(r *http.Request, path []string) bool {
	if len(path) == 0 || slices.Contains(suspendedGuardSkips, path[0]) {
		return true
	}
	at := func(i int) string {
		if i < len(path) {
			return path[i]
		}
		return ""
	}
	if path[len(path)-1] == "bulk" {
		return true // every item comes back here on its own
	}
	switch path[0] {
	case "user", "get_user_notes", "get_custom_message_for_user":
		return true
	case "users":
		switch at(2) {
		case "account-setting":
			return at(3) == "twofa" || at(3) == "passkeys"
		case "containers", "service-config", "slice-limit", "tasks-max", "php", "autologin":
			return false
		}
		return len(path) <= 2 || slices.Contains([]string{"edit", "notes", "custom-message", "permissions", "export"}, at(2))
	case "settings":
		return at(1) != "defaults" || at(2) != "files" || at(3) == ""
	case "domains":
		return slices.Contains([]string{"suspend", "unsuspend", "delete", "log", "new", "add", "bulk-add"}, at(1))
	case "emails":
		return at(1) != "filter" && at(2) != "filter"
	case "databases":
		return at(1) == "export"
	case "websites":
		return at(1) != "git" && at(1) != "detach" && at(1) != "update"
	}
	return false
}

var (
	guardPathKeys = []string{"username", "user", "value", "domain", "domain_name", "seg2", "seg3"}
	guardFormKeys = []string{"username", "owner", "user", "account", "domain", "domain_name", "email", "id"}
	guardPartRE   = regexp.MustCompile(`name="([a-z_]+)"\r\n\r\n([^\r\n]*)`)
)

const guardPeek = 256 << 10

// guardFields are the values that can name an account, the body stays readable for the handler
func guardFields(r *http.Request) map[string][]string {
	out := map[string][]string{}
	add := func(k, v string) {
		if v = strings.TrimSpace(v); v != "" && len(v) < 256 {
			out[k] = append(out[k], v)
		}
	}
	for _, k := range guardPathKeys {
		add("path", r.PathValue(k))
	}
	form := r.URL.Query()
	if r.Body != nil && r.ContentLength != 0 {
		b, _ := io.ReadAll(io.LimitReader(r.Body, guardPeek))
		r.Body = struct {
			io.Reader
			io.Closer
		}{io.MultiReader(bytes.NewReader(b), r.Body), r.Body}
		ct := r.Header.Get("Content-Type")
		switch {
		case strings.HasPrefix(ct, "application/x-www-form-urlencoded"):
			v, _ := url.ParseQuery(string(b))
			for k, vals := range v {
				form[k] = append(form[k], vals...)
			}
		case strings.HasPrefix(ct, "multipart/"):
			for _, m := range guardPartRE.FindAllSubmatch(b, -1) {
				form.Add(string(m[1]), string(m[2]))
			}
		default:
			var body map[string]any
			d := json.NewDecoder(bytes.NewReader(b))
			d.UseNumber()
			if d.Decode(&body) == nil {
				for k, v := range body {
					switch t := v.(type) {
					case string:
						form.Add(k, t)
					case json.Number:
						form.Add(k, t.String())
					}
				}
			}
		}
	}
	for _, k := range guardFormKeys {
		for _, v := range form[k] {
			add(k, v)
		}
	}
	return out
}

// suspendedOwner is the suspended account a request is about, empty when there's none
func suspendedOwner(db *sql.DB, r *http.Request) string {
	rows, err := db.QueryContext(r.Context(), `SELECT username FROM users WHERE username REGEXP '^SUSPENDED_[0-9]{14}_'`)
	if err != nil {
		return ""
	}
	names := map[string]string{} // every way a page writes it
	for rows.Next() {
		var full string
		if rows.Scan(&full) != nil || len(full) <= 25 {
			continue
		}
		plain := full[25:]
		names[full], names[plain], names[stripSuspendedPrefix(full)] = plain, plain, plain
	}
	rows.Close()
	if len(names) == 0 {
		return ""
	}
	domainOwner := func(q, v string) string {
		var u string
		if db.QueryRowContext(r.Context(), q, v).Scan(&u) != nil {
			return ""
		}
		return names[u]
	}
	const byDomain = "SELECT u.username FROM domains d JOIN users u ON u.id = d.user_id WHERE d.domain_url = ? LIMIT 1"
	site := strings.Contains(r.URL.Path, "/websites/")
	for key, vals := range guardFields(r) {
		for _, v := range vals {
			if key == "id" {
				if site {
					if o := domainOwner("SELECT u.username FROM sites s JOIN domains d ON d.domain_id = s.domain_id JOIN users u ON u.id = d.user_id WHERE s.id = ? LIMIT 1", v); o != "" {
						return o
					}
				}
				continue
			}
			if plain := names[v]; plain != "" {
				var n int
				// someone active can have the same name
				if strings.HasPrefix(v, "SUSPENDED_") || db.QueryRowContext(r.Context(), "SELECT COUNT(*) FROM users WHERE username = ?", v).Scan(&n) == nil && n == 0 {
					return plain
				}
				continue
			}
			if v = v[strings.LastIndex(v, "@")+1:]; strings.Contains(v, ".") {
				if o := domainOwner(byDomain, strings.ToLower(v)); o != "" {
					return o
				}
			}
		}
	}
	return ""
}

// SuspendedGuard stops changes to a suspended account, the login and token checks run it before a page
func SuspendedGuard(db *sql.DB, sessions *auth.Manager) func(w http.ResponseWriter, r *http.Request) bool {
	return func(w http.ResponseWriter, r *http.Request) bool {
		p := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		api := p[0] == "api"
		if api {
			p = p[1:]
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			// the only page that logs in as the user
			if len(p) != 3 || p[0] != "login" || p[1] != "token" {
				return false
			}
		default:
			if suspendedMay(r, p) {
				return false
			}
		}
		if db == nil {
			return false
		}
		name := suspendedOwner(db, r)
		if name == "" {
			return false
		}
		activity.Fail(r.Context())
		msg := "User '" + name + "' is suspended, unsuspend the account first."
		if api || r.Header.Get("X-Requested-With") != "" || r.Header.Get("X-CSRFToken") != "" || strings.Contains(r.Header.Get("Accept"), "application/json") {
			writeJSONStatus(w, http.StatusConflict, map[string]any{"success": false, "error": msg, "message": msg})
			return true
		}
		_ = auth.AddFlash(w, r, sessions, msg, "error")
		back := "/users"
		if u, err := url.Parse(r.Referer()); err == nil && u.Host == r.Host && strings.HasPrefix(u.Path, "/") && !strings.HasPrefix(u.Path, "//") {
			back = u.Path
		}
		http.Redirect(w, r, back, http.StatusSeeOther)
		return true
	}
}
