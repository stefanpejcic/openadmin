// Package webtemplates embeds and renders the html templates.
package webtemplates

import (
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"openadmin/internal/config"
	"openadmin/internal/iplookup"
	"openadmin/static"
)

//go:embed *.html
var files embed.FS

// Files are the templates as they are, the cluster knows our own scripts by them
func Files() fs.FS { return files }

var spaceUnitRe = regexp.MustCompile(`^([0-9.]+)([A-Za-z]+)$`)

// an opencli command inside advice text, stopping before a sentence-ending period or comma
var opencliCmdRe = regexp.MustCompile(`opencli(?: --?[\w-]+| [\w-]+(?:\.\d+)*)+`)

// codeCommands escapes s and wraps any opencli command in it in <code>
func codeCommands(s string) template.HTML {
	esc := template.HTMLEscapeString(s)
	return template.HTML(opencliCmdRe.ReplaceAllStringFunc(esc, func(cmd string) string {
		return `<code class="rounded bg-yellow-100 px-1.5 py-0.5 font-mono text-[0.8125em] text-yellow-900 dark:bg-yellow-500/10 dark:text-yellow-400">` + cmd + `</code>`
	}))
}

var funcMap = template.FuncMap{
	"bold": func() bool { return Bold },
	// serviceOff is true when the admin turned an outside service off in Settings > OpenPanel > Privacy
	"serviceOff": func(key string) bool {
		return iplookup.Off(config.Load(config.OpenpanelConfigPath).Get("PANEL", key, ""))
	},
	"asset":       assetURL,
	"useBar":      useBar,
	"comma":       comma,
	"useLimits":   func() []int { return []int{UseWarn, UseBad} },
	"attrs":       func(s string) template.HTMLAttr { return template.HTMLAttr(s) }, // only for text written in a template
	"contains":    strings.Contains,
	"pagesInMenu": pagesInMenu,
	"openPages":   openPages,
	"currentPage": currentPage,
	"join":        strings.Join,
	// html/template doesn't JS-escape custom attributes like x-show, so a title with a quote like "User account 'bob' created" would break the expression
	"jsStr": template.JSEscapeString,
	// jsStr for any type, so a non-string value interpolated into a JS string (an id, a path) is escaped too
	"jsq":        func(v interface{}) string { return template.JSEscapeString(fmt.Sprint(v)) },
	"add":        func(a, b int) int { return a + b },
	"sub":        func(a, b int) int { return a - b },
	"mul":        func(a, b int) int { return a * b },
	"splitSpace": strings.Fields,
	// inclusive start..end for pagination, empty if start > end
	"seq": func(start, end int) []int {
		if start > end {
			return nil
		}
		out := make([]int, 0, end-start+1)
		for i := start; i <= end; i++ {
			out = append(out, i)
		}
		return out
	},

	// registered_date as dd.mm.yyyy hh:mm, usually a time.Time since ParseTime is on but strings still work
	"formatDate": func(v interface{}) string {
		switch t := v.(type) {
		case time.Time:
			if t.IsZero() {
				return ""
			}
			return t.Format("02.01.2006 15:04")
		case string:
			return t
		default:
			return ""
		}
	},
	// timeAgo keeps it rough like "today", "5d ago", "3mo ago", "2y ago"
	"timeAgo": func(v interface{}) string {
		t, ok := v.(time.Time)
		if !ok || t.IsZero() {
			return ""
		}
		days := int(time.Since(t).Hours() / 24)
		switch {
		case days < 1:
			return "today"
		case days < 60:
			return fmt.Sprintf("%dd ago", days)
		case days < 730:
			return fmt.Sprintf("%dmo ago", days/30)
		default:
			return fmt.Sprintf("%dy ago", days/365)
		}
	},
	// spaceUnit puts a space between a size and its unit, 5GB -> 5 GB
	"spaceUnit": func(s string) string {
		return spaceUnitRe.ReplaceAllString(s, "$1 $2")
	},
	// formatDateTime is formatDate with seconds, also parses raw MySQL datetime strings from NullString columns
	"formatDateTime": func(v interface{}) string {
		switch t := v.(type) {
		case time.Time:
			if t.IsZero() {
				return ""
			}
			return t.Format("02.01.2006 15:04:05")
		case string:
			if parsed, err := time.Parse("2006-01-02 15:04:05", t); err == nil {
				return parsed.Format("02.01.2006 15:04:05")
			}
			// setup time and usage snapshots come as RFC 3339, e.g. 2026-10-31T07:12:41Z
			if parsed, err := time.Parse(time.RFC3339, t); err == nil {
				return parsed.Format("02.01.2006 15:04:05")
			}
			return t
		default:
			return ""
		}
	},
	"firstSegment": func(s, sep string) string {
		parts := strings.SplitN(s, sep, 2)
		return parts[0]
	},
	"hasPrefix": strings.HasPrefix,
	"gravatar": func(email interface{}) string {
		e, _ := email.(string)
		if e = strings.ToLower(strings.TrimSpace(e)); !strings.Contains(e, "@") {
			return ""
		}
		sum := sha256.Sum256([]byte(e))
		return "https://www.gravatar.com/avatar/" + hex.EncodeToString(sum[:]) + "?s=72&d=404"
	},
	"hasSuffix": strings.HasSuffix,
	"lower":     strings.ToLower,
	"upper":     strings.ToUpper,
	// flag for a language code, for languages that aren't named after a country like en shown as GB
	"localeFlag": func(locale string) string {
		if strings.ToLower(locale) == "en" {
			return "gb"
		}
		return locale
	},
	"rstrip":    func(s, cutset string) string { return strings.TrimRight(s, cutset) },
	"sizeLabel": SizeLabel,
	"toInt": func(v interface{}) int {
		switch t := v.(type) {
		case int64:
			return int(t)
		case int:
			return t
		case float64:
			return int(t)
		case string:
			n, _ := strconv.Atoi(t)
			return n
		default:
			return 0
		}
	},
	// number formatting for the plans templates
	"dotThousands": func(n int) string {
		s := strconv.Itoa(n)
		neg := strings.HasPrefix(s, "-")
		if neg {
			s = s[1:]
		}
		var out []byte
		for i, c := range []byte(s) {
			if i > 0 && (len(s)-i)%3 == 0 {
				out = append(out, '.')
			}
			out = append(out, c)
		}
		if neg {
			return "-" + string(out)
		}
		return string(out)
	},
	"millionsAbbrev": func(n int) string {
		m := math.Round(float64(n)/1_000_000*10) / 10
		if m == math.Trunc(m) {
			return strconv.Itoa(int(m)) + "M"
		}
		return strconv.FormatFloat(m, 'f', 1, 64) + "M"
	},
	// an ordered list since templates sort map ranges by key, which would break the column order the JS uses
	"serviceColumns": func() []struct{ Key, Label string } {
		return []struct{ Key, Label string }{
			{"name", "Name"},
			{"image", "Image"},
			{"ports", "Ports"},
			{"env", "Environment"},
			{"cpu", "CPU Usage"},
			{"ram", "Memory Usage"},
			{"pids", "PIDs Usage"},
			{"actions", "Actions"},
		}
	},
	// dict builds a map inline so helper templates can take named args, {{template "x" (dict "ID" .Foo "Label" "Bar")}}
	"dict": func(pairs ...interface{}) (map[string]interface{}, error) {
		if len(pairs)%2 != 0 {
			return nil, fmt.Errorf("dict: odd number of arguments")
		}
		m := make(map[string]interface{}, len(pairs)/2)
		for i := 0; i < len(pairs); i += 2 {
			key, ok := pairs[i].(string)
			if !ok {
				return nil, fmt.Errorf("dict: key %v is not a string", pairs[i])
			}
			m[key] = pairs[i+1]
		}
		return m, nil
	},
	"replace": func(v interface{}, old, new string) string {
		s, _ := v.(string)
		return strings.ReplaceAll(s, old, new)
	},
	"siteTypeLabel":    SiteTypeLabel,
	"siteTypeMask":     SiteTypeMask,
	"vulnSourceLogo":   VulnSourceLogo,
	"vulnSourceSprite": VulnSourceSprite,
	"siteTypeSprite":   SiteTypeSprite,
	"siteTypeUse":      SiteTypeUse,
	"firstUpper": func(s string) string {
		if s == "" {
			return ""
		}
		return strings.ToUpper(s[:1])
	},
	// titleWords replaces underscores with spaces and title-cases each word.
	"titleWords": func(s string) string {
		s = strings.ReplaceAll(s, "_", " ")
		words := strings.Fields(s)
		for i, w := range words {
			if w != "" {
				words[i] = strings.ToUpper(w[:1]) + strings.ToLower(w[1:])
			}
		}
		return strings.Join(words, " ")
	},
	"codeCommands": codeCommands,
	"sentenceCase": sentenceCase,
	"lastSegment": func(s, sep string) string {
		parts := strings.Split(s, sep)
		return parts[len(parts)-1]
	},
	// isSuspended is whether a username has the SUSPENDED_<timestamp>_ prefix
	"isSuspended": func(username string) bool {
		return strings.HasPrefix(username, "SUSPENDED_")
	},
	// same as handlers.stripSuspendedPrefix, copied since importing handlers would cycle, only strips when the prefix is there
	"stripSuspendedPrefix": func(username string) string {
		if idx := strings.LastIndex(username, "_"); strings.Contains(username, "SUSPENDED_") && idx != -1 {
			return username[idx+1:]
		}
		return username
	},
	"hasModule": func(mods []string, name string) bool {
		for _, m := range mods {
			if m == name {
				return true
			}
		}
		return false
	},
	// pulls the users list out of a MySQL FK error for the plan-delete flash
	"extractUsersList": func(msg string) string {
		const marker = `users": [`
		idx := strings.Index(msg, marker)
		if idx == -1 {
			return ""
		}
		start := idx + len(marker)
		end := strings.Index(msg[start:], "]")
		if end == -1 {
			return msg[start:]
		}
		return msg[start : start+end]
	},
	// toJSON puts a Go value into an x-data attribute as a JS literal
	"toJSON": func(v interface{}) template.JS {
		b, err := json.Marshal(v)
		if err != nil {
			return "null"
		}
		return template.JS(b)
	},
	// "on: dd.mm.yyyy hh:mm" from a SUSPENDED_<datetime>_<user> name, "" otherwise
	"suspendedLabel": func(username string) string {
		if !strings.Contains(username, "SUSPENDED_") {
			return ""
		}
		parts := strings.Split(username, "_")
		if len(parts) < 2 || len(parts[1]) < 12 {
			return ""
		}
		dt := parts[1]
		year, month, day, hour, minute := dt[0:4], dt[4:6], dt[6:8], dt[8:10], dt[10:12]
		return "on: " + day + "." + month + "." + year + " " + hour + ":" + minute
	},
	// millions with 2 decimals kept like 2.0M, 0 is ∞, not the same as dotThousands/millionsAbbrev so not reused
	"inodesMillions": func(v interface{}) string {
		var n float64
		switch t := v.(type) {
		case int64:
			n = float64(t)
		case int:
			n = float64(t)
		case float64:
			n = t
		case string:
			n, _ = strconv.ParseFloat(t, 64)
		}
		if n == 0 {
			return "∞"
		}
		rounded := math.Round(n/1_000_000*100) / 100
		s := strconv.FormatFloat(rounded, 'f', -1, 64)
		if !strings.Contains(s, ".") {
			s += ".0"
		}
		return s + "M"
	},
	// formatInodes renders values >= 1,000,000 as "1.2M".
	"formatInodes": func(v interface{}) string {
		var n float64
		switch t := v.(type) {
		case int64:
			n = float64(t)
		case float64:
			n = t
		case string:
			n, _ = strconv.ParseFloat(t, 64)
		}
		if n >= 1_000_000 {
			return strconv.FormatFloat(n/1_000_000, 'f', 1, 64) + "M"
		}
		return strconv.FormatFloat(n, 'f', -1, 64)
	},
	// unix time as yyyy-MM-dd HH:mm UTC for the email queue's arrival_time
	"unixDateTimeUTC": func(v interface{}) string {
		var secs int64
		switch t := v.(type) {
		case int64:
			secs = t
		case int:
			secs = int64(t)
		case float64:
			secs = int64(t)
		case string:
			f, _ := strconv.ParseFloat(t, 64)
			secs = int64(f)
		}
		return time.Unix(secs, 0).UTC().Format("2006-01-02 15:04")
	},
	// bytes to KB with 1 decimal, half away from zero, for the queue's size column
	"kbRound1": func(v interface{}) string {
		var n float64
		switch t := v.(type) {
		case int64:
			n = float64(t)
		case int:
			n = float64(t)
		case float64:
			n = t
		case string:
			n, _ = strconv.ParseFloat(t, 64)
		}
		kb := n / 1024
		rounded := math.Round(kb*10) / 10
		return strconv.FormatFloat(rounded, 'f', 1, 64)
	},
	// cuts at the last space before length and adds ..., up to 5 characters over are left alone
	"jinjaTruncate": func(s string, length int) string {
		const end = "..."
		const leeway = 5
		if len(s) <= length+leeway {
			return s
		}
		cut := length - len(end)
		if cut < 0 {
			cut = 0
		}
		if cut > len(s) {
			cut = len(s)
		}
		head := s[:cut]
		if idx := strings.LastIndex(head, " "); idx >= 0 {
			head = head[:idx]
		}
		return head + end
	},
	// an *int as a number or null inside an x-data object, nil when postfwd has no counter yet
	"intOrNull": func(v *int) template.JS {
		if v == nil {
			return "null"
		}
		return template.JS(strconv.Itoa(*v))
	},
	// escapes s and turns sentinel.sh's literal \n into <br> so multi-line notifications wrap
	"nl2br": func(s string) template.HTML {
		escaped := template.HTMLEscapeString(s)
		return template.HTML(strings.ReplaceAll(escaped, `\n`, "<br>"))
	},
}

// assetHashes holds the content hash of each static file asked for by asset, embedded files never change while running
var assetHashes sync.Map

// assetURL adds ?v=<content hash> to a /static/ path so the browser can cache it for good and still get a new build right away
func assetURL(p string) string {
	if h, ok := assetHashes.Load(p); ok {
		return p + "?v=" + h.(string)
	}
	raw, err := fs.ReadFile(static.Files, strings.TrimPrefix(p, "/static/"))
	if err != nil {
		return p
	}
	sum := sha256.Sum256(raw)
	h := hex.EncodeToString(sum[:6])
	assetHashes.Store(p, h)
	return p + "?v=" + h
}

var templates = parseTemplates()

// parseTemplates reads the pages, in the bold look every page header is dark like the hero of the dashboard
func parseTemplates() *template.Template {
	root := template.New("").Funcs(funcMap)
	if !Bold {
		return template.Must(root.ParseFS(files, "*.html"))
	}
	names, err := fs.Glob(files, "*.html")
	if err != nil {
		panic(err)
	}
	for _, name := range names {
		raw, err := fs.ReadFile(files, name)
		if err != nil {
			panic(err)
		}
		template.Must(root.New(name).Parse(strings.ReplaceAll(string(raw), `class="op-page-header`, `class="op-page-header dark`)))
	}
	return root
}

// Render writes the named template to w, the caller logs errors
func Render(w http.ResponseWriter, name string, data interface{}) error {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	return templates.ExecuteTemplate(w, name, data)
}

// RenderToString is Render into a string, for things like email bodies
func RenderToString(name string, data interface{}) (string, error) {
	var b strings.Builder
	if err := templates.ExecuteTemplate(&b, name, data); err != nil {
		return "", err
	}
	return b.String(), nil
}

// EmailOverrideDir is where an admin can drop replacement email templates.
var EmailOverrideDir = "/etc/openpanel/openadmin/email_templates"

// overridableEmailTemplates are the outbound emails admins can replace.
var overridableEmailTemplates = []string{
	"email_new_user.html",
	"email_user_notifications.html",
	"email_admin_notifications.html",
	"email_daily_system_report.html",
}

// LoadEmailOverrides swaps in any admin-supplied templates found in EmailOverrideDir, keeping the embedded default for anything missing or invalid.
func LoadEmailOverrides(logger *log.Logger) {
	for _, name := range overridableEmailTemplates {
		path := filepath.Join(EmailOverrideDir, name)
		content, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		if _, err := templates.New(name).Funcs(funcMap).Parse(string(content)); err != nil {
			if logger != nil {
				logger.Printf("webtemplates: ignoring invalid email template override %s: %v", path, err)
			}
			continue
		}
		if logger != nil {
			logger.Printf("webtemplates: using custom email template %s", path)
		}
	}
}

// SizeLabel turns plan sizes like "10G", "4g" or "512 M" into "10 GB", "4 GB", "512 MB" so table columns read the same
func SizeLabel(v interface{}) string {
	s := strings.TrimSpace(fmt.Sprint(v))
	if v == nil || s == "" {
		return ""
	}
	n := strings.TrimRight(s, "kKmMgGtTbB ")
	unit := strings.ToUpper(strings.TrimSpace(s[len(n):]))
	if _, err := strconv.ParseFloat(n, 64); err != nil {
		return s
	}
	unit = strings.TrimSuffix(unit, "B")
	if unit == "" {
		return n
	}
	return n + " " + unit + "B"
}

// comma writes 18940 as 18,940
func comma(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
