package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/webtemplates"
)

// LicensePage holds /license* and /support/report, not named License so it doesn't clash with internal/license
type LicensePage struct {
	Sessions *auth.Manager
	// MySQL is for how much of the Community limits is used, may be nil
	MySQL *sql.DB
	// Servers knows the servers of the cluster by ip, may be nil
	Servers func() []LicenseServer
	// lastInfo is the last answer of my.openpanel.com, the page starts with it so nothing moves when the fresh one comes
	lastInfo atomic.Pointer[licenseAnswer]
}

type licenseAnswer struct {
	Info    string          `json:"info"`
	Servers []LicenseServer `json:"servers"`
}

// LicenseServer is what the page shows for an ip the license works on
type LicenseServer struct {
	IP       string `json:"ip"`
	Name     string `json:"name"`
	Version  string `json:"version,omitempty"`
	Accounts int    `json:"accounts"`
	Domains  int    `json:"domains"`
	Online   bool   `json:"online"`
	Here     bool   `json:"here,omitempty"`
	Paused   bool   `json:"paused,omitempty"`
}

// swapped in tests so opencli never runs
var licenseRunOpenCLI = func(args ...string) (stdout, stderr string, err error) {
	return runOpenCLICaptured(args...)
}

// licenseKeyFromOutput reads opencli license key --json, {"key": "..."} or null, older opencli printed the bare key or "No License Key"
func licenseKeyFromOutput(stdout string) string {
	out := strings.TrimSpace(stdout)
	var parsed struct {
		Key *string `json:"key"`
	}
	if json.Unmarshal([]byte(out), &parsed) == nil {
		if parsed.Key == nil {
			return ""
		}
		return *parsed.Key
	}
	if out == "No License Key" {
		return ""
	}
	return out
}

// ServeLicense handles GET /license.
func (l *LicensePage) ServeLicense(w http.ResponseWriter, r *http.Request) {
	stdout, _, err := licenseRunOpenCLI("opencli", "license", "key", "--json")
	var key interface{}
	if err == nil {
		key = licenseKeyFromOutput(stdout)
	}

	if r.URL.Query().Get("output") == "json" {
		writeJSON(w, map[string]interface{}{"key": key})
		return
	}

	data := map[string]interface{}{
		"Key":       key,
		"ServerIP":  chromeSite.PublicIP,
		"CSRFToken": csrf.Token(r),
		"Flashes":   auth.PopFlashes(w, r, l.Sessions),
	}
	up := enterpriseFeatures(r.Context())
	if key != nil && key != "" {
		data["Upgrade"], data["Counts"], data["LastInfo"] = up, l.counts(), l.lastInfo.Load()
	} else {
		usage := l.communityUsage(up)
		data["Upgrade"], data["Usage"], data["LimitReached"] = up, usage, anyLimitReached(usage)
	}
	webtemplates.Render(w, "settings_license.html", mergeChrome(data, r, "License"))
}

// enterpriseFeaturesURL is generated from the website's enterprise table, read from github so it's current without a website deploy
var enterpriseFeaturesURL = "https://raw.githubusercontent.com/stefanpejcic/OpenPanel/main/website/static/enterprise/features.json"

type EnterpriseFeatures struct {
	Price  string `json:"price"`
	Limits []struct {
		Name       string `json:"name"`
		Community  string `json:"community"`
		Enterprise string `json:"enterprise"`
	} `json:"limits"`
	Sections []enterpriseSection `json:"sections"`
}

type enterpriseSection struct {
	Title    string   `json:"title"`
	Features []string `json:"features"`
}

// IconPath goes by the title, a new section gets the Enterprise icon
func (s enterpriseSection) IconPath() string {
	if p := licenseSectionIcons[s.Title]; p != "" {
		return p
	}
	return licenseSectionIcons[""]
}

// PriceYear is ten times the monthly "14.95€ / month", two months are free
func (f EnterpriseFeatures) PriceYear() string {
	amount, period, _ := strings.Cut(f.Price, "/")
	n, err := strconv.ParseFloat(strings.Trim(amount, " €"), 64)
	if err != nil || strings.TrimSpace(period) != "month" {
		return ""
	}
	return strconv.FormatFloat(n*10, 'f', 2, 64) + "€"
}

// licenseSectionShort is what matters most in each section of features.json
var licenseSectionShort = map[string]string{
	"Websites":     "Node.js, Python, Ruby and Java apps, Git deployments",
	"Files":        "FTP, malware scanner, trash",
	"Databases":    "PostgreSQL, MongoDB, MariaDB and Percona",
	"Web servers":  "LiteSpeed, Varnish, switching the web server",
	"Accounts":     "Resellers, cPanel import, moving accounts between servers",
	"Domains":      "WAF, custom SSL, DNS and multi-server clusters",
	"Emails":       "Mailboxes, filters and forwarders, IMAP migration",
	"Integrations": "REST API, MCP, AI Assistant",
	"System":       "Own containers, web terminal, user backups",
}

// Short falls back to the first features for a section it doesn't know
func (s enterpriseSection) Short() string {
	if v := licenseSectionShort[s.Title]; v != "" {
		return v
	}
	return strings.Join(s.Features[:min(3, len(s.Features))], ", ")
}

// licenseSectionLinks is where an admin finds each section of features.json
var licenseSectionLinks = map[string]string{
	"Websites":     "/websites",
	"Files":        "/services/ftp",
	"Databases":    "/databases",
	"Web servers":  "/settings/defaults",
	"Accounts":     "/resellers",
	"Domains":      "/domains",
	"Emails":       "/emails/accounts",
	"Integrations": "/settings/api",
	"System":       "/settings/modules",
}

func (s enterpriseSection) Href() string { return licenseSectionLinks[s.Title] }

// counts is what the server hosts now, a number that can't be read is left out
func (l *LicensePage) counts() (out []communityLimit) {
	if l.MySQL == nil {
		return nil
	}
	for _, t := range [][2]string{{"Accounts", "users"}, {"Domains", "domains"}, {"Websites", "sites"}} {
		c := communityLimit{Name: t[0]}
		if l.MySQL.QueryRow("SELECT COUNT(*) FROM "+t[1]).Scan(&c.Used) == nil {
			out = append(out, c)
		}
	}
	return out
}

func anyLimitReached(limits []communityLimit) bool {
	return slices.ContainsFunc(limits, func(l communityLimit) bool { return l.Used >= l.Limit })
}

// communityLimit is one limit of the Community edition, Used is -1 when it isn't known
type communityLimit struct {
	Name, Enterprise     string
	Used, Limit, Percent int
}

func (l *LicensePage) communityUsage(f *EnterpriseFeatures) (out []communityLimit) {
	if f == nil {
		return nil
	}
	tables := map[string][2]string{"User Accounts": {"Accounts", "users"}, "Total Domains": {"Domains", "domains"}, "Websites": {"Websites", "sites"}}
	for _, lim := range f.Limits {
		n, err := strconv.Atoi(lim.Community)
		t, known := tables[lim.Name]
		if err != nil || n < 1 || !known {
			continue
		}
		u := communityLimit{Name: t[0], Enterprise: lim.Enterprise, Limit: n, Used: -1}
		if l.MySQL != nil {
			var used int
			if l.MySQL.QueryRow("SELECT COUNT(*) FROM "+t[1]).Scan(&used) == nil {
				u.Used, u.Percent = used, min(100, used*100/n)
			}
		}
		out = append(out, u)
	}
	return out
}

var (
	enterpriseMu      sync.Mutex
	enterpriseCache   *EnterpriseFeatures
	enterpriseFetched time.Time
)

// enterpriseFeatures is cached for a day, a failed fetch is retried after 10 minutes and the page shows just the links meanwhile
func enterpriseFeatures(ctx context.Context) *EnterpriseFeatures {
	enterpriseMu.Lock()
	defer enterpriseMu.Unlock()
	ttl := 24 * time.Hour
	if enterpriseCache == nil {
		ttl = 10 * time.Minute
	}
	if !enterpriseFetched.IsZero() && time.Since(enterpriseFetched) < ttl {
		return enterpriseCache
	}
	enterpriseFetched = time.Now()
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, enterpriseFeaturesURL, nil)
	if err != nil {
		return enterpriseCache
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return enterpriseCache
	}
	defer resp.Body.Close()
	var f EnterpriseFeatures
	if resp.StatusCode == http.StatusOK && json.NewDecoder(resp.Body).Decode(&f) == nil && len(f.Sections) > 0 {
		enterpriseCache = &f
	}
	return enterpriseCache
}

// ServeLicenseKey handles GET/POST /license/key.
func (l *LicensePage) ServeLicenseKey(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		stdout, _, err := licenseRunOpenCLI("opencli", "license", "key", "--json")
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "Failed to read license key")
			return
		}
		writeJSON(w, map[string]string{"key": licenseKeyFromOutput(stdout)})

	case http.MethodPost:
		var body map[string]string
		json.NewDecoder(r.Body).Decode(&body)
		key := body["key"]
		if key == "" {
			writeJSONError(w, http.StatusBadRequest, "Missing key in request")
			return
		}
		stdout, _, err := licenseRunOpenCLI("opencli", "license", key, "--json", "--no-restart")
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "License key validation failed")
			return
		}
		l.lastInfo.Store(nil)
		writeJSON(w, map[string]string{"response": strings.TrimSpace(stdout)})
	}
}

// ServeLicenseInfo handles GET /license/info.
func (l *LicensePage) ServeLicenseInfo(w http.ResponseWriter, r *http.Request) {
	stdout, _, err := licenseRunOpenCLI("opencli", "license", "info", "--json")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Failed to retrieve license info")
		return
	}
	servers := []LicenseServer{}
	if l.Servers != nil {
		servers = append(servers, l.Servers()...)
	}
	answer := &licenseAnswer{Info: strings.TrimSpace(stdout), Servers: servers}
	l.lastInfo.Store(answer)
	writeJSON(w, answer)
}

// ServeLicenseVerify handles POST /license/verify.
func (l *LicensePage) ServeLicenseVerify(w http.ResponseWriter, r *http.Request) {
	stdout, _, err := licenseRunOpenCLI("opencli", "license", "verify", "--json")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Failed to verify license")
		return
	}
	writeJSON(w, map[string]string{"verify": strings.TrimSpace(stdout)})
}

// ServeLicenseDelete handles DELETE /license/delete.
func (l *LicensePage) ServeLicenseDelete(w http.ResponseWriter, r *http.Request) {
	stdout, _, err := licenseRunOpenCLI("opencli", "license", "delete", "--json")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Failed to delete license")
		return
	}
	l.lastInfo.Store(nil)
	writeJSON(w, map[string]string{"delete": strings.TrimSpace(stdout)})
}

// ServeSupportReport handles GET /support/report.
func (l *LicensePage) ServeSupportReport(w http.ResponseWriter, r *http.Request) {
	stdout, _, err := licenseRunOpenCLI("opencli", "report", "--public", "--non-interactive")
	if err != nil {
		auth.AddFlash(w, r, l.Sessions, "Generating report failed. Please try running from the terminal: 'opencli report --public --non-interactive'.", "error")
		http.Redirect(w, r, "/license", http.StatusSeeOther)
		return
	}

	result := strings.TrimSpace(stdout)
	if r.URL.Query().Get("output") == "json" {
		writeJSON(w, map[string]interface{}{"success": true, "message": result})
		return
	}

	auth.AddFlash(w, r, l.Sessions, result, "info")
	http.Redirect(w, r, "/license", http.StatusSeeOther)
}
