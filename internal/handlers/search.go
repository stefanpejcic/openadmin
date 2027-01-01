package handlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"slices"
	"strings"

	coresearch "openadmin/core/search"
	"openadmin/internal/auth"
	"openadmin/internal/paneldb"
	"openadmin/internal/webtemplates"
)

// in the search file, but administrators have nothing to do there
const resellerOnlyPage = "/reports/usage"

// a part of a page that resellers do have
const adminOnlySection = "/backups/settings#keys"

// Search bundles /search/*, /domains/{domain_name} handlers.
type Search struct {
	MySQL        *sql.DB
	Sessions     *auth.Manager
	JSONFilePath string
}

// the two search index candidates, ResolveSearchJSONFilePath picks one
var (
	SearchFilteredJSONPath = "/usr/local/admin/core/search/filtered.json"
	SearchFallbackJSONPath = "/usr/local/admin/core/search/filter.json"
)

// picks filtered.json if it exists, call once at startup and keep the result
func ResolveSearchJSONFilePath() string {
	if _, err := os.Stat(SearchFilteredJSONPath); err == nil {
		return SearchFilteredJSONPath
	}
	return SearchFallbackJSONPath
}

// uses the external index if there, else the one embedded at build time so binary-only deploys still have search
func (s *Search) ServeSearchFilter(w http.ResponseWriter, r *http.Request) {
	const limitResults = 200

	raw, err := os.ReadFile(s.JSONFilePath)
	if err != nil {
		raw = coresearch.DefaultFilterJSON
	}

	var data []json.RawMessage
	if err := json.Unmarshal(raw, &data); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Error loading JSON data")
		return
	}
	u := auth.CurrentUser(r)
	superAdmin := u != nil && u.Role == "admin"
	var allowed map[string]bool
	if IsReseller(r) {
		chrome := buildChrome(r, "")
		allowed = webtemplates.ResellerPages(&chrome)
		// the index has no entry for the reseller's own account page
		data = append(data, json.RawMessage(`{"name":"My account","link":"/account","description":"Change your password","keywords":["password","profile","account"]}`))
	}
	data = slices.DeleteFunc(data, func(e json.RawMessage) bool {
		var entry struct {
			Link string `json:"link"`
		}
		bad := json.Unmarshal(e, &entry) != nil
		if allowed != nil && entry.Link == adminOnlySection {
			return true
		}
		// "/domains#add" is a part of the page /domains
		entry.Link, _, _ = strings.Cut(entry.Link, "#")
		if allowed != nil {
			return bad || !allowed[strings.TrimSuffix(entry.Link, "/")] || webtemplates.SuperAdminOnly(entry.Link)
		}
		return !bad && (entry.Link == resellerOnlyPage || !superAdmin && webtemplates.SuperAdminOnly(entry.Link))
	})
	if len(data) > limitResults {
		data = data[:limitResults]
	}
	writeJSON(w, data)
}

// swapped in tests so opencli never runs
var searchDomainWhoOwnsRun = func(domain string) (string, error) {
	out, err := exec.Command("opencli", "domains-whoowns", domain).Output()
	return string(out), err
}

func renderSearchSystemCustom(w http.ResponseWriter, r *http.Request, message string) {
	webtemplates.Render(w, "system_custom.html", mergeChrome(map[string]interface{}{
		"Message": message,
	}, r, "Error"))
}

// wildcard fallback behind the literal /domains routes, ServeMux prefers the literal ones
func (s *Search) ServeDomainOwner(w http.ResponseWriter, r *http.Request) {
	domainName := r.PathValue("domain_name")
	if idx := strings.Index(domainName, "/"); idx != -1 {
		domainName = domainName[:idx]
	}
	wantJSON := r.URL.Query().Get("output") == "json"

	output, err := searchDomainWhoOwnsRun(domainName)
	if err != nil {
		if wantJSON {
			writeJSONError(w, http.StatusInternalServerError, "Internal Server Error")
		} else {
			renderSearchSystemCustom(w, r, "Internal Server Error")
		}
		return
	}

	if strings.Contains(output, "not found in the database") {
		if wantJSON {
			writeJSONError(w, http.StatusNotFound, "Domain not found")
		} else {
			renderSearchSystemCustom(w, r, "Domain not found")
		}
		return
	}

	parts := strings.Split(output, ":")
	username := strings.TrimSpace(parts[len(parts)-1])

	if wantJSON {
		writeJSON(w, map[string]string{"domain_name": domainName, "username": username})
		return
	}
	http.Redirect(w, r, "/users/"+username+"#nav-user-data", http.StatusSeeOther)
}

// returns [["a.com"], ["b.com"]] while ServeSearchUsers returns a flat list, left as is in case API users rely on it
func (s *Search) ServeSearchWebsites(w http.ResponseWriter, r *http.Request) {
	siteName := r.PathValue("site_name")

	var names []string
	var err error
	if siteName != "" {
		names, err = paneldb.SearchSiteNames(s.MySQL, siteName, actingReseller(r))
	} else {
		names, err = paneldb.ListSiteNames(s.MySQL, actingReseller(r))
	}
	if err != nil {
		writeJSON(w, [][]string{})
		return
	}

	if len(names) > 10 {
		names = names[:10]
	}
	rows := make([][]string, len(names))
	for i, n := range names {
		rows[i] = []string{n}
	}
	writeJSON(w, rows)
}

// ServeSearchDomains handles GET /search/domains/{query}, rows are [domain, account]
func (s *Search) ServeSearchDomains(w http.ResponseWriter, r *http.Request) {
	rows := [][]string{}
	query := strings.ToLower(strings.TrimSpace(r.PathValue("query")))
	// one letter is in every domain
	if len(query) > 1 && s.MySQL != nil {
		found, err := paneldb.SearchDomains(s.MySQL, query, actingReseller(r))
		if err == nil {
			for _, d := range found {
				rows = append(rows, []string{d.Name, d.Owner})
			}
		}
	}
	writeJSON(w, rows)
}

// ServeSearchUsers handles GET /search/users and /search/users/{username}.
func (s *Search) ServeSearchUsers(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	resellerOwner := ""
	if cu := auth.CurrentUser(r); cu != nil && cu.Role == "reseller" {
		resellerOwner = cu.Username
	}

	var names []string
	var err error
	if username != "" {
		names, err = paneldb.SearchUsernames(s.MySQL, username, resellerOwner)
	} else {
		names, err = paneldb.ListUsernames(s.MySQL, resellerOwner)
	}
	if err != nil {
		writeJSON(w, []string{})
		return
	}

	// nil goes out as null and the add domain form on /domains can't filter that
	if names == nil {
		names = []string{}
	}
	if len(names) > 10 {
		names = names[:10]
	}
	writeJSON(w, names)
}
