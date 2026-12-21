package handlers

import (
	"net/http"
	"sort"
	"strings"
)

// emailSearchLimit matches the users and websites parts of the search box
const emailSearchLimit = 10

// ServeSearchEmails handles GET /search/emails/{query}, rows are [address, owner] read from the account file so the container is never asked
func (e *Emails) ServeSearchEmails(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(strings.TrimSpace(r.PathValue("query")))
	rows := [][]string{}
	if q == "" {
		writeJSON(w, rows)
		return
	}
	var matches []string
	for _, a := range emailAccountsFromFile() {
		if strings.Contains(strings.ToLower(a.Email), q) {
			matches = append(matches, a.Email)
		}
	}
	if len(matches) == 0 {
		writeJSON(w, rows)
		return
	}
	scope := scopeFor(r, e.MySQL)
	matches = filterRows(scope, matches, scope.AllowsEmail)
	sort.Strings(matches)
	if len(matches) > emailSearchLimit {
		matches = matches[:emailSearchLimit]
	}
	owners := emailDomainOwners(e.MySQL)
	for _, m := range matches {
		rows = append(rows, []string{m, owners[emailDomainOf(m)]})
	}
	writeJSON(w, rows)
}
