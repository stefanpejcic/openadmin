package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/webtemplates"
)

const trackModuleName = "email_track"

var (
	trackUserRe   = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
	trackStatuses = []string{"delivered", "queued", "failed", "rejected", "blocked"}
)

// a var so tests can skip opencli
var trackRun = func(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "opencli", args...).Output()
}

// trackArgs turns the query string into opencli options, ok is false when the reseller has nobody to show or asks for someone else's user
func trackArgs(scope *resellerScope, q url.Values) (args []string, page, perPage int, ok bool) {
	args = []string{"email-track", "list", "--json"}
	users := []string{}
	for _, u := range scope.Users() {
		if u = stripSuspendedPrefix(u); trackUserRe.MatchString(u) {
			users = append(users, u)
		}
	}
	sort.Strings(users)
	user := q.Get("user")
	switch {
	case user != "":
		if !trackUserRe.MatchString(user) || scope.IsReseller() && !slices.Contains(users, user) {
			return nil, 1, 50, false
		}
		args = append(args, "--user="+user)
	case !scope.IsReseller():
		args = append(args, "--all")
	case len(users) == 0:
		return nil, 1, 50, false
	default:
		args = append(args, "--user="+strings.Join(users, ","))
	}
	if s := strings.TrimSpace(strings.ReplaceAll(q.Get("search"), "\x00", "")); s != "" {
		if len(s) > 200 {
			s = strings.ToValidUTF8(s[:200], "")
		}
		args = append(args, "--search="+s)
	}
	if d := q.Get("direction"); d == "in" || d == "out" {
		args = append(args, "--direction="+d)
	}
	if s := q.Get("status"); slices.Contains(trackStatuses, s) {
		args = append(args, "--status="+s)
	}
	if n, err := strconv.ParseInt(q.Get("from"), 10, 64); err == nil && n > 0 {
		args = append(args, "--from="+strconv.FormatInt(n, 10))
	}
	num := func(k string, def, hi int) int {
		n, err := strconv.Atoi(q.Get(k))
		if err != nil {
			return def
		}
		return max(1, min(n, hi))
	}
	perPage = num("per_page", 50, 500)
	page = num("page", 1, trackLastPage(perPage))
	return append(args, "--limit="+strconv.Itoa(perPage), "--offset="+strconv.Itoa((page-1)*perPage)), page, perPage, true
}

// opencli doesn't go further than 50000 emails back, filters do
func trackLastPage(perPage int) int { return 50000 / perPage }

type trackPageData struct {
	webtemplates.Chrome
	CSRFToken string
	Flashes   []auth.Flash
	Enabled   bool
	Users     []string
}

// ServeTrack handles GET /emails/track, a reseller only gets the emails of their own users
func (e *Emails) ServeTrack(w http.ResponseWriter, r *http.Request) {
	scope := scopeFor(r, e.MySQL)
	if r.URL.Query().Get("output") == "json" {
		e.serveTrackRows(w, r, scope)
		return
	}
	webtemplates.Render(w, "emails_track.html", trackPageData{
		Chrome:    buildChrome(r, "Track delivery"),
		CSRFToken: csrf.Token(r),
		Flashes:   auth.PopFlashes(w, r, e.Sessions),
		Enabled:   slices.Contains(modulesEnabledList(ModulesConfigFilePath), trackModuleName),
		Users:     e.trackUsers(scope),
	})
}

func (e *Emails) trackUsers(scope *resellerScope) []string {
	names := scope.Users()
	if !scope.IsReseller() && e.MySQL != nil {
		if rows, err := e.MySQL.Query(`SELECT username FROM users`); err == nil {
			defer rows.Close()
			for rows.Next() {
				var u string
				if rows.Scan(&u) == nil {
					names = append(names, u)
				}
			}
		}
	}
	out := []string{}
	for _, u := range names {
		out = append(out, stripSuspendedPrefix(u))
	}
	sort.Strings(out)
	return out
}

func (e *Emails) serveTrackRows(w http.ResponseWriter, r *http.Request, scope *resellerScope) {
	args, page, perPage, ok := trackArgs(scope, r.URL.Query())
	list := struct {
		Days   int               `json:"days"`
		Total  int               `json:"total"`
		Counts map[string]int    `json:"counts"`
		Rows   []json.RawMessage `json:"rows"`
	}{}
	if ok {
		out, err := trackRun(r.Context(), args...)
		if err == nil {
			err = json.Unmarshal(out, &list)
		}
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "Could not read the email history.")
			return
		}
	}
	if list.Rows == nil {
		list.Rows = []json.RawMessage{}
	}
	if list.Counts == nil {
		list.Counts = map[string]int{}
	}
	writeJSON(w, map[string]interface{}{
		"days": list.Days, "total": list.Total, "counts": list.Counts, "emails": list.Rows,
		"page": page, "per_page": perPage, "pages": max(1, min((list.Total+perPage-1)/perPage, trackLastPage(perPage))),
	})
}

// ServeTrackDays handles POST /emails/track/days, how long emails are kept on the whole server
func (e *Emails) ServeTrackDays(w http.ResponseWriter, r *http.Request) {
	days, err := strconv.Atoi(r.FormValue("days"))
	if err != nil || days < 1 || days > 365 {
		auth.AddFlash(w, r, e.Sessions, "Enter a number of days from 1 to 365.", "error")
	} else if _, err := trackRun(r.Context(), "config", "update", "email_track_days", strconv.Itoa(days)); err != nil {
		auth.AddFlash(w, r, e.Sessions, "Could not save the number of days, check that email_track_days is in openpanel.config.", "error")
	} else {
		auth.AddFlash(w, r, e.Sessions, "Email logs are now kept for "+strconv.Itoa(days)+" days.", "success")
	}
	http.Redirect(w, r, "/emails/track", http.StatusSeeOther)
}
