// Incremental backups of accounts: opencli does the work, this checks who may ask for it and shows the result

package handlers

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"openadmin/internal/activity"
	"openadmin/internal/auth"
	"openadmin/internal/cluster"
	"openadmin/internal/webtemplates"
)

// BackupsV2 bundles the /backups/accounts, /backups/settings and /backups/keys handlers
type BackupsV2 struct {
	Sessions *auth.Manager
	MySQL    *sql.DB
	CLI      BackupsCLI // opencli when nil
	Cluster  *cluster.Manager
}

func (b *BackupsV2) cli() BackupsCLI {
	if b.CLI != nil {
		return b.CLI
	}
	return opencliBackups{}
}

// backupsFail answers with opencli's reason, anything else stays in the log
func backupsFail(w http.ResponseWriter, err error) {
	var shown backupsError
	if !errors.As(err, &shown) {
		logError("backups: %v", err)
		writeJSONError(w, http.StatusInternalServerError, "Something went wrong, see the OpenAdmin log.")
		return
	}
	if shown == errNoBackupAccount {
		writeJSONError(w, http.StatusNotFound, string(shown))
		return
	}
	writeJSONError(w, http.StatusBadRequest, backupsSentence(shown))
}

// backupsSentence makes opencli's lower case reason read like the rest of the page
func backupsSentence(e backupsError) string {
	s := strings.TrimSpace(string(e))
	if s == "" {
		return s
	}
	if c := s[len(s)-1]; c != '.' && c != '!' && c != '?' {
		s += "."
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

const errNoBackupAccount = backupsError("Account not found.")

// backupAccounts are all accounts with their owner, as the database has them
type backupAccounts struct {
	reseller string
	owners   map[string]string
}

func (b *BackupsV2) accounts(r *http.Request) (backupAccounts, error) {
	a := backupAccounts{reseller: actingReseller(r), owners: map[string]string{}}
	if b.MySQL == nil {
		return a, backupsError("The accounts could not be read from the database.")
	}
	rows, err := b.MySQL.QueryContext(r.Context(), "SELECT username, owner FROM users")
	if err != nil {
		return a, backupsError("The accounts could not be read from the database.")
	}
	defer rows.Close()
	for rows.Next() {
		var name string
		var owner sql.NullString
		if err := rows.Scan(&name, &owner); err != nil {
			return a, err
		}
		a.owners[name] = owner.String
	}
	return a, rows.Err()
}

var backupSuspendedRe = regexp.MustCompile(`^SUSPENDED_[0-9]{14}_(.+)$`)

// find gives the name as the database has it, only for an account the login may touch
func (a backupAccounts) find(name string) (string, error) {
	mine := func(owner string) bool { return a.reseller == "" || owner == a.reseller }
	if owner, ok := a.owners[name]; ok {
		if mine(owner) {
			return name, nil
		}
		return "", errNoBackupAccount
	}
	// a suspended account is renamed, and someone else's can have the same plain name
	found := ""
	for full, owner := range a.owners {
		if m := backupSuspendedRe.FindStringSubmatch(full); m != nil && m[1] == name {
			if found != "" || !mine(owner) {
				return "", errNoBackupAccount
			}
			found = full
		}
	}
	if found == "" {
		return "", errNoBackupAccount
	}
	return found, nil
}

// account is the {username} of the request after the ownership check
func (b *BackupsV2) account(r *http.Request) (string, error) {
	a, err := b.accounts(r)
	if err != nil {
		return "", err
	}
	return a.find(r.PathValue("username"))
}

// backupTime takes a unix time, an RFC 3339 text, empty or null
type backupTime struct{ time.Time }

func (t *backupTime) UnmarshalJSON(raw []byte) error {
	t.Time = time.Time{}
	if n, err := strconv.ParseInt(string(raw), 10, 64); err == nil {
		if n > 0 {
			t.Time = time.Unix(n, 0)
		}
		return nil
	}
	var s string
	if json.Unmarshal(raw, &s) == nil && s != "" {
		if p, err := time.Parse(time.RFC3339, s); err == nil && p.Year() > 1 {
			t.Time = p
		}
	}
	return nil
}

func (t backupTime) MarshalJSON() ([]byte, error) {
	if t.IsZero() {
		return []byte("null"), nil
	}
	return json.Marshal(t.Time.Format(time.RFC3339))
}

// Label is local time for the page
func (t backupTime) Label() string {
	if t.IsZero() {
		return ""
	}
	return t.Local().Format("02.01.2006 15:04")
}

// backupAccount is one row of backups-accounts
type backupAccount struct {
	Username   string     `json:"username"`
	Context    string     `json:"context"`
	Owner      string     `json:"owner"`
	Source     string     `json:"source"` // admin, reseller or none
	Enabled    bool       `json:"enabled"`
	Paused     bool       `json:"paused"`
	Running    bool       `json:"running"`
	LastRun    backupTime `json:"last_run"`
	LastOK     backupTime `json:"last_ok"`
	LastError  string     `json:"last_error"`
	Snapshots  int        `json:"snapshots"`
	RepoBytes  int64      `json:"repo_bytes"`
	OldBackups bool       `json:"old_backups"`
	State      string     `json:"state"`
	// Moved is an account whose backups another server makes now
	Moved bool `json:"moved"`
	// these are set in a list of several servers
	Server      string `json:"-"`
	ServerName  string `json:"-"`
	ServerColor string `json:"-"`
	Link        string `json:"-"`
	// Progress is there while something runs
	Progress *struct {
		Action  string `json:"action"`
		Step    string `json:"step"`
		Percent int    `json:"percent"`
	} `json:"progress,omitempty"`
}

// backupStates in the order the list sorts them, what needs a look comes first
var backupStates = []struct{ Key, Label string }{
	{"failed", "Failed"}, {"nowhere", "No destination"}, {"running", "Running"}, {"waiting", "No backup yet"}, {"ok", "Backed up"}, {"paused", "Paused"}, {"moved", "On another server"}, {"off", "Off"},
}

func (a backupAccount) state() string {
	switch {
	case a.Running:
		return "running"
	case a.Moved:
		return "moved"
	case !a.Enabled:
		return "off"
	case a.Source == "none" || a.Source == "":
		return "nowhere"
	case a.Paused:
		return "paused"
	case a.LastError != "":
		return "failed"
	case a.LastOK.IsZero():
		return "waiting"
	}
	return "ok"
}

func (a backupAccount) StateLabel() string {
	for _, s := range backupStates {
		if s.Key == a.State {
			return s.Label
		}
	}
	return a.State
}

func (a backupAccount) SourceLabel() string {
	switch a.Source {
	case "admin":
		return "Administrator"
	case "reseller":
		return "Reseller"
	}
	return "None"
}

func (a backupAccount) Size() string {
	if a.Snapshots == 0 && a.RepoBytes == 0 {
		return ""
	}
	return userExportFormatSize(float64(a.RepoBytes))
}

// Skip are the bulk actions that make no sense for the row
func (a backupAccount) Skip() string {
	var skip []string
	add := func(no bool, key string) {
		if no {
			skip = append(skip, key)
		}
	}
	add(a.Enabled || a.Moved, "enable")
	add(!a.Enabled, "disable")
	add(a.Running || a.Moved || a.Source == "none" || backupSuspended(a.Username), "run")
	add(!a.Running, "cancel")
	add(a.Paused || !a.Enabled, "pause")
	add(!a.Paused, "resume")
	return strings.Join(skip, ",")
}

// list reads the accounts from opencli and drops everything the login doesn't own
func (b *BackupsV2) list(r *http.Request) ([]backupAccount, error) {
	known, err := b.accounts(r)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	out, err := b.cli().Output(ctx, requestActor(r), nil, settingsArgs(r, "backups-accounts")...)
	if err != nil {
		return nil, err
	}
	var all []backupAccount
	if err := json.Unmarshal(out, &all); err != nil {
		return nil, fmt.Errorf("backups-accounts: %w", err)
	}
	rows := make([]backupAccount, 0, len(all))
	for _, a := range all {
		name, err := known.find(a.Username)
		if err != nil {
			continue
		}
		a.Username, a.Owner, a.State = name, known.owners[name], a.state()
		rows = append(rows, a)
	}
	return rows, nil
}

func (b *BackupsV2) one(r *http.Request, username string) (backupAccount, error) {
	rows, err := b.list(r)
	if err != nil {
		return backupAccount{}, err
	}
	for _, a := range rows {
		if a.Username == username {
			return a, nil
		}
	}
	return backupAccount{Username: username, Source: "none", State: "off"}, nil
}

func sortBackupAccounts(rows []backupAccount, by, direction string) {
	rank := func(a backupAccount) int {
		return slices.IndexFunc(backupStates, func(s struct{ Key, Label string }) bool { return s.Key == a.State })
	}
	slices.SortStableFunc(rows, func(x, y backupAccount) int {
		name := strings.Compare(strings.ToLower(stripSuspendedPrefix(x.Username)), strings.ToLower(stripSuspendedPrefix(y.Username)))
		c := 0
		switch by {
		case "state":
			c = cmp.Compare(rank(x), rank(y))
		case "last":
			c = x.LastOK.Compare(y.LastOK.Time)
		case "size":
			c = cmp.Compare(x.RepoBytes, y.RepoBytes)
		case "count":
			c = cmp.Compare(x.Snapshots, y.Snapshots)
		case "source":
			c = strings.Compare(x.Source, y.Source)
		case "server":
			c = strings.Compare(x.ServerName, y.ServerName)
		default:
			c = name
		}
		if direction == "desc" {
			c = -c
		}
		return cmp.Or(c, name, strings.Compare(x.ServerName, y.ServerName))
	})
}

// BackupAccountsBulkActions are the buttons under the accounts list
func BackupAccountsBulkActions() []webtemplates.BulkAction {
	return []webtemplates.BulkAction{
		{Key: "enable", Icon: "check-check", Label: "Turn on", Confirm: "Turn on backups for the selected accounts?"},
		{Key: "disable", Icon: "ban", Label: "Turn off", Confirm: "Turn off backups for the selected accounts? Backups they already have are kept."},
		{Key: "run", Icon: "archive", Label: "Back up now", Confirm: "Back up the selected accounts now? They run in the background, one after another.", Background: true},
		{Key: "cancel", Icon: "square", Label: "Cancel", Confirm: "Stop the running backup of the selected accounts?"},
		{Key: "pause", Icon: "pause", Label: "Pause", Confirm: "Pause the schedule of the selected accounts? They are not backed up until you resume them."},
		{Key: "resume", Icon: "play", Label: "Resume", Confirm: "Resume the schedule of the selected accounts?"},
	}
}

// BulkRoutes adds POST /backups/accounts/bulk, each row goes through the same route as its own button
func (b *BackupsV2) BulkRoutes(mux *http.ServeMux, opts auth.Options) {
	mux.HandleFunc("POST /backups/accounts/bulk", auth.RequireLogin(b.Sessions, opts, func(w http.ResponseWriter, r *http.Request) {
		route := func(action, _, item string) (*BulkCall, BulkResult) {
			return BulkDo(BulkCall{Method: http.MethodPost, Path: "/backups/accounts/" + url.PathEscape(item) + "/" + action})
		}
		batch := func(action, _ string, items []string) ([]BulkResult, bool) {
			if action != "run" {
				return nil, false
			}
			return b.runMany(r, items), true
		}
		serveBulkDispatchOrdered(b.Sessions, mux, w, r, BackupAccountsBulkActions(), route, nil, batch, nil)
	}))
}

// runMany backs up the selection one account after another, all at once would bring the server down
func (b *BackupsV2) runMany(r *http.Request, items []string) []BulkResult {
	results := make([]BulkResult, len(items))
	known, err := b.accounts(r)
	var commands [][]string
	for i, item := range items {
		results[i].Item = item
		name := ""
		if err == nil {
			var missing error
			if name, missing = known.find(item); missing != nil {
				results[i].Message = missing.Error()
				continue
			}
			if backupSuspended(name) {
				results[i].Message = string(errBackupSuspended)
				continue
			}
			commands = append(commands, accountArgs(r, "backups-run", name))
			results[i].OK, results[i].Message = true, "Backup started."
			continue
		}
		results[i].Message = "The accounts could not be read from the database."
	}
	if len(commands) > 0 {
		if err := b.cli().Start(requestActor(r), commands...); err != nil {
			for i := range results {
				if results[i].OK {
					results[i].OK, results[i].Message = false, "The backup could not be started."
				}
			}
		}
	}
	return results
}

// HandleMany handles POST /api/backups/accounts, one action for many accounts
func (b *BackupsV2) HandleMany(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Action   string   `json:"action"`
		Accounts []string `json:"accounts"`
	}
	if !apiDecodeJSONBody(r, &body) {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
		return
	}
	if !slices.ContainsFunc(BackupAccountsBulkActions(), func(a webtemplates.BulkAction) bool { return a.Key == body.Action }) {
		writeJSONError(w, http.StatusBadRequest, "Unknown action, use enable, disable, run, cancel, pause or resume.")
		return
	}
	if len(body.Accounts) == 0 || len(body.Accounts) > backupMaxItems {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("Send between 1 and %d accounts.", backupMaxItems))
		return
	}
	activity.Describe(r.Context(), fmt.Sprintf("Backups: %s for %s", body.Action, strings.Join(body.Accounts, ", ")))
	longStream(w, 30*time.Minute)
	var results []BulkResult
	if body.Action == "run" {
		results = b.runMany(r, body.Accounts)
	} else {
		results = b.eachAccount(r, body.Action, body.Accounts)
	}
	writeJSON(w, map[string]any{"success": !slices.ContainsFunc(results, func(x BulkResult) bool { return !x.OK }), "results": results})
}

func (b *BackupsV2) eachAccount(r *http.Request, action string, items []string) []BulkResult {
	known, broken := b.accounts(r)
	results := make([]BulkResult, 0, len(items))
	for _, item := range items {
		res := BulkResult{Item: item, OK: true, Message: backupActions[action].done}
		name, err := known.find(item)
		if broken != nil {
			err = broken
		}
		if err == nil {
			ctx, cancel := context.WithTimeout(r.Context(), 3*time.Minute)
			_, err = b.cli().Output(ctx, requestActor(r), nil, accountArgs(r, "backups-"+action, name)...)
			cancel()
		}
		if err != nil {
			var shown backupsError
			if !errors.As(err, &shown) {
				logError("backups: %v", err)
				shown = "Something went wrong, see the OpenAdmin log"
			}
			res.OK, res.Message = false, backupsSentence(shown)
		}
		results = append(results, res)
	}
	return results
}

// ServeAccounts handles GET /backups/accounts, JSON with ?output=json
func (b *BackupsV2) ServeAccounts(w http.ResponseWriter, r *http.Request) {
	longStream(w, 2*time.Minute)
	q := r.URL.Query()
	fleet := q.Get("output") != "json" && b.fleet(r)
	var rows []backupAccount
	var servers []cluster.BackupsServer
	var err error
	if fleet {
		rows, servers = b.fleetRows(r)
	} else {
		rows, err = b.list(r)
	}
	if q.Get("output") == "json" {
		if err != nil {
			backupsFail(w, err)
			return
		}
		writeJSON(w, rows)
		return
	}
	problem := ""
	if err != nil {
		var shown backupsError
		if problem = "The accounts could not be read, see the OpenAdmin log."; errors.As(err, &shown) {
			problem = backupsSentence(shown)
		} else {
			logError("backups: %v", err)
		}
	}
	count := map[string]int{}
	running := 0
	for _, a := range rows {
		count[a.State]++
		if a.Running {
			running++
		}
	}
	// with several servers what failed comes first
	sortCol, direction := cmp.Or(q.Get("sort"), map[bool]string{true: "state", false: "user"}[fleet]), cmp.Or(q.Get("direction"), "asc")
	sortBackupAccounts(rows, sortCol, direction)
	state, server := q.Get("state"), ""
	if fleet {
		server = q.Get("server")
	}
	total := len(rows)
	rows, pager := pageRowsOf(r, rows, listLimit, func(a backupAccount) string {
		return stripSuspendedPrefix(a.Username) + " " + a.Owner + " " + a.LastError + " " + a.ServerName
	}, func(a backupAccount) bool {
		return (state == "" || a.State == state) && (server == "" || a.Server == server)
	})
	data := mergeChrome(map[string]interface{}{
		"Accounts":      rows,
		"Total":         total,
		"Count":         count,
		"States":        backupStates,
		"State":         state,
		"Running":       running,
		"Problem":       problem,
		"Fleet":         fleet,
		"Servers":       servers,
		"Server":        server,
		"Notices":       backupsNotices(servers, b.recoverAllowed(r)),
		"Recoveries":    fleet && b.recoverAllowed(r) && len(b.Cluster.Recoveries()) > 0,
		"Pager":         pager,
		"Query":         strings.TrimSpace(q.Get("q")),
		"SortCol":       sortCol,
		"SortDirection": direction,
		"BulkActions":   BackupAccountsBulkActions(),
	}, r, "Account backups")
	_ = webtemplates.Render(w, "backupsv2_accounts.html", data)
}

// ServeAccount handles GET /backups/accounts/{username}, JSON with ?output=json
func (b *BackupsV2) ServeAccount(w http.ResponseWriter, r *http.Request) {
	longStream(w, 2*time.Minute)
	asJSON := r.URL.Query().Get("output") == "json"
	username, err := b.account(r)
	var row backupAccount
	if err == nil {
		row, err = b.one(r, username)
	}
	if err != nil && (asJSON || username == "") {
		if asJSON {
			backupsFail(w, err)
			return
		}
		renderErrorPage(w, r, err.Error(), http.StatusNotFound)
		return
	}
	if asJSON {
		writeJSON(w, row)
		return
	}
	problem := ""
	if err != nil {
		row = backupAccount{Username: username, State: "off"}
		problem = "The backups could not be read."
		var shown backupsError
		if errors.As(err, &shown) {
			problem = backupsSentence(shown)
		}
	}
	base, tab := "/backups/accounts/"+url.PathEscape(username), r.URL.Query().Get("tab")
	views := []webtemplates.NavLink{}
	for _, v := range backupViews {
		v.Href, v.Active = base+v.Href, v.Tab() == tab
		views = append(views, v)
	}
	if !slices.ContainsFunc(views, func(v webtemplates.NavLink) bool { return v.Active }) {
		views[0].Active, tab = true, ""
	}
	_ = webtemplates.Render(w, "backupsv2_account.html", mergeChrome(map[string]interface{}{
		"Views":   views,
		"Tab":     cmp.Or(tab, "backups"),
		"Account": row,
		"Name":    stripSuspendedPrefix(username),
		"Problem": problem,
	}, r, "Backups of "+stripSuspendedPrefix(username)))
}

// backupViews are the views in the menu of an account
var backupViews = []webtemplates.NavLink{
	{Label: "Backups", Icon: "M3 10H2V4.00293C2 3.44903 2.45531 3 2.9918 3H21.0082C21.556 3 22 3.43788 22 4.00293V10H21V20.0015C21 20.553 20.5551 21 20.0066 21H3.9934C3.44476 21 3 20.5525 3 20.0015V10ZM19 10H5V19H19V10ZM4 5V8H20V5H4ZM9 12H15V14H9V12Z"},
	{Label: "History", Href: "?tab=history", Icon: "M12 2C17.5228 2 22 6.47715 22 12C22 17.5228 17.5228 22 12 22C6.47715 22 2 17.5228 2 12H4C4 16.4183 7.58172 20 12 20C16.4183 20 20 16.4183 20 12C20 7.58172 16.4183 4 12 4C9.25022 4 6.82447 5.38734 5.38451 7.50024L8 7.5V9.5H2V3.5H4L3.99989 5.99918C5.82434 3.57075 8.72873 2 12 2ZM13 7L12.9998 11.585L16.2426 14.8284L14.8284 16.2426L10.9998 12.413L11 7H13Z"},
	{Label: "Storage", Href: "?tab=storage", Icon: "M5 12.5C5 12.8134 5.46101 13.3584 6.53047 13.8931C7.91405 14.5849 9.87677 15 12 15C14.1232 15 16.0859 14.5849 17.4695 13.8931C18.539 13.3584 19 12.8134 19 12.5V10.3287C17.35 11.3482 14.8273 12 12 12C9.17273 12 6.64996 11.3482 5 10.3287V12.5ZM3 17.5V7.5C3 5.01472 7.02944 3 12 3C16.9706 3 21 5.01472 21 7.5V17.5C21 19.9853 16.9706 22 12 22C7.02944 22 3 19.9853 3 17.5ZM12 10C16 10 19 8.6 19 7.5C19 6.4 16 5 12 5C8 5 5 6.4 5 7.5C5 8.6 8 10 12 10ZM12 20C16 20 19 18.6 19 17.5V15.3287C17.35 16.3482 14.8273 17 12 17C9.17273 17 6.64996 16.3482 5 15.3287V17.5C5 18.6 8 20 12 20Z"},
}

// accountArgs names the account, and the reseller so opencli checks the owner once more
func accountArgs(r *http.Request, command, username string, args ...string) []string {
	full := append([]string{command, "--account=" + username}, args...)
	if reseller := actingReseller(r); reseller != "" {
		full = append(full, "--reseller="+reseller)
	}
	return full
}

const errBackupSuspended = backupsError("This account is suspended, unsuspend it first.")

func backupSuspended(username string) bool { return backupSuspendedRe.MatchString(username) }

// startable finds what would only fail later in the background, where nobody sees the reason
func (b *BackupsV2) startable(r *http.Request, username, command string) error {
	if command == "backups-run" && backupSuspended(username) {
		return errBackupSuspended
	}
	a, err := b.one(r, username)
	switch {
	case err != nil:
		return err
	case a.Running:
		return backupsError("Something is already running for this account, wait until it is done.")
	case command == "backups-run" && a.Source == "none":
		return backupsError("There is no backup destination yet, choose one in the backup settings.")
	}
	return nil
}

type backupAction struct {
	done  string
	start bool // leaves it running
}

// backupActions are the commands that take only the account
var backupActions = map[string]backupAction{
	"enable":  {done: "Backups turned on."},
	"disable": {done: "Backups turned off, older backups are kept."},
	"pause":   {done: "Backups paused."},
	"resume":  {done: "Backups resumed."},
	"cancel":  {done: "The running backup was stopped."},
	"unlock":  {done: "Backup storage unlocked."},
	"run":     {done: "Backup started.", start: true},
	"check":   {done: "Check started, the result shows in the history.", start: true},
	"prune":   {done: "Clean-up started, the result shows in the history.", start: true},
	"reindex": {done: "Reading the list of backups again, this can take a few minutes.", start: true},
}

// HandleAction handles POST /backups/accounts/{username}/{action}
func (b *BackupsV2) HandleAction(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	a, ok := backupActions[action]
	if !ok {
		writeJSONError(w, http.StatusNotFound, "Unknown action.")
		return
	}
	b.run(w, r, a, "backups-"+action)
}

// run checks the account and then runs command for it
func (b *BackupsV2) run(w http.ResponseWriter, r *http.Request, a backupAction, command string, args ...string) {
	username, err := b.account(r)
	if err != nil {
		backupsFail(w, err)
		return
	}
	full := accountArgs(r, command, username, args...)
	if a.start {
		if err = b.startable(r, username, command); err == nil {
			err = b.cli().Start(requestActor(r), full)
		}
	} else {
		longStream(w, 11*time.Minute)
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Minute)
		defer cancel()
		_, err = b.cli().Output(ctx, requestActor(r), nil, full...)
	}
	if err != nil {
		backupsFail(w, err)
		return
	}
	writeJSON(w, map[string]any{"success": true, "message": a.done})
}

var (
	backupSnapshotRe = regexp.MustCompile(`^[0-9a-f]{8,64}$`)
	// true when the kind needs to know what to take out of the backup
	backupKinds = map[string]bool{"files": true, "database": true, "mailbox": true, "dns": true, "vhost": true, "crons": false, "all": false}
)

const backupMaxItems = 1000

// backupPath is a clean absolute path inside a backup, empty when it isn't one
func backupPath(p string) string {
	if !strings.HasPrefix(p, "/") || len(p) > 4096 || strings.ContainsFunc(p, func(c rune) bool { return c == 0 || c == '\n' || c == '\r' }) || path.Clean(p) != p {
		return ""
	}
	return p
}

// backupItemArgs checks what to restore or download and turns it into arguments
func backupItemArgs(snapshot, kind string, items []string) ([]string, error) {
	if !backupSnapshotRe.MatchString(snapshot) {
		return nil, backupsError("Choose a backup.")
	}
	needs, ok := backupKinds[kind]
	if !ok {
		return nil, backupsError("Unknown type, use files, database, mailbox, dns, vhost, crons or all.")
	}
	if needs != (len(items) > 0) {
		if needs {
			return nil, backupsError("Choose at least one item.")
		}
		return nil, backupsError("This type takes no items.")
	}
	if len(items) > backupMaxItems {
		return nil, backupsError(fmt.Sprintf("Choose at most %d items at once.", backupMaxItems))
	}
	args := []string{"--snapshot=" + snapshot, "--type=" + kind}
	for _, it := range items {
		bad := it == "" || len(it) > 255 || strings.ContainsFunc(it, unicode.IsControl) || strings.ContainsAny(it, "/\\")
		if kind == "files" {
			bad = it == "/" || backupPath(it) == ""
		}
		if bad {
			return nil, backupsError("One of the items is not valid.")
		}
		args = append(args, "--item="+it)
	}
	return args, nil
}

// HandleRestore handles POST /backups/accounts/{username}/restore
func (b *BackupsV2) HandleRestore(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Snapshot string   `json:"snapshot"`
		Type     string   `json:"type"`
		Items    []string `json:"items"`
		Mode     string   `json:"mode"`
		Confirm  string   `json:"confirm"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if !apiDecodeJSONBody(r, &body) {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
		return
	}
	args, err := backupItemArgs(body.Snapshot, body.Type, body.Items)
	if err != nil {
		backupsFail(w, err)
		return
	}
	mode := cmp.Or(body.Mode, "overwrite")
	if mode != "overwrite" && mode != "exact" {
		writeJSONError(w, http.StatusBadRequest, "The mode has to be overwrite or exact.")
		return
	}
	// these two can remove what was made after the backup
	if (mode == "exact" || body.Type == "all") && body.Confirm != stripSuspendedPrefix(r.PathValue("username")) {
		writeJSONError(w, http.StatusBadRequest, "Send the username in confirm to restore the whole account or in exact mode.")
		return
	}
	activity.Describe(r.Context(), fmt.Sprintf("Restored %s of '%s' from backup %s (%s)", backupKindLabel(body.Type, body.Items), stripSuspendedPrefix(r.PathValue("username")), body.Snapshot, mode))
	b.run(w, r, backupAction{done: "Restore started, the result shows in the history.", start: true}, "backups-restore", append(args, "--mode="+mode)...)
}

func backupKindLabel(kind string, items []string) string {
	if kind == "all" {
		return "everything"
	}
	label := kind
	for i, it := range items {
		if i == 3 {
			return label + fmt.Sprintf(" and %d more", len(items)-3)
		}
		label += " " + it
	}
	return label
}

// HandleDelete handles POST /backups/accounts/{username}/delete
func (b *BackupsV2) HandleDelete(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Snapshot string `json:"snapshot"`
	}
	if !apiDecodeJSONBody(r, &body) || !backupSnapshotRe.MatchString(body.Snapshot) {
		writeJSONError(w, http.StatusBadRequest, "Choose a backup.")
		return
	}
	activity.Describe(r.Context(), fmt.Sprintf("Deleted backup %s of '%s'", body.Snapshot, stripSuspendedPrefix(r.PathValue("username"))))
	b.run(w, r, backupAction{done: "Backup deleted."}, "backups-delete", "--snapshot="+body.Snapshot)
}

// pass sends the JSON of a read command on as it is
func (b *BackupsV2) pass(w http.ResponseWriter, r *http.Request, empty, command string, args ...string) {
	username, err := b.account(r)
	if err != nil {
		backupsFail(w, err)
		return
	}
	longStream(w, 3*time.Minute)
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	out, err := b.cli().Output(ctx, requestActor(r), nil, append(accountArgs(r, command, username, args...), "--json")...)
	if err != nil {
		backupsFail(w, err)
		return
	}
	if out = bytes.TrimSpace(out); len(out) == 0 || string(out) == "null" {
		out = []byte(empty)
	}
	if !json.Valid(out) {
		backupsFail(w, fmt.Errorf("%s did not answer with JSON", command))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(out)
}

// ServeSnapshots handles GET /backups/accounts/{username}/snapshots
func (b *BackupsV2) ServeSnapshots(w http.ResponseWriter, r *http.Request) {
	b.pass(w, r, "[]", "backups-list")
}

// ServeStats handles GET /backups/accounts/{username}/stats
func (b *BackupsV2) ServeStats(w http.ResponseWriter, r *http.Request) {
	b.pass(w, r, "{}", "backups-stats")
}

// ServeLog handles GET /backups/accounts/{username}/log
func (b *BackupsV2) ServeLog(w http.ResponseWriter, r *http.Request) {
	lines, err := strconv.Atoi(cmp.Or(r.URL.Query().Get("lines"), "50"))
	if err != nil || lines < 1 || lines > 1000 {
		writeJSONError(w, http.StatusBadRequest, "lines has to be between 1 and 1000.")
		return
	}
	b.pass(w, r, "[]", "backups-log", "--lines="+strconv.Itoa(lines))
}

// ServeFiles handles GET /backups/accounts/{username}/files
func (b *BackupsV2) ServeFiles(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	p := backupPath(cmp.Or(q.Get("path"), "/html"))
	if !backupSnapshotRe.MatchString(q.Get("snapshot")) || p == "" {
		writeJSONError(w, http.StatusBadRequest, "Choose a backup and a folder in it.")
		return
	}
	b.pass(w, r, `{"dirs":[],"files":[]}`, "backups-files", "--snapshot="+q.Get("snapshot"), "--path="+p)
}

// ServeDownload handles GET /backups/accounts/{username}/download
func (b *BackupsV2) ServeDownload(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	args, err := backupItemArgs(q.Get("snapshot"), q.Get("type"), q["item"])
	if err == nil && len(q["item"]) > 1 {
		err = backupsError("Download one item at a time.")
	}
	if err == nil && q.Get("type") == "all" {
		err = backupsError("The whole account can't be downloaded at once.")
	}
	username := ""
	if err == nil {
		username, err = b.account(r)
	}
	// a link opens this in the browser, which then shows the reason as a page
	fail := func(err error) {
		if r.Header.Get("Sec-Fetch-Dest") != "document" {
			backupsFail(w, err)
			return
		}
		var shown backupsError
		if !errors.As(err, &shown) {
			logError("backups: %v", err)
			shown = "The download failed, see the OpenAdmin log"
		}
		http.Error(w, backupsSentence(shown), http.StatusBadRequest)
	}
	if err != nil {
		fail(err)
		return
	}
	longStream(w, 6*time.Hour)
	name := stripSuspendedPrefix(username) + "-" + q.Get("type") + "-" + q.Get("snapshot")[:8]
	if it := q.Get("item"); it != "" {
		name = path.Base(it)
		if q.Get("type") == "database" {
			name = it[strings.Index(it, ":")+1:] // mysql:shop is the database shop
		}
	}
	out := &backupDownload{w: w, name: name, kind: q.Get("type")}
	err = b.cli().Stream(r.Context(), requestActor(r), out, append(accountArgs(r, "backups-download", username, args...), "--json")...)
	if err == nil {
		err = out.flush()
	}
	switch {
	case err == nil:
	case out.sent:
		// half a file must not look like a whole one
		panic(http.ErrAbortHandler)
	default:
		fail(err)
	}
}

// backupDownload holds the first bytes back, they say if it's an archive and leave room for an error
type backupDownload struct {
	w          http.ResponseWriter
	name, kind string
	head       []byte
	sent       bool
}

const backupSniff = 4096

func (d *backupDownload) Write(p []byte) (int, error) {
	if d.sent {
		return d.w.Write(p)
	}
	d.head = append(d.head, p...)
	if len(d.head) < backupSniff {
		return len(p), nil
	}
	return len(p), d.flush()
}

func (d *backupDownload) flush() error {
	if d.sent {
		return nil
	}
	d.sent = true
	h := d.w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": backupFileName(d.name, d.kind, d.head)}))
	_, err := d.w.Write(d.head)
	d.head = nil
	return err
}

// backupFileName adds the ending that fits the content, opencli sends a single file as it is and a folder as tar.gz
func backupFileName(name, kind string, head []byte) string {
	lower := strings.ToLower(name)
	if !bytes.HasPrefix(head, []byte{0x1f, 0x8b}) {
		switch {
		case kind == "database" && !strings.HasSuffix(lower, ".sql"):
			return name + ".sql"
		case kind == "dns" || kind == "vhost" || kind == "crons":
			return name + ".txt"
		}
		return name
	}
	tar := false
	if z, err := gzip.NewReader(bytes.NewReader(head)); err == nil {
		block := make([]byte, 262)
		n, _ := io.ReadFull(z, block)
		tar = n == len(block) && string(block[257:]) == "ustar"
	}
	switch {
	case kind == "files" && (strings.HasSuffix(lower, ".gz") || strings.HasSuffix(lower, ".tgz")):
		return name
	case tar:
		return name + ".tar.gz"
	case kind == "database":
		return name + ".sql.gz"
	case kind == "files":
		return name
	}
	return name + ".gz"
}

// HandleKeyExport handles POST /backups/keys/export, every key or the one of ?account=, for administrators only
func (b *BackupsV2) HandleKeyExport(w http.ResponseWriter, r *http.Request) {
	if denyReseller(w, r) {
		return
	}
	var body struct {
		Account string `json:"account"`
	}
	if apiIsJSONContentType(r) {
		raw, _ := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<16))
		if len(bytes.TrimSpace(raw)) > 0 && json.Unmarshal(raw, &body) != nil {
			writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
			return
		}
	} else {
		body.Account = r.PostFormValue("account")
	}
	which, name := "--all", "backup-keys"
	if body.Account != "" {
		known, err := b.accounts(r)
		var username string
		if err == nil {
			username, err = known.find(body.Account)
		}
		if err != nil {
			backupsFail(w, err)
			return
		}
		which, name = "--account="+username, "backup-key-"+stripSuspendedPrefix(username)
	}
	activity.Describe(r.Context(), actJoin("Exported the backup", map[bool]string{true: "keys of all accounts", false: "key of"}[body.Account == ""], quoted(body.Account)))
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	longStream(w, 2*time.Minute)
	out, err := b.cli().Output(ctx, requestActor(r), nil, "backups-key", which)
	if err != nil {
		backupsFail(w, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": name + "-" + time.Now().Format("2006-01-02") + ".json"}))
	_, _ = w.Write(out)
}
