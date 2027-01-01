package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"openadmin/internal/activity"
	"openadmin/internal/admindb"
	"openadmin/internal/auth"
	"openadmin/internal/config"
	"openadmin/internal/safefile"
	"openadmin/internal/webtemplates"
)

// Setup bundles the /onboarding handlers, the full screen setup an administrator gets until it's finished or closed
type Setup struct {
	MySQL    *sql.DB
	DB       *admindb.DB
	Sessions *auth.Manager
	PublicIP string
	// UseTLS is false while OpenAdmin still runs on plain HTTP
	UseTLS bool
	// Restart loads OpenAdmin again with the new domain, nil uses restartAdmin
	Restart func()
}

// SetupStatePath keeps the step, what was done and what was picked, so the setup continues from any browser
var SetupStatePath = "/etc/openpanel/openadmin/config/setup.json"

// setupSteps in the order they're shown, finish is the last page and is never done or skipped
var setupSteps = []string{"license", "server", "services", "security", "notifications", "defaults", "look", "languages", "backups", "accounts", "finish"}

var setupStepNames = []string{"License", "Server", "Services", "Security", "Notifications", "Defaults", "Look", "Languages", "Backups", "Accounts", "Finish"}

// setupFields are the only values that are saved, passwords and keys are not on the list on purpose
var setupFields = map[string][]string{
	"license":       {"edition"},
	"server":        {"domain", "cluster"},
	"services":      {"dns", "mail", "ftp", "gavran"},
	"security":      {"firewall", "crowdsec", "ssh", "ssh_key", "scanner", "realtime", "twofa", "passkey", "fixes", "features"},
	"notifications": {"email", "via", "host", "port", "username", "resources", "logins", "attacks", "version", "backups", "mail", "changes", "webhook"},
	"defaults":      {"webserver", "database", "php", "wizard"},
	"look":          {"brand", "name", "logo", "logo_dark", "favicon", "dark", "theme", "own_theme"},
	"languages":     {"installed", "default"},
	"backups":       {"mode", "to", "often", "keep", "host", "port", "user", "folder", "endpoint", "bucket", "access_key", "url", "account", "container"},
	"accounts":      {"mode", "username", "email", "plan", "panel", "file", "new_username", "billing"},
	"finish":        {"share"},
}

const setupValueMax = 8 << 10

type setupState struct {
	Step string `json:"step"`
	// "done" or "skip" by step
	Done map[string]string `json:"done"`
	// steps with something typed after they were last saved
	Draft  map[string]bool              `json:"draft,omitempty"`
	Values map[string]map[string]string `json:"values"`
	// the domain that was set up here and how far it got
	Domain setupDomain `json:"domain"`
	// log file of the import that was started here
	ImportLog  string `json:"import_log,omitempty"`
	ImportFile string `json:"import_file,omitempty"`
	// the account that was created here, with a login link on the last page
	Account string `json:"account,omitempty"`
	Billing string `json:"billing,omitempty"`
	// Celebrated is set after the first finish so the confetti shows only once
	Celebrated bool `json:"celebrated,omitempty"`
}

var setupMu sync.Mutex

func readSetupState() setupState {
	st := setupState{}
	if raw, err := os.ReadFile(SetupStatePath); err == nil {
		// a broken file only means the setup starts over
		_ = json.Unmarshal(raw, &st)
	}
	if st.Done == nil {
		st.Done = map[string]string{}
	}
	if st.Draft == nil {
		st.Draft = map[string]bool{}
	}
	if st.Values == nil {
		st.Values = map[string]map[string]string{}
	}
	if !slices.Contains(setupSteps, st.Step) {
		st.Step = ""
	}
	return st
}

// updateSetupState changes the saved state under the lock and returns it
func updateSetupState(change func(*setupState)) (setupState, error) {
	setupMu.Lock()
	defer setupMu.Unlock()
	st := readSetupState()
	change(&st)
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return st, err
	}
	if err := os.MkdirAll(filepath.Dir(SetupStatePath), 0755); err != nil {
		return st, err
	}
	return st, safefile.Write(SetupStatePath, raw, 0600)
}

func loadSetupState() setupState {
	setupMu.Lock()
	defer setupMu.Unlock()
	return readSetupState()
}

// setupFirst is the step the setup opens on, with a license there is nothing to pick on the first one
func setupFirst() string {
	if licenseType() == "Enterprise" {
		return "server"
	}
	return "license"
}

// setupProgress is how many steps are done out of all of them, the license counts as done on Enterprise
func setupProgress(st setupState) (done, all int) {
	for _, s := range setupSteps[:len(setupSteps)-1] {
		all++
		if st.Done[s] == "done" || (s == "license" && licenseType() == "Enterprise") {
			done++
		}
	}
	return done, all
}

// setupResume is the card on the dashboard while some steps are left
type setupResume struct{ Done, All, Percent int }

// setupResumeCard is nil when everything is done, the card was closed or the setup was never opened
func setupResumeCard() *setupResume {
	if _, err := os.Stat(SetupStatePath); err != nil || fileExists(SetupResumeHiddenPath) {
		return nil
	}
	done, all := setupProgress(loadSetupState())
	if done == all {
		return nil
	}
	return &setupResume{Done: done, All: all, Percent: done * 100 / all}
}

// SetupResumeHiddenPath exists once an administrator closed the card on the dashboard
var SetupResumeHiddenPath = "/etc/openpanel/openadmin/config/setup_card.dismissed"

// setupJob is one thing that runs while the admin is on another step
type setupJob struct {
	// a newer job with the same name leaves the result of this one out
	n     int
	State string `json:"state"` // run, ok or bad
	Text  string `json:"text,omitempty"`
}

var setupJobs = struct {
	sync.Mutex
	list  map[string]setupJob
	locks map[string]*sync.Mutex
	wg    sync.WaitGroup
}{list: map[string]setupJob{}, locks: map[string]*sync.Mutex{}}

// startSetupJob runs f in the background, a second one with the same name waits for the first so the last choice wins
func startSetupJob(name string, f func() (string, error)) {
	setupJobs.Lock()
	lock := setupJobs.locks[name]
	if lock == nil {
		lock = &sync.Mutex{}
		setupJobs.locks[name] = lock
	}
	n := setupJobs.list[name].n + 1
	setupJobs.list[name] = setupJob{n: n, State: "run"}
	setupJobs.Unlock()
	setupJobs.wg.Go(func() {
		lock.Lock()
		defer lock.Unlock()
		text, err := f()
		job := setupJob{n: n, State: "ok", Text: text}
		if err != nil {
			log.Printf("setup: %s: %v", name, err)
			job = setupJob{n: n, State: "bad", Text: err.Error()}
		}
		setupJobs.Lock()
		if setupJobs.list[name].n == n {
			setupJobs.list[name] = job
		}
		setupJobs.Unlock()
	})
}

func setupJobList() map[string]setupJob {
	setupJobs.Lock()
	defer setupJobs.Unlock()
	out := make(map[string]setupJob, len(setupJobs.list))
	for k, v := range setupJobs.list {
		if v.State != "" {
			out[k] = v
		}
	}
	return out
}

// waitSetupJobs gives running jobs a moment before OpenAdmin loads again, they'd stop with this process
func waitSetupJobs(limit time.Duration) {
	for end := time.Now().Add(limit); time.Now().Before(end); time.Sleep(500 * time.Millisecond) {
		busy := false
		for _, j := range setupJobList() {
			busy = busy || j.State == "run"
		}
		if !busy {
			return
		}
	}
}

// setupError is shown next to the field it belongs to
type setupError struct{ Field, Msg string }

func (e *setupError) Error() string { return e.Msg }

func setupBad(field, msg string) error { return &setupError{field, msg} }

// setupStepJobs are the background jobs of each step, their choice isn't visible on the server until they end
var setupStepJobs = map[string][]string{
	"services": {"dns", "mail", "ftp", "gavran"}, "security": {"firewall", "crowdsec", "scanner"}, "look": {"theme"}, "languages": {"languages"},
}

// setupForm is what the fields start with: what the server uses now, or what was picked here when it's not applied yet
func setupForm(st setupState, now map[string]map[string]string, jobs map[string]setupJob) map[string]map[string]string {
	form := map[string]map[string]string{}
	for _, step := range setupSteps {
		vals := map[string]string{}
		for k, v := range st.Values[step] {
			vals[k] = v
		}
		pending := st.Draft[step] || st.Done[step] != "done"
		for _, j := range setupStepJobs[step] {
			pending = pending || jobs[j].State == "run" || jobs[j].State == "bad"
		}
		for k, v := range now[step] {
			// a setting that was changed on its own page after the setup is never put back by going through it again
			if _, picked := vals[k]; !picked || !pending {
				vals[k] = v
			}
		}
		form[step] = vals
	}
	return form
}

type setupPageData struct {
	webtemplates.Chrome
	// Steps are the names in the menu
	Steps   []string
	Themes  []setupTheme
	Billing []string
	// everything the page's script needs, as one JSON object
	Data interface{}
}

// HasAccounts is false too when the database doesn't answer
func (s *Setup) HasAccounts() bool {
	if s.MySQL == nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	var n int
	return s.MySQL.QueryRowContext(ctx, "SELECT COUNT(*) FROM users").Scan(&n) == nil && n > 0
}

// setupReady tells if a step was set up before, here or on its own page. What a new server starts with doesn't count.
func (s *Setup) setupReady(step string, now map[string]string) bool {
	switch step {
	case "server":
		return now["domain"] != ""
	case "services":
		return now["mail"]+now["ftp"] != ""
	case "security":
		return now["crowdsec"]+now["ssh"]+now["scanner"]+now["twofa"] != ""
	case "notifications":
		return now["email"]+now["webhook"] != ""
	case "defaults":
		return now["webserver"] != "" && now["webserver"] != "apache" || now["database"] != "" && now["database"] != "mariadb"
	case "look":
		return now["brand"] == "1" || now["theme"] != "default" && now["theme"] != builtinPanelTheme.Folder
	case "languages":
		return strings.Contains(now["installed"], ",")
	case "backups":
		return now["mode"] != ""
	case "accounts":
		return s.HasAccounts()
	}
	return false
}

// markReady ticks the steps that are set up already and starts at the first one that isn't
func (s *Setup) markReady(st setupState, now map[string]map[string]string) setupState {
	var ready []string
	for _, step := range setupSteps {
		if st.Done[step] != "done" && !st.Draft[step] && s.setupReady(step, now[step]) {
			ready = append(ready, step)
		}
	}
	mark := func(st *setupState) {
		for _, step := range ready {
			st.Done[step] = "done"
		}
	}
	if len(ready) > 0 {
		if saved, err := updateSetupState(mark); err == nil {
			st = saved
		} else {
			mark(&st)
		}
	}
	if st.Step == "" {
		st.Step = "finish"
		for _, step := range setupSteps[slices.Index(setupSteps, setupFirst()):] {
			if st.Done[step] != "done" {
				st.Step = step
				break
			}
		}
	}
	return st
}

// ServePage handles GET /onboarding, resellers go straight to /dashboard
func (s *Setup) ServePage(w http.ResponseWriter, r *http.Request) {
	user := auth.CurrentUser(r)
	if user == nil || user.Role == "reseller" {
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}
	now := s.snapshot(user)
	st := s.markReady(loadSetupState(), now)
	_ = webtemplates.Render(w, "onboarding.html", setupPageData{
		Chrome:  buildChrome(r, "Setup"),
		Steps:   setupStepNames,
		Themes:  setupThemes,
		Billing: []string{"WHMCS", "FOSSBilling", "Blesta", "Clientexec", "WISECP", "Other, over the API"},
		Data: map[string]interface{}{
			"state":   st,
			"now":     now,
			"form":    setupForm(st, now, setupJobList()),
			"status":  s.status(st, user),
			"next":    safeNextPath(r.URL.Query().Get("next")),
			"options": s.options(),
		},
	})
}

// ServeStatus handles GET /onboarding/status, polled while something runs in the background
func (s *Setup) ServeStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.status(loadSetupState(), auth.CurrentUser(r)))
}

type setupSaveRequest struct {
	// Left is the step the admin walked away from in the menu, without Continue
	Left   string            `json:"left"`
	Step   string            `json:"step"`
	Action string            `json:"action"` // done, skip, draft or go, which only opens another step
	Next   string            `json:"next"`
	Values map[string]string `json:"values"`
}

// setupAlready tells if a service or a protection runs on this server, automatic updates are on from the start and don't count
func setupAlready(now map[string]string) bool {
	for _, k := range []string{"dns", "mail", "ftp", "gavran", "firewall", "crowdsec", "ssh", "scanner", "twofa"} {
		if now[k] != "" {
			return true
		}
	}
	return false
}

// ServeSave handles POST /onboarding/save: checks and applies one step in one call, slow parts go on in the background
func (s *Setup) ServeSave(w http.ResponseWriter, r *http.Request) {
	var req setupSaveRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "The request could not be read.")
		return
	}
	fields, ok := setupFields[req.Step]
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "Unknown step.")
		return
	}
	for k, v := range req.Values {
		if len(v) > setupValueMax {
			writeJSONError(w, http.StatusBadRequest, "The value of "+k+" is too long.")
			return
		}
	}
	mark := ""
	if req.Action == "done" {
		activity.Describe(r.Context(), "Saved the "+setupStepNames[slices.Index(setupSteps, req.Step)]+" step of the server setup")
	} else {
		activity.Describe(r.Context(), activityNothing)
	}
	switch req.Action {
	case "draft", "go":
	case "skip":
		mark = "skip"
	case "done":
		mark = "done"
		failed := setupFailedJobs(req.Step)
		complete, err := s.apply(r, req.Step, req.Values)
		if err == nil {
			// what failed before and wasn't started again isn't wanted anymore
			setupForgetJobs(failed)
		}
		if err != nil {
			field := ""
			var se *setupError
			if errors.As(err, &se) {
				field = se.Field
			}
			writeJSONStatus(w, http.StatusBadRequest, map[string]string{"error": err.Error(), "field": field})
			return
		}
		if req.Step == "finish" {
			mark = ""
		} else if !complete {
			mark = "skip"
		}
	default:
		writeJSONError(w, http.StatusBadRequest, "Unknown action.")
		return
	}

	// a step where something already works needs nothing more, unless there are choices that weren't saved
	left := req.Left
	if req.Action == "skip" {
		left = req.Step
	}
	already := (left == "services" || left == "security") && setupAlready(s.snapshot(auth.CurrentUser(r))[left])

	st, err := updateSetupState(func(st *setupState) {
		if req.Values != nil {
			keep := map[string]string{}
			for _, f := range fields {
				if v, ok := req.Values[f]; ok {
					keep[f] = v
				}
			}
			st.Values[req.Step] = keep
		}
		switch req.Action {
		case "draft":
			st.Draft[req.Step] = true
		case "done":
			delete(st.Draft, req.Step)
		}
		// a step that was done stays done when it's only skipped over later
		if mark != "" && (mark != "skip" || req.Action == "done" || st.Done[req.Step] != "done") {
			st.Done[req.Step] = mark
		}
		if already && !st.Draft[left] {
			st.Done[left] = "done"
		}
		if slices.Contains(setupSteps, req.Next) {
			st.Step = req.Next
		} else if req.Action == "draft" {
			st.Step = req.Step
		}
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Your choices could not be saved: "+err.Error())
		return
	}
	writeJSON(w, s.status(st, auth.CurrentUser(r)))
}

// ServeClose handles POST /onboarding/close, the login page stops opening the setup and the dashboard offers the rest
func (s *Setup) ServeClose(w http.ResponseWriter, _ *http.Request) {
	if err := dismissQuickStart(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "The setup could not be closed.")
		return
	}
	// with a saved state the dashboard offers to go on, also when nothing was picked yet
	_, _ = updateSetupState(func(*setupState) {})
	writeJSON(w, map[string]bool{"ok": true})
}

// ServeHideCard handles POST /onboarding/hide, it removes the card from the dashboard
func (s *Setup) ServeHideCard(w http.ResponseWriter, _ *http.Request) {
	if err := os.WriteFile(SetupResumeHiddenPath, nil, 0644); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "The card could not be closed.")
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// setupStepJobNames are the background jobs a step can start
var setupStepJobNames = map[string][]string{"services": {"dns", "mail", "ftp", "gavran"}, "security": {"firewall", "crowdsec", "scanner"}, "look": {"theme"}, "languages": {"languages"}, "accounts": {"account"}}

func setupFailedJobs(step string) map[string]setupJob {
	setupJobs.Lock()
	defer setupJobs.Unlock()
	out := map[string]setupJob{}
	for _, name := range setupStepJobNames[step] {
		if j := setupJobs.list[name]; j.State == "bad" {
			out[name] = j
		}
	}
	return out
}

func setupForgetJobs(old map[string]setupJob) {
	setupJobs.Lock()
	defer setupJobs.Unlock()
	for name, j := range old {
		if setupJobs.list[name] == j {
			setupJobs.list[name] = setupJob{n: j.n}
		}
	}
}

// SetupHasAccounts tells if the server already has an account, set at startup
var SetupHasAccounts = func() bool { return false }

// setupNeeded opens the setup after a login on a new server. One that was set up from the terminal, with a domain, an address for alerts and an account, goes to the dashboard.
func setupNeeded() bool {
	if quickStartDismissed() {
		return false
	}
	if config.Load(config.OpenpanelConfigPath).Get("DEFAULT", "email", "") == "" || !SetupHasAccounts() {
		return true
	}
	d := generalAdminDomain()
	return !isDomain(d) || d == "example.net"
}

func dismissQuickStart() error {
	if fileExists(ChromeQuickStartSkipFilePath) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(ChromeQuickStartSkipFilePath), 0755); err != nil {
		return err
	}
	return os.WriteFile(ChromeQuickStartSkipFilePath, nil, 0644)
}

// setupOn reads a checkbox
func setupOn(v map[string]string, key string) bool { return v[key] == "1" }

func setupFlag(on bool) string {
	if on {
		return "1"
	}
	return ""
}

func setupList(v string) []string {
	var out []string
	for _, x := range strings.Split(v, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// setIniValues changes keys in place and adds the missing ones to their section, comments and the order stay, nothing is written when nothing changes
func setIniValues(path string, want map[string]map[string]string) (bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return false, err
	}
	for _, keys := range want {
		for k, v := range keys {
			if strings.ContainsAny(v, "\r\n") {
				return false, errors.New(k + " can't have a line break")
			}
		}
	}
	seen := map[string]bool{}
	section, lines := "", strings.Split(string(raw), "\n")
	last := map[string]int{}
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "[") && strings.HasSuffix(t, "]") {
			section = strings.Trim(t, "[]")
			last[section] = i
			continue
		}
		if t == "" {
			continue
		}
		last[section] = i
		key, _, ok := strings.Cut(t, "=")
		key = strings.TrimSpace(key)
		if !ok || strings.HasPrefix(t, "#") {
			continue
		}
		if v, ok := want[section][key]; ok {
			lines[i] = key + "=" + v
			seen[section+"."+key] = true
		}
	}
	// from the bottom up so the line numbers above stay right
	type add struct {
		at   int
		text []string
	}
	var adds []add
	var tail []string
	for sec, keys := range want {
		var missing []string
		for k, v := range keys {
			if !seen[sec+"."+k] {
				missing = append(missing, k+"="+v)
			}
		}
		if len(missing) == 0 {
			continue
		}
		slices.Sort(missing)
		if at, ok := last[sec]; ok {
			adds = append(adds, add{at, missing})
		} else {
			tail = append(tail, append([]string{"[" + sec + "]"}, missing...)...)
		}
	}
	slices.SortFunc(adds, func(a, b add) int { return b.at - a.at })
	for _, a := range adds {
		lines = slices.Insert(lines, a.at+1, a.text...)
	}
	out := strings.Join(lines, "\n")
	if len(tail) > 0 {
		out = strings.TrimRight(out, "\n") + "\n\n" + strings.Join(tail, "\n") + "\n"
	}
	if out == string(raw) {
		return false, nil
	}
	return true, safefile.Write(path, []byte(out), 0644)
}
