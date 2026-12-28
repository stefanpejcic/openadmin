package handlers

import (
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/gorilla/csrf"

	"openadmin/internal/activity"
	"openadmin/internal/auth"
	"openadmin/internal/paneldb"
	"openadmin/internal/webtemplates"
)

// everything here is a front for opencli domains-transfer, it decides what moves and puts it back when something fails

var (
	// opencli keeps what a finished transfer left at the old account here, and <domain>.json.running until it is done
	DomainTransferStateDir = "/etc/openpanel/openpanel/domain-transfers"
	// <domain>.out is the output of the last run started here
	DomainTransferLogDir = "/var/log/openpanel/admin/domain-transfers"
)

// all swapped in tests so opencli never runs
var (
	domainTransferCheckRun = func(args ...string) ([]byte, error) {
		name, args := lowPrio(true, "opencli", append([]string{"domains-transfer"}, args...)...)
		return exec.Command(name, args...).Output()
	}
	domainTransferStart = func(logPath string, args ...string) error {
		_, err := startDetached("openpanel-domains-transfer", logPath, append([]string{"opencli", "domains-transfer"}, args...))
		return err
	}
	domainTransferAddUser = func(args ...string) (bool, string) {
		return runOpenCLI("User was not created.", append([]string{"opencli", "user-add"}, args...)...)
	}
	domainTransferRunning = func(domain string) bool {
		return len(listProcesses(func(command string) bool { return isDomainTransfer(command, domain) })) > 0
	}
)

// isDomainTransfer is true for a run that changes something, --check doesn't
func isDomainTransfer(command, domain string) bool {
	if !isOpencliCommand(command) {
		return false
	}
	f := strings.Fields(command)
	for i := 0; i+1 < len(f); i++ {
		if f[i] == "domains-transfer" && f[i+1] == domain {
			return !strings.Contains(command, " --check")
		}
	}
	return false
}

// new accounts are made before opencli domains-transfer starts, so it's kept here until then
var domainTransferNew = struct {
	sync.Mutex
	creating map[string]string // domain -> username
	failed   map[string]string // domain -> error
}{creating: map[string]string{}, failed: map[string]string{}}

type domainTransferState struct {
	Phase     string            `json:"phase"` // copy, pause (the websites are down) or finish
	From      string            `json:"from"`
	To        string            `json:"to"`
	Date      string            `json:"date"`
	Dirs      []string          `json:"dirs"`
	Databases map[string]string `json:"databases"`
}

func readDomainTransferState(file string) *domainTransferState {
	b, err := os.ReadFile(filepath.Join(DomainTransferStateDir, file))
	if err != nil {
		return nil
	}
	var s domainTransferState
	if json.Unmarshal(b, &s) != nil {
		return nil
	}
	return &s
}

// domainTransferStatus is what the page polls
func domainTransferStatus(domain string) map[string]any {
	domainTransferNew.Lock()
	creating, failed := domainTransferNew.creating[domain], domainTransferNew.failed[domain]
	domainTransferNew.Unlock()
	running := domainTransferRunning(domain)
	log, _ := os.ReadFile(filepath.Join(DomainTransferLogDir, domain+".out"))
	res := map[string]any{"running": running || creating != "", "creating": creating, "error": failed, "log": emailAnsiRe.ReplaceAllString(string(log), "")}
	// sentinel sorts these out too, this is for who doesn't want to wait
	res["interrupted"] = ""
	if s := readDomainTransferState(domain + ".json.running"); s != nil && !running && creating == "" {
		res["interrupted"] = "pause"
		if s.Phase == "copy" || s.Phase == "finish" {
			res["interrupted"] = s.Phase
		}
	}
	if s := readDomainTransferState(domain + ".json"); s != nil {
		dbs := make([]string, 0, len(s.Databases))
		for name := range s.Databases {
			dbs = append(dbs, name)
		}
		sort.Strings(dbs)
		res["source"] = map[string]any{"from": s.From, "to": s.To, "date": s.Date, "dirs": append([]string{}, s.Dirs...), "databases": dbs}
	}
	return res
}

func (d *Domains) transferDomain(r *http.Request) (domain, owner string) {
	domain = strings.ToLower(r.PathValue("domain_name"))
	if !isDomain(domain) || d.MySQL == nil {
		return "", ""
	}
	if d.MySQL.QueryRow("SELECT u.username FROM domains d JOIN users u ON u.id = d.user_id WHERE d.domain_url = ?", domain).Scan(&owner) != nil {
		return "", ""
	}
	return domain, owner
}

// ServeTransfer handles GET /domains/transfer/{domain_name}
func (d *Domains) ServeTransfer(w http.ResponseWriter, r *http.Request) {
	domain, owner := d.transferDomain(r)
	if domain == "" {
		if r.URL.Query().Get("output") == "json" {
			writeJSONMessage(w, http.StatusNotFound, "No such domain.")
			return
		}
		_ = auth.AddFlash(w, r, d.Sessions, "No such domain.", "error")
		http.Redirect(w, r, "/domains", http.StatusSeeOther)
		return
	}
	status := domainTransferStatus(domain)
	status["owner"] = owner
	if r.URL.Query().Get("output") == "json" {
		writeJSON(w, status)
		return
	}
	users, _ := paneldb.GetAllUsers(d.MySQL, "")
	var names []string
	for _, u := range users {
		if name, _ := u["username"].(string); name != "" && name != owner && !strings.HasPrefix(name, "SUSPENDED_") {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	plans, _ := paneldb.GetAllPlans(d.MySQL, nil)
	_ = webtemplates.Render(w, "domains_transfer.html", mergeChrome(map[string]interface{}{
		"DomainName": domain,
		"Owner":      owner,
		"Users":      names,
		"Plans":      plans,
		"Status":     status,
		"CSRFToken":  csrf.Token(r),
		"Flashes":    auth.PopFlashes(w, r, d.Sessions),
	}, r, "Transfer domain"))
}

// transferTarget is the domains-transfer argument for who gets the domain, an existing user or a plan for a new one
func (d *Domains) transferTarget(username, plan string) (target, problem string) {
	if username != "" {
		var n int
		if err := d.MySQL.QueryRow("SELECT COUNT(*) FROM users WHERE username = ?", username).Scan(&n); err != nil || n == 0 || strings.HasPrefix(username, "-") {
			return "", "No such user."
		}
		return username, ""
	}
	if plan == "" || badOpencliValue(plan) {
		return "", "Pick a user, or a plan for the new one."
	}
	return "--new-plan=" + plan, ""
}

// ServeTransferCheck handles GET /domains/transfer/{domain_name}/check, everything that would move and what stops it
func (d *Domains) ServeTransferCheck(w http.ResponseWriter, r *http.Request) {
	domain, _ := d.transferDomain(r)
	if domain == "" {
		writeJSONMessage(w, http.StatusNotFound, "No such domain.")
		return
	}
	target, problem := d.transferTarget(r.URL.Query().Get("username"), r.URL.Query().Get("plan"))
	if problem != "" {
		writeJSONMessage(w, http.StatusBadRequest, problem)
		return
	}
	// exit code 1 is also a list with something that stops the transfer
	out, _ := domainTransferCheckRun(domain, target, "--check", "--json")
	if !json.Valid(out) {
		msg := firstLine(strings.TrimSpace(emailAnsiRe.ReplaceAllString(string(out), "")))
		if msg == "" {
			msg = "The check failed, is OpenCLI up to date?"
		}
		writeJSONMessage(w, http.StatusInternalServerError, msg)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(out)
}

// startDomainTransfer runs it in the background, the lock is only against two clicks, opencli has its own
func startDomainTransfer(domain string, args ...string) error {
	if err := os.MkdirAll(DomainTransferLogDir, 0o700); err != nil {
		return err
	}
	logPath := filepath.Join(DomainTransferLogDir, domain+".out")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		return err
	}
	return domainTransferStart(logPath, append([]string{domain}, args...)...)
}

// HandleTransfer handles POST /domains/transfer/{domain_name}
func (d *Domains) HandleTransfer(w http.ResponseWriter, r *http.Request) {
	fail := func(code int, msg string) {
		activity.Fail(r.Context())
		writeJSONMessage(w, code, msg)
	}
	domain, owner := d.transferDomain(r)
	if domain == "" {
		fail(http.StatusNotFound, "No such domain.")
		return
	}
	var newUser []string
	username := r.PostFormValue("username")
	if r.PostFormValue("new") == "1" {
		password, email, plan := r.PostFormValue("password"), r.PostFormValue("email"), r.PostFormValue("plan")
		if email == "" {
			email = username
		}
		if password == "" || plan == "" {
			fail(http.StatusBadRequest, "Password and plan are required.")
			return
		}
		if msg := newAccountError(username, password, email, plan); msg != "" {
			fail(http.StatusBadRequest, msg)
			return
		}
		newUser = append([]string{username, password, email, plan}, d.sameServices(owner)...)
	} else if _, problem := d.transferTarget(username, ""); problem != "" || username == owner {
		fail(http.StatusBadRequest, "Pick another user.")
		return
	}

	domainTransferNew.Lock()
	defer domainTransferNew.Unlock()
	if domainTransferNew.creating[domain] != "" || domainTransferRunning(domain) {
		fail(http.StatusConflict, "This domain is already being transferred.")
		return
	}
	delete(domainTransferNew.failed, domain)
	activity.Describe(r.Context(), "Started transfer of domain \""+domain+"\" from user \""+owner+"\" to \""+username+"\"")
	if newUser == nil {
		if err := startDomainTransfer(domain, username, "-y"); err != nil {
			fail(http.StatusInternalServerError, "Not started: "+err.Error())
			return
		}
		writeJSONMessage(w, http.StatusOK, "Transfer started.")
		return
	}
	_ = os.Remove(filepath.Join(DomainTransferLogDir, domain+".out"))
	domainTransferNew.creating[domain] = username
	addUser := domainTransferAddUser
	go func() {
		ok, out := addUser(newUser...)
		msg := ""
		if !ok {
			msg = "User " + username + " was not created: " + out
		} else if err := startDomainTransfer(domain, username, "-y"); err != nil {
			msg = "User " + username + " was created, but the transfer didn't start: " + err.Error()
		}
		domainTransferNew.Lock()
		defer domainTransferNew.Unlock()
		delete(domainTransferNew.creating, domain)
		if msg != "" {
			domainTransferNew.failed[domain] = msg
		}
	}()
	writeJSONMessage(w, http.StatusOK, "Creating the user, the transfer starts after that.")
}

// sameServices are user-add flags for a new account with the webserver and database type of owner, vhosts and dumps are for those
func (d *Domains) sameServices(owner string) (args []string) {
	env := readEnvFile(paneldb.UserContexts(d.MySQL)[owner])
	if ws := strings.ToLower(env["WEB_SERVER"]); containsWebserver(availableWebservers(DefaultsComposeFilePath), ws) {
		if _, varnish := env["PROXY_HTTP_PORT"]; varnish {
			ws = "varnish+" + ws
		}
		args = append(args, "--webserver="+ws)
	}
	if t := strings.ToLower(env["MYSQL_TYPE"]); t == "mysql" || t == "mariadb" {
		args = append(args, "--sql="+t)
	}
	return args
}

// HandleTransferDeleteSource handles POST /domains/transfer/{domain_name}/delete-source
func (d *Domains) HandleTransferDeleteSource(w http.ResponseWriter, r *http.Request) {
	d.finishTransfer(w, r, "--delete-source", ".json", "-y")
}

// HandleTransferUndo handles POST /domains/transfer/{domain_name}/undo
func (d *Domains) HandleTransferUndo(w http.ResponseWriter, r *http.Request) {
	d.finishTransfer(w, r, "--undo", ".json.running")
}

// HandleTransferFinish handles POST /domains/transfer/{domain_name}/finish
func (d *Domains) HandleTransferFinish(w http.ResponseWriter, r *http.Request) {
	d.finishTransfer(w, r, "--finish", ".json.running")
}

func (d *Domains) finishTransfer(w http.ResponseWriter, r *http.Request, flag, state string, more ...string) {
	domain, _ := d.transferDomain(r)
	if domain == "" || readDomainTransferState(domain+state) == nil {
		activity.Fail(r.Context())
		writeJSONMessage(w, http.StatusNotFound, "Nothing is left from a transfer of this domain.")
		return
	}
	domainTransferNew.Lock()
	defer domainTransferNew.Unlock()
	if domainTransferNew.creating[domain] != "" || domainTransferRunning(domain) {
		activity.Fail(r.Context())
		writeJSONMessage(w, http.StatusConflict, "This domain is already being transferred.")
		return
	}
	if err := startDomainTransfer(domain, append([]string{flag}, more...)...); err != nil {
		activity.Fail(r.Context())
		writeJSONMessage(w, http.StatusInternalServerError, "Not started: "+err.Error())
		return
	}
	writeJSONMessage(w, http.StatusOK, "Started.")
}
