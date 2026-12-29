package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"openadmin/internal/webtemplates"
)

// a mailbox has to belong to the user its domain is on, otherwise mail to it is delayed and then returned

// emailWrongOwner is one mailbox opencli email-quotas --check found with a wrong owner
type emailWrongOwner struct {
	Email  string `json:"email"`
	Reason string `json:"reason"`
}

const (
	// the check reads every mailbox on disk, once a day is enough
	emailPermsTTL = 24 * time.Hour
	// new accounts, like after a transfer, are looked at sooner
	emailPermsMinAge = 10 * time.Minute
	// a single account answers right away when it's done by then
	emailPermsWait = 20 * time.Second
)

// both swapped in tests so opencli never runs
var (
	emailPermsCheckRun = func() ([]byte, error) {
		name, args := lowPrio(true, "opencli", "email-quotas", "--check", "--json")
		return exec.Command(name, args...).Output()
	}
	emailPermsFixRun = func(emails []string) (string, error) {
		name, args := lowPrio(len(emails) > 1, "opencli", append([]string{"email-quotas"}, emails...)...)
		out, err := exec.Command(name, args...).CombinedOutput()
		return string(out), err
	}
)

var emailPerms struct {
	sync.Mutex
	wrong     []emailWrongOwner
	checkedAt time.Time
	key       string
	checking  bool
	fixing    int
	lastError string
	// why the last check didn't work, wrong is then from the one before it
	checkError string
}

func resetEmailPerms() {
	emailPerms.Lock()
	defer emailPerms.Unlock()
	emailPerms.wrong, emailPerms.checkedAt, emailPerms.key = nil, time.Time{}, ""
	emailPerms.checking, emailPerms.fixing, emailPerms.lastError, emailPerms.checkError = false, 0, "", ""
}

func emailPermsKey() string {
	info, err := os.Stat(EmailsAccountsFile)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d:%d", info.ModTime().UnixNano(), info.Size())
}

// startEmailPermsCheck looks for wrong owners in the background when the last result is old, the caller never waits for it
func startEmailPermsCheck() {
	key := emailPermsKey()
	emailPerms.Lock()
	defer emailPerms.Unlock()
	age := time.Since(emailPerms.checkedAt)
	if key == "" || emailPerms.checking || emailPerms.fixing > 0 || age < emailPermsMinAge || (age < emailPermsTTL && key == emailPerms.key) {
		return
	}
	emailPerms.checking = true
	run := emailPermsCheckRun
	go func() {
		// exit code 1 only means it found some
		out, runErr := run()
		var res struct {
			Wrong []emailWrongOwner `json:"wrong"`
		}
		err := json.Unmarshal(out, &res)
		emailPerms.Lock()
		defer emailPerms.Unlock()
		emailPerms.checking, emailPerms.checkedAt = false, time.Now()
		if err != nil {
			// without a key it's tried again after emailPermsMinAge, not tomorrow
			emailPerms.key, emailPerms.checkError = "", emailPermsCheckError(runErr)
			log.Printf("email-quotas --check: %s", emailPerms.checkError)
			return
		}
		emailPerms.wrong, emailPerms.key, emailPerms.checkError = res.Wrong, key, ""
		if len(res.Wrong) == 0 {
			// what a fix couldn't do is right by now
			emailPerms.lastError = ""
		}
	}()
}

// emailPermsCheckError is what a check that didn't print its result wrote to stderr
func emailPermsCheckError(err error) string {
	var exit *exec.ExitError
	if errors.As(err, &exit) {
		if msg := strings.TrimSpace(string(exit.Stderr)); msg != "" {
			return emailPermsError(msg)
		}
	}
	if err != nil {
		return "opencli email-quotas: " + err.Error()
	}
	return "unexpected answer from opencli email-quotas"
}

// emailPermsError is the last error line of email-quotas without its timestamp
func emailPermsError(out string) string {
	lines := strings.Split(strings.TrimSpace(out), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if _, msg, ok := strings.Cut(lines[i], "Error: "); ok {
			return msg
		}
	}
	return lines[len(lines)-1]
}

// startEmailPermsFix runs one opencli for all the addresses, so it's a single row in Tasks
func startEmailPermsFix(emails []string) <-chan error {
	emailPerms.Lock()
	emailPerms.fixing++
	emailPerms.lastError = ""
	emailPerms.Unlock()
	done, run := make(chan error, 1), emailPermsFixRun
	go func() {
		out, err := run(emails)
		emailPerms.Lock()
		defer emailPerms.Unlock()
		emailPerms.fixing--
		if err != nil {
			err = errors.New(emailPermsError(out))
			emailPerms.lastError = err.Error()
			// some may be fixed, the next look at the page checks again
			emailPerms.checkedAt = time.Time{}
		} else {
			fixed := make(map[string]bool, len(emails))
			for _, e := range emails {
				fixed[e] = true
			}
			var left []emailWrongOwner
			for _, w := range emailPerms.wrong {
				if !fixed[w.Email] {
					left = append(left, w)
				}
			}
			// its own change to the accounts file is no reason to check everything again
			emailPerms.wrong, emailPerms.key = left, emailPermsKey()
		}
		done <- err
	}()
	return done
}

// ServeEmailPermissions handles GET /emails/api/permissions, what the header on the accounts page shows
func (e *Emails) ServeEmailPermissions(w http.ResponseWriter, r *http.Request) {
	startEmailPermsCheck()
	scope := scopeFor(r, e.MySQL)
	emailPerms.Lock()
	defer emailPerms.Unlock()
	wrong := []emailWrongOwner{}
	for _, o := range emailPerms.wrong {
		if scope.AllowsEmail(o.Email) {
			wrong = append(wrong, o)
		}
	}
	res := map[string]any{"wrong": wrong, "checking": emailPerms.checking, "fixing": emailPerms.fixing > 0}
	// can name other users' mailboxes
	if scope == nil {
		res["error"], res["check_error"] = emailPerms.lastError, emailPerms.checkError
	}
	writeJSON(w, res)
}

// ServeFixEmailPermissions handles POST /emails/api/fix-permissions
func (e *Emails) ServeFixEmailPermissions(w http.ResponseWriter, r *http.Request) {
	var body emailsAPIRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body); err != nil || len(body.Emails) == 0 {
		writeJSONMessage(w, http.StatusBadRequest, "No emails provided.")
		return
	}
	if !scopeFor(r, e.MySQL).AllowsEmails(body.Emails) {
		writeJSONMessage(w, http.StatusForbidden, "Some of these emails are not on a domain of your users.")
		return
	}
	emails, missing := knownEmails(body.Emails)
	if len(missing) > 0 {
		writeJSONMessage(w, http.StatusBadRequest, "No such email account: "+strings.Join(missing, ", "))
		return
	}
	done := startEmailPermsFix(emails)
	if len(emails) == 1 {
		select {
		case err := <-done:
			if err != nil {
				writeJSONMessage(w, http.StatusInternalServerError, "Failed: "+err.Error())
				return
			}
			writeJSON(w, map[string]any{"message": "Permissions fixed.", "done": true})
			return
		case <-time.After(emailPermsWait):
		}
	}
	writeJSON(w, map[string]any{"message": "Fixing permissions in the background, see Server > Tasks.", "done": false})
}

// knownEmails lowercases the addresses and splits off those without an account
func knownEmails(list []string) (known, missing []string) {
	have := map[string]bool{}
	for _, a := range emailAccountsFromFile() {
		have[strings.ToLower(a.Email)] = true
	}
	for _, a := range list {
		a = strings.ToLower(strings.TrimSpace(a))
		if have[a] {
			known = append(known, a)
		} else {
			missing = append(missing, a)
		}
	}
	return known, missing
}

var fixPermissionsBulkAction = webtemplates.BulkAction{Key: "fix_permissions", Icon: "shield-check", Label: "Fix permissions", Background: true,
	Confirm: "Set the owner of these mailboxes to the user their domain is on? It runs in the background."}

// emailAccountsBulkBatch fixes the whole selection with one opencli, everything else goes per account
func emailAccountsBulkBatch(action, value string, items []string) ([]BulkResult, bool) {
	if action != fixPermissionsBulkAction.Key {
		return emailBulkApply(action, value, items)
	}
	known, missing := knownEmails(items)
	if len(known) > 0 {
		startEmailPermsFix(known)
	}
	bad := map[string]bool{}
	for _, m := range missing {
		bad[m] = true
	}
	results := make([]BulkResult, len(items))
	for i, it := range items {
		results[i] = BulkResult{Item: it, OK: true, Message: "Started."}
		if bad[strings.ToLower(strings.TrimSpace(it))] {
			results[i].OK, results[i].Message = false, "No such email account."
		}
	}
	return results, true
}
