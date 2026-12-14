// SMTP restrictions: blocks accounts from connecting to remote mail servers on port 25, via opencli email-smtp-block.
package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"os/exec"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/webtemplates"
)

// SMTPRestrictions serves /security/smtp-restrictions.
type SMTPRestrictions struct {
	Sessions *auth.Manager
	MySQL    *sql.DB
}

// smtpBlockState is what opencli email-smtp-block status --json prints
type smtpBlockState struct {
	Enabled     bool     `json:"enabled"`
	Ports       string   `json:"ports"`
	AllowUsers  []string `json:"allow_users"`
	AllowGroups []string `json:"allow_groups"`
}

var smtpBlockStatusRun = func(ctx context.Context) (smtpBlockState, error) {
	var st smtpBlockState
	out, err := exec.CommandContext(ctx, "opencli", "email-smtp-block", "status", "--json").Output()
	if err != nil {
		return st, err
	}
	err = json.Unmarshal(out, &st)
	return st, err
}

// smtpBlockRun runs on, off, allow <user> or remove <user>
var smtpBlockRun = func(ctx context.Context, args ...string) (string, error) {
	out, err := exec.CommandContext(ctx, "opencli", append([]string{"email-smtp-block"}, args...)...).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

var smtpUserRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

type smtpRestrictionsPageData struct {
	webtemplates.Chrome
	CSRFToken string
	Flashes   []auth.Flash
	Known     bool
	State     smtpBlockState
	// Accounts are the ones that can still be added to the allowed list
	Accounts []string
}

// accounts lists the panel's usernames, sorted
func (s *SMTPRestrictions) accounts() []string {
	if s.MySQL == nil {
		return nil
	}
	rows, err := s.MySQL.Query("SELECT username FROM users ORDER BY username")
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var u string
		if rows.Scan(&u) == nil && u != "" {
			out = append(out, u)
		}
	}
	return out
}

// ServeSMTPRestrictions handles GET /security/smtp-restrictions.
func (s *SMTPRestrictions) ServeSMTPRestrictions(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	// fails when CSF is missing or opencli is too old, the page explains that instead
	st, err := smtpBlockStatusRun(ctx)
	data := smtpRestrictionsPageData{
		Chrome:    buildChrome(r, "SMTP restrictions"),
		CSRFToken: csrf.Token(r),
		Flashes:   auth.PopFlashes(w, r, s.Sessions),
		Known:     err == nil,
		State:     st,
	}
	for _, u := range s.accounts() {
		if !slices.Contains(st.AllowUsers, u) {
			data.Accounts = append(data.Accounts, u)
		}
	}
	if err := webtemplates.Render(w, "security_smtp_restrictions.html", data); err != nil {
		log.Printf("render security_smtp_restrictions.html: %v", err)
	}
}

// HandleSMTPRestrictions handles POST /security/smtp-restrictions: action on, off, allow or remove; enabled=1/0 is the older API form
func (s *SMTPRestrictions) HandleSMTPRestrictions(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	action, user := r.PostFormValue("action"), strings.TrimSpace(r.PostFormValue("user"))
	if action == "" {
		action = map[bool]string{true: "on", false: "off"}[r.PostFormValue("enabled") == "1" || r.PostFormValue("enabled") == "true"]
	}
	args := []string{action}
	var ok string
	switch action {
	case "on":
		ok = "SMTP restrictions enabled. User accounts can no longer connect to remote mail servers on port 25."
	case "off":
		ok = "SMTP restrictions disabled."
	case "allow", "remove":
		if !smtpUserRe.MatchString(user) {
			_ = auth.AddFlash(w, r, s.Sessions, "Select a valid account.", "error")
			http.Redirect(w, r, "/security/smtp-restrictions", http.StatusSeeOther)
			return
		}
		args = append(args, user)
		ok = "Account " + user + " can now connect to port 25."
		if action == "remove" {
			ok = "Account " + user + " was removed from the allowed accounts."
		}
	default:
		http.Error(w, "unknown action", http.StatusBadRequest)
		return
	}
	// csf -r can take a while on a busy server
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	if out, err := smtpBlockRun(ctx, args...); err != nil {
		log.Printf("opencli email-smtp-block %s: %v: %s", strings.Join(args, " "), err, out)
		msg := "Could not change the SMTP restrictions."
		if out != "" {
			msg += " " + out
		}
		_ = auth.AddFlash(w, r, s.Sessions, msg, "error")
	} else {
		_ = auth.AddFlash(w, r, s.Sessions, ok, "success")
	}
	http.Redirect(w, r, "/security/smtp-restrictions", http.StatusSeeOther)
}
