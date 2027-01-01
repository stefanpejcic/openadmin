package handlers

import (
	"context"
	"database/sql"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
)

// firewallTestMySQL is the panel database the SMTP page lists accounts from, nil unless a test sets it
var firewallTestMySQL *sql.DB

func stubSMTPBlockStatus(t *testing.T, st smtpBlockState, err error) {
	t.Helper()
	orig := smtpBlockStatusRun
	smtpBlockStatusRun = func(context.Context) (smtpBlockState, error) { return st, err }
	t.Cleanup(func() { smtpBlockStatusRun = orig })
}

func stubSMTPBlockRun(t *testing.T, out string, err error) *[][]string {
	t.Helper()
	var calls [][]string
	orig := smtpBlockRun
	smtpBlockRun = func(_ context.Context, args ...string) (string, error) {
		calls = append(calls, args)
		return out, err
	}
	t.Cleanup(func() { smtpBlockRun = orig })
	return &calls
}

func getSMTPPage(t *testing.T) string {
	t.Helper()
	srv, client := newFirewallTestServer(t, &Firewall{})
	resp, err := client.Get(srv.URL + "/security/smtp-restrictions")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), "</html>") {
		t.Fatalf("status %d, page %s", resp.StatusCode, truncate(string(body)))
	}
	return string(body)
}

func TestSMTPRestrictionsPageShowsState(t *testing.T) {
	db, m, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	firewallTestMySQL = db
	t.Cleanup(func() { firewallTestMySQL = nil; db.Close() })
	m.ExpectQuery("SELECT username FROM users").WillReturnRows(sqlmock.NewRows([]string{"username"}).AddRow("alice").AddRow("bob"))

	stubSMTPBlockStatus(t, smtpBlockState{Enabled: true, Ports: "25", AllowUsers: []string{"bob"}}, nil)
	page := getSMTPPage(t)
	for _, want := range []string{`aria-checked="true"`, `name="action" value="off"`, "Enabled. User accounts cannot connect", `name="user" value="bob"`, `<option value="alice">alice</option>`} {
		if !strings.Contains(page, want) {
			t.Fatalf("missing %q in %s", want, truncate(page))
		}
	}
	// an account already on the list isn't offered again
	if strings.Contains(page, `<option value="bob">`) {
		t.Fatal("bob is allowed already and should not be in the select")
	}
}

func TestSMTPRestrictionsPageOff(t *testing.T) {
	stubSMTPBlockStatus(t, smtpBlockState{}, nil)
	page := getSMTPPage(t)
	if !strings.Contains(page, `aria-checked="false"`) || !strings.Contains(page, `name="action" value="on"`) || !strings.Contains(page, "No accounts are allowed yet.") {
		t.Fatalf("off state not rendered: %s", truncate(page))
	}
}

func TestSMTPRestrictionsNeedsCSF(t *testing.T) {
	stubSMTPBlockStatus(t, smtpBlockState{}, errors.New("Error: CSF is not installed"))
	page := getSMTPPage(t)
	if !strings.Contains(page, "ConfigServer Firewall is required") || strings.Contains(page, `aria-labelledby="smtp-label"`) {
		t.Fatalf("missing CSF state: %s", truncate(page))
	}
}

func TestSMTPRestrictionsPostRunsCommand(t *testing.T) {
	calls := stubSMTPBlockRun(t, "", nil)
	srv, client := newFirewallTestServer(t, &Firewall{})
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	forms := []url.Values{
		{"action": {"on"}},
		{"action": {"off"}},
		{"action": {"allow"}, "user": {"bob"}},
		{"action": {"remove"}, "user": {"bob"}},
		// the API still sends enabled
		{"enabled": {"1"}},
		{"enabled": {"0"}},
	}
	for _, f := range forms {
		resp, err := client.PostForm(srv.URL+"/security/smtp-restrictions", f)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/security/smtp-restrictions" {
			t.Fatalf("%v: status %d location %q", f, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	got := make([]string, len(*calls))
	for i, c := range *calls {
		got[i] = strings.Join(c, " ")
	}
	if strings.Join(got, ",") != "on,off,allow bob,remove bob,on,off" {
		t.Fatalf("calls = %v", got)
	}
}

func TestSMTPRestrictionsRejectsBadInput(t *testing.T) {
	calls := stubSMTPBlockRun(t, "", nil)
	srv, client := newFirewallTestServer(t, &Firewall{})
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := client.PostForm(srv.URL+"/security/smtp-restrictions", url.Values{"action": {"allow"}, "user": {"bob; rm -rf /"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	resp, err = client.PostForm(srv.URL+"/security/smtp-restrictions", url.Values{"action": {"flush"}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || len(*calls) != 0 {
		t.Fatalf("bad input reached opencli: status %d, calls %v", resp.StatusCode, *calls)
	}
}

func TestSMTPRestrictionsPostShowsFlash(t *testing.T) {
	stubSMTPBlockStatus(t, smtpBlockState{Enabled: true, Ports: "25"}, nil)
	stubSMTPBlockRun(t, "", nil)
	srv, client := newFirewallTestServer(t, &Firewall{})
	resp, err := client.PostForm(srv.URL+"/security/smtp-restrictions", url.Values{"action": {"on"}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "SMTP restrictions enabled.") {
		t.Fatalf("flash missing after the redirect: %s", truncate(string(body)))
	}
}

func TestSMTPRestrictionsPostShowsError(t *testing.T) {
	stubSMTPBlockStatus(t, smtpBlockState{}, nil)
	stubSMTPBlockRun(t, "Error: CSF is not installed (/etc/csf/csf.conf not found).", errors.New("exit status 1"))
	srv, client := newFirewallTestServer(t, &Firewall{})
	resp, err := client.PostForm(srv.URL+"/security/smtp-restrictions", url.Values{"action": {"on"}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "Could not change the SMTP restrictions.") || !strings.Contains(string(body), "CSF is not installed") {
		t.Fatalf("error flash missing: %s", truncate(string(body)))
	}
}

func TestFirewallPageHasNoSMTPBar(t *testing.T) {
	orig := firewallCommandAvailableRun
	firewallCommandAvailableRun = func(command string) bool { return command == "csf" }
	t.Cleanup(func() { firewallCommandAvailableRun = orig })
	srv, client := newFirewallTestServer(t, &Firewall{})
	resp, err := client.Get(srv.URL + "/security/firewall")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(body), "smtp-block") || !strings.Contains(string(body), "/configservercsf/iframe/") {
		t.Fatalf("firewall page: %s", truncate(string(body)))
	}
}
