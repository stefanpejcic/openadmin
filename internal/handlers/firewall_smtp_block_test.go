package handlers

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func stubSMTPBlockStatus(t *testing.T, st smtpBlockState, err error) {
	t.Helper()
	orig := smtpBlockStatusRun
	smtpBlockStatusRun = func(context.Context) (smtpBlockState, error) { return st, err }
	t.Cleanup(func() { smtpBlockStatusRun = orig })
	origAvail := firewallCommandAvailableRun
	firewallCommandAvailableRun = func(command string) bool { return command == "csf" }
	t.Cleanup(func() { firewallCommandAvailableRun = origAvail })
}

func getFirewallPage(t *testing.T) string {
	t.Helper()
	srv, client := newFirewallTestServer(t, &Firewall{})
	resp, err := client.Get(srv.URL + "/security/firewall")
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

func TestFirewallSMTPBlockBarShowsState(t *testing.T) {
	stubSMTPBlockStatus(t, smtpBlockState{Enabled: true, Ports: "25"}, nil)
	page := getFirewallPage(t)
	for _, want := range []string{`action="/security/firewall/smtp-block"`, `aria-checked="true"`, `name="enabled" value="0"`} {
		if !strings.Contains(page, want) {
			t.Fatalf("missing %q in %s", want, truncate(page))
		}
	}

	stubSMTPBlockStatus(t, smtpBlockState{Enabled: false}, nil)
	page = getFirewallPage(t)
	if !strings.Contains(page, `aria-checked="false"`) || !strings.Contains(page, `name="enabled" value="1"`) {
		t.Fatalf("off state not rendered: %s", truncate(page))
	}
}

func TestFirewallSMTPBlockBarHiddenWithoutCommand(t *testing.T) {
	stubSMTPBlockStatus(t, smtpBlockState{}, errors.New("unknown command"))
	page := getFirewallPage(t)
	if strings.Contains(page, "/security/firewall/smtp-block") {
		t.Fatal("bar shown although opencli has no email-smtp-block")
	}
	if !strings.Contains(page, "/configservercsf/iframe/") {
		t.Fatal("csf iframe missing")
	}
}

func TestFirewallSMTPBlockPostRunsCommand(t *testing.T) {
	var calls []bool
	orig := smtpBlockSetRun
	smtpBlockSetRun = func(_ context.Context, on bool) (string, error) {
		calls = append(calls, on)
		return "", nil
	}
	t.Cleanup(func() { smtpBlockSetRun = orig })

	srv, client := newFirewallTestServer(t, &Firewall{})
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for _, v := range []string{"1", "0", "anything"} {
		resp, err := client.PostForm(srv.URL+"/security/firewall/smtp-block", url.Values{"enabled": {v}})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/security/firewall" {
			t.Fatalf("enabled=%s: status %d location %q", v, resp.StatusCode, resp.Header.Get("Location"))
		}
	}
	if len(calls) != 3 || !calls[0] || calls[1] || calls[2] {
		t.Fatalf("calls = %v, want [true false false]", calls)
	}
}

func TestFirewallSMTPBlockPostShowsFlash(t *testing.T) {
	stubSMTPBlockStatus(t, smtpBlockState{Enabled: true, Ports: "25"}, nil)
	orig := smtpBlockSetRun
	smtpBlockSetRun = func(context.Context, bool) (string, error) { return "", nil }
	t.Cleanup(func() { smtpBlockSetRun = orig })

	srv, client := newFirewallTestServer(t, &Firewall{})
	resp, err := client.PostForm(srv.URL+"/security/firewall/smtp-block", url.Values{"enabled": {"1"}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "Outgoing port 25 is now blocked for every account.") {
		t.Fatalf("flash missing after the redirect: %s", truncate(string(body)))
	}

	resp, err = client.Get(srv.URL + "/security/firewall")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.Contains(string(body), "Outgoing port 25 is now blocked") {
		t.Fatal("flash shown twice")
	}
}

func TestFirewallSMTPBlockPostShowsError(t *testing.T) {
	stubSMTPBlockStatus(t, smtpBlockState{}, nil)
	orig := smtpBlockSetRun
	smtpBlockSetRun = func(context.Context, bool) (string, error) {
		return "Error: CSF is not installed (/etc/csf/csf.conf not found).", errors.New("exit status 1")
	}
	t.Cleanup(func() { smtpBlockSetRun = orig })

	srv, client := newFirewallTestServer(t, &Firewall{})
	resp, err := client.PostForm(srv.URL+"/security/firewall/smtp-block", url.Values{"enabled": {"1"}})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "Could not change the outgoing port 25 block.") || !strings.Contains(string(body), "CSF is not installed") {
		t.Fatalf("error flash missing: %s", truncate(string(body)))
	}
}
