package handlers

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"openadmin/internal/auth"
)

// newEmailsForAdd fakes a running mailserver and one domain owned by bob
func newEmailsForAdd(t *testing.T) (*Emails, *[][]string) {
	t.Helper()
	dir := t.TempDir()
	origCompose, origPs, origRun := EmailsMailComposeFile, emailsPodmanPsRun, emailAddRun
	EmailsMailComposeFile = filepath.Join(dir, "compose.yml")
	os.WriteFile(EmailsMailComposeFile, nil, 0o644)
	emailsPodmanPsRun = func(args ...string) (string, error) { return emailsMailserverContainerName, nil }
	var calls [][]string
	emailAddRun = func(args ...string) (string, string, error) {
		calls = append(calls, args)
		return "", "", nil
	}
	t.Cleanup(func() { EmailsMailComposeFile, emailsPodmanPsRun, emailAddRun = origCompose, origPs, origRun })

	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	mock.ExpectQuery(`SELECT`).WillReturnRows(sqlmock.NewRows([]string{"domain_id", "docroot", "domain_url", "php_version", "username"}).
		AddRow(1, "/var/www/html/example.com", "Example.com", "8.3", "bob"))
	return &Emails{MySQL: db, Sessions: auth.NewManager("test-secret", false)}, &calls
}

func postEmailNew(e *Emails, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest("POST", "/emails/new", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	e.ServeEmailsNew(rec, req)
	return rec
}

func TestServeEmailsNewRunsOpencli(t *testing.T) {
	e, calls := newEmailsForAdd(t)
	rec := postEmailNew(e, url.Values{"domain": {"example.com"}, "username": {"info"}, "password": {"Secret123x"}, "quota": {"2"}, "unit": {"G"}, "send_welcome": {"1"}})
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("status %d", rec.Code)
	}
	want := [][]string{
		{"email-setup", "email", "add", "info@example.com", "Secret123x", "--wait", "--send-welcome"},
		{"email-setup", "quota", "set", "info@example.com", "2G"},
	}
	if len(*calls) != 2 || strings.Join((*calls)[0], " ") != strings.Join(want[0], " ") || strings.Join((*calls)[1], " ") != strings.Join(want[1], " ") {
		t.Errorf("got opencli calls %v", *calls)
	}
}

// the first mailbox has to get through while docker-mailserver is down waiting for it
func TestServeEmailsNewRunsWhileMailserverDown(t *testing.T) {
	e, calls := newEmailsForAdd(t)
	resetMailserverStatus()
	emailsPodmanPsRun = func(args ...string) (string, error) { return "", nil }
	t.Cleanup(resetMailserverStatus)
	postEmailNew(e, url.Values{"domain": {"example.com"}, "username": {"info"}, "password": {"Secret123x"}})
	if len(*calls) != 1 {
		t.Errorf("opencli should run with the mailserver down, got %v", *calls)
	}
}

func TestServeEmailsNewNotInstalled(t *testing.T) {
	e, calls := newEmailsForAdd(t)
	resetMailserverStatus()
	EmailsMailComposeFile = filepath.Join(t.TempDir(), "missing.yml")
	t.Cleanup(resetMailserverStatus)
	postEmailNew(e, url.Values{"domain": {"example.com"}, "username": {"info"}, "password": {"Secret123x"}})
	if len(*calls) != 0 {
		t.Errorf("opencli should not run, got %v", *calls)
	}
}

// a failed add must not go on to set a quota as if the mailbox exists
func TestServeEmailsNewAddFails(t *testing.T) {
	e, calls := newEmailsForAdd(t)
	resetMailserverStatus()
	t.Cleanup(resetMailserverStatus)
	emailAddRun = func(args ...string) (string, string, error) {
		*calls = append(*calls, args)
		return "", "OCI runtime error", errors.New("exit status 1")
	}
	postEmailNew(e, url.Values{"domain": {"example.com"}, "username": {"info"}, "password": {"Secret123x"}, "quota": {"2"}, "unit": {"G"}})
	if len(*calls) != 1 {
		t.Errorf("quota should not be set after a failed add, got %v", *calls)
	}
}

func TestServeEmailsNewRejects(t *testing.T) {
	cases := map[string]url.Values{
		"unknown domain": {"domain": {"other.com"}, "username": {"info"}, "password": {"Secret123x"}},
		"bad username":   {"domain": {"example.com"}, "username": {"a@b"}, "password": {"Secret123x"}},
		"short password": {"domain": {"example.com"}, "username": {"info"}, "password": {"short"}},
	}
	for name, form := range cases {
		e, calls := newEmailsForAdd(t)
		postEmailNew(e, form)
		if len(*calls) != 0 {
			t.Errorf("%s: opencli should not run, got %v", name, *calls)
		}
	}
}

func TestCheckDeliverability(t *testing.T) {
	dir := t.TempDir()
	orig, origLookup := DKIMKeysBasePath, lookupTXT
	DKIMKeysBasePath = dir
	t.Cleanup(func() { DKIMKeysBasePath, lookupTXT = orig, origLookup })
	os.MkdirAll(filepath.Join(dir, "good.com"), 0o755)
	os.WriteFile(filepath.Join(dir, "good.com", "mail.txt"), []byte(`mail._domainkey IN TXT ( "v=DKIM1; k=rsa; " "p=ABC" )`), 0o644)

	dns := map[string][]string{
		"mail._domainkey.good.com": {"v=DKIM1; k=rsa; p=ABC"},
		"good.com":                 {"google-site-verification=x", "v=spf1 ip4:1.2.3.4 +a +mx ~all"},
		"_dmarc.good.com":          {"v=DMARC1; p=none;"},
		"bad.com":                  {"v=spf1 ip4:9.9.9.9 ~all"},
	}
	lookupTXT = func(ctx context.Context, name string) ([]string, bool) {
		return dns[name], strings.HasSuffix(name, "slow.com")
	}

	good := checkDeliverability(context.Background(), "good.com", "1.2.3.4", `@ IN TXT "v=spf1 ip4:{server_ip} -all"`)
	if good.Overall() != "ok" || good.SPF.Expected != "v=spf1 ip4:1.2.3.4 -all" {
		t.Errorf("good.com: %+v", good)
	}
	// a record in DNS but no key on this server to compare it with is unverified, not a mismatch
	dns["mail._domainkey.nokey.com"] = []string{"v=DKIM1; k=rsa; p=XYZ"}
	if nokey := checkDeliverability(context.Background(), "nokey.com", "1.2.3.4", ""); nokey.DKIM.Status != "unverified" || nokey.Overall() == "ok" {
		t.Errorf("nokey.com: %+v", nokey)
	}
	os.MkdirAll(filepath.Join(dir, "other.com"), 0o755)
	os.WriteFile(filepath.Join(dir, "other.com", "mail.txt"), []byte(`mail._domainkey IN TXT ( "v=DKIM1; k=rsa; " "p=NEW" )`), 0o644)
	dns["mail._domainkey.other.com"] = []string{"v=DKIM1; k=rsa; p=OLD"}
	if other := checkDeliverability(context.Background(), "other.com", "1.2.3.4", ""); other.DKIM.Status != "mismatch" {
		t.Errorf("other.com: %+v", other)
	}
	bad := checkDeliverability(context.Background(), "bad.com", "1.2.3.4", "")
	if bad.Overall() != "bad" || bad.DKIM.Status != "missing" || bad.SPF.Status != "wrong_ip" || bad.DMARC.Status != "missing" {
		t.Errorf("bad.com: %+v", bad)
	}
	// DNS that doesn't answer says nothing about the records
	if slow := checkDeliverability(context.Background(), "slow.com", "1.2.3.4", ""); slow.SPF.Status != "failed" || slow.Overall() != "unverified" {
		t.Errorf("slow.com: %+v", slow)
	}
}

// deliverabilityPage opens the page with these domains in the database and DNS answering from dns
func deliverabilityPage(t *testing.T, domains []string, target string) *httptest.ResponseRecorder {
	t.Helper()
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	rows := sqlmock.NewRows([]string{"domain_id", "docroot", "domain_url", "php_version", "username"})
	for i, d := range domains {
		rows.AddRow(i, "/var/www/html", d, "8.4", "bob")
	}
	mock.ExpectQuery("SELECT").WillReturnRows(rows)
	rec := httptest.NewRecorder()
	(&Emails{MySQL: db, PublicIP: "1.2.3.4", Sessions: auth.NewManager("test-secret", false)}).ServeDeliverability(rec, httptest.NewRequest("GET", target, nil))
	return rec
}

func cleanDeliverability(t *testing.T, lookup func(context.Context, string) ([]string, bool)) {
	t.Helper()
	orig, origLookup, origWait := deliverability, lookupTXT, deliverabilityPageWait
	deliverability = &deliverabilityChecks{results: map[string]deliverabilityResult{}, pending: map[string]chan struct{}{}}
	lookupTXT = lookup
	t.Cleanup(func() {
		// the background run still uses them
		for {
			deliverability.mu.Lock()
			busy := deliverability.running || len(deliverability.pending) > 0
			deliverability.mu.Unlock()
			if !busy {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		deliverability, lookupTXT, deliverabilityPageWait = orig, origLookup, origWait
	})
}

func TestDeliverabilityPage(t *testing.T) {
	origDir := BindZonesDir
	BindZonesDir = t.TempDir()
	t.Cleanup(func() { BindZonesDir = origDir })
	os.WriteFile(filepath.Join(BindZonesDir, "d000.example.com.zone"), []byte("$TTL 1\n"), 0o644)
	var asked sync.Map
	cleanDeliverability(t, func(_ context.Context, name string) ([]string, bool) {
		asked.Store(name, true)
		if name == "d001.example.com" {
			return []string{"v=spf1 ip4:9.9.9.9 ~all"}, false
		}
		return nil, false
	})
	domains := []string{}
	for i := range 250 {
		domains = append(domains, fmt.Sprintf("d%03d.example.com", i))
	}
	out := deliverabilityPage(t, domains, "/emails/deliverability").Body.String()
	for _, want := range []string{"1-100 of 250", ">d000.example.com<", ">d099.example.com<", "/domains/dns/d000.example.com", "Wrong IP", "mail._domainkey.d000.example.com"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q", want)
		}
	}
	if strings.Contains(out, ">d100.example.com<") || strings.Contains(out, "/domains/dns/d001.example.com") || strings.Contains(out, ">Checking<") {
		t.Error("shows a row, a link or a state it shouldn't")
	}
	// the rest comes in on its own
	for range 200 {
		deliverability.mu.Lock()
		n, busy := len(deliverability.results), deliverability.running
		deliverability.mu.Unlock()
		if n == 250 && !busy {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if out = deliverabilityPage(t, domains, "/emails/deliverability?q=d24&sort=domain&direction=desc").Body.String(); !strings.Contains(out, "1-10 of 10") || !strings.Contains(out, "<b>250</b> of <b>250</b>") || strings.Index(out, ">d249.example.com<") > strings.Index(out, ">d240.example.com<") {
		t.Error("search or sort over all domains")
	}
	if out = deliverabilityPage(t, domains, "/emails/deliverability?status=ok").Body.String(); !strings.Contains(out, "No domains match the search.") {
		t.Error("status filter")
	}
	// Check again asks DNS anew and comes back to the same list
	asked.Clear()
	rec := deliverabilityPage(t, domains, "/emails/deliverability?q=d24&refresh=1")
	if _, again := asked.Load("d240.example.com"); rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/emails/deliverability?q=d24" || !again {
		t.Errorf("refresh: %d %q %v", rec.Code, rec.Header().Get("Location"), again)
	}
}

func TestDeliverabilityPageDoesNotWaitForSlowDNS(t *testing.T) {
	release := make(chan struct{})
	cleanDeliverability(t, func(context.Context, string) ([]string, bool) { <-release; return nil, true })
	deliverabilityPageWait = 20 * time.Millisecond
	out := deliverabilityPage(t, []string{"a.example.com"}, "/emails/deliverability").Body.String()
	close(release)
	if !strings.Contains(out, ">Checking<") || !strings.Contains(out, "1 still being checked") {
		t.Errorf("no sign that it's still checked")
	}
}

func TestDeliverabilityShowsSecurityCenterPTR(t *testing.T) {
	cleanDeliverability(t, func(context.Context, string) ([]string, bool) { return nil, false })
	secCache.Lock()
	origRep := secCache.report
	secCache.Unlock()
	t.Cleanup(func() {
		secCache.Lock()
		secCache.report = origRep
		secCache.Unlock()
	})
	get := func(rep *secReport, target string) string {
		secCache.Lock()
		secCache.report = rep
		secCache.Unlock()
		return deliverabilityPage(t, nil, target).Body.String()
	}
	const line = "Reverse DNS (PTR)"
	ok := secLayer{ID: "ptr", State: "on", Facts: map[string]any{"hostname": "mail.example.com"}}
	if strings.Contains(get(nil, "/emails/deliverability"), line) || strings.Contains(get(&secReport{Layers: []secLayer{ok}}, "/emails/deliverability"), line) {
		t.Error("shown without a problem")
	}
	bad := secLayer{ID: "ptr", State: "warn", Facts: map[string]any{"hostname": "mail.example.com", "missing": []any{"203.0.113.3"}}}
	if out := get(&secReport{Layers: []secLayer{bad}}, "/emails/deliverability"); !strings.Contains(out, "No PTR record for 203.0.113.3. Expected PTR record: mail.example.com.") || !strings.Contains(out, `<p data-category="error">Reverse DNS`) {
		t.Error("missing PTR not shown")
	}
	if strings.Contains(get(&secReport{Layers: []secLayer{bad}}, "/emails/deliverability?page=2"), line) {
		t.Error("shown again on the next page")
	}

	// Check again runs the PTR check again and saves it into the security center's report
	origPTR, origPath := secMailPTR, SecurityCenterCachePath
	SecurityCenterCachePath = filepath.Join(t.TempDir(), "security-center.json")
	t.Cleanup(func() { secMailPTR, SecurityCenterCachePath = origPTR, origPath })
	secMailPTR = func(context.Context) (secLayer, bool) { return ok, true }
	get(&secReport{CheckedAt: "2026-12-15T10:00:00Z", Layers: []secLayer{{ID: "crowdsec", State: "on"}, bad}}, "/emails/deliverability?refresh=1")
	secCache.Lock()
	rep := secCache.report
	secCache.Unlock()
	if len(rep.Layers) != 2 || rep.Layers[0].ID != "crowdsec" || rep.Layers[1].State != "on" || rep.CheckedAt != "2026-12-15T10:00:00Z" {
		t.Fatalf("report not updated right: %+v", rep.Layers)
	}
	if b, err := os.ReadFile(SecurityCenterCachePath); err != nil || !strings.Contains(string(b), `"ptr"`) {
		t.Fatalf("report not saved: %v %s", err, b)
	}
}
