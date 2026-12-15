package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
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
	lookupTXT = func(ctx context.Context, name string) []string { return dns[name] }

	good := checkDeliverability(context.Background(), "good.com", "1.2.3.4", `@ IN TXT "v=spf1 ip4:{server_ip} -all"`)
	if !good.OK || good.SPF.Expected != "v=spf1 ip4:1.2.3.4 -all" {
		t.Errorf("good.com: %+v", good)
	}
	// a record in DNS but no key on this server to compare it with is unverified, not a mismatch
	dns["mail._domainkey.nokey.com"] = []string{"v=DKIM1; k=rsa; p=XYZ"}
	if nokey := checkDeliverability(context.Background(), "nokey.com", "1.2.3.4", ""); nokey.DKIM.Status != "unverified" || nokey.OK {
		t.Errorf("nokey.com: %+v", nokey)
	}
	os.MkdirAll(filepath.Join(dir, "other.com"), 0o755)
	os.WriteFile(filepath.Join(dir, "other.com", "mail.txt"), []byte(`mail._domainkey IN TXT ( "v=DKIM1; k=rsa; " "p=NEW" )`), 0o644)
	dns["mail._domainkey.other.com"] = []string{"v=DKIM1; k=rsa; p=OLD"}
	if other := checkDeliverability(context.Background(), "other.com", "1.2.3.4", ""); other.DKIM.Status != "mismatch" {
		t.Errorf("other.com: %+v", other)
	}
	bad := checkDeliverability(context.Background(), "bad.com", "1.2.3.4", "")
	if bad.OK || bad.DKIM.Status != "missing" || bad.SPF.Status != "wrong_ip" || bad.DMARC.Status != "missing" {
		t.Errorf("bad.com: %+v", bad)
	}
}

func TestDeliverabilityJSONMarksDomainsWithAZone(t *testing.T) {
	origDir := BindZonesDir
	BindZonesDir = t.TempDir()
	deliverabilityCacheMu.Lock()
	origCache := deliverabilityCache
	deliverabilityCache = deliverabilityResult{at: time.Now(), rows: []deliverabilityRow{{Domain: "zoned.com"}, {Domain: "external.com"}}}
	deliverabilityCacheMu.Unlock()
	t.Cleanup(func() {
		BindZonesDir = origDir
		deliverabilityCacheMu.Lock()
		deliverabilityCache = origCache
		deliverabilityCacheMu.Unlock()
	})
	os.WriteFile(filepath.Join(BindZonesDir, "zoned.com.zone"), []byte("$TTL 1\n"), 0644)

	rec := httptest.NewRecorder()
	(&Emails{}).ServeDeliverability(rec, httptest.NewRequest("GET", "/emails/deliverability?output=json", nil))
	var out struct {
		Domains []deliverabilityRow `json:"domains"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("bad json: %v %s", err, rec.Body.String())
	}
	got := map[string]bool{}
	for _, d := range out.Domains {
		got[d.Domain] = d.HasZone
	}
	if !got["zoned.com"] || got["external.com"] || len(got) != 2 {
		t.Fatalf("has_zone wrong: %+v", got)
	}
}

func TestDeliverabilityJSONShowsSecurityCenterPTR(t *testing.T) {
	deliverabilityCacheMu.Lock()
	origCache := deliverabilityCache
	deliverabilityCache = deliverabilityResult{at: time.Now(), rows: []deliverabilityRow{}}
	deliverabilityCacheMu.Unlock()
	secCache.Lock()
	origRep := secCache.report
	secCache.Unlock()
	t.Cleanup(func() {
		deliverabilityCacheMu.Lock()
		deliverabilityCache = origCache
		deliverabilityCacheMu.Unlock()
		secCache.Lock()
		secCache.report = origRep
		secCache.Unlock()
	})
	get := func(rep *secReport) []deliverabilityPTR {
		secCache.Lock()
		secCache.report = rep
		secCache.Unlock()
		rec := httptest.NewRecorder()
		(&Emails{}).ServeDeliverability(rec, httptest.NewRequest("GET", "/emails/deliverability?output=json", nil))
		var out struct {
			PTR []deliverabilityPTR `json:"ptr"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatalf("bad json: %v %s", err, rec.Body.String())
		}
		return out.PTR
	}
	if p := get(nil); len(p) != 0 {
		t.Fatalf("no saved check should show nothing: %+v", p)
	}
	ok := secLayer{ID: "ptr", State: "on", Facts: map[string]any{"hostname": "mail.example.com"}}
	if p := get(&secReport{Layers: []secLayer{ok}}); len(p) != 0 {
		t.Fatalf("a good PTR should show nothing: %+v", p)
	}
	bad := secLayer{ID: "ptr", State: "warn", Facts: map[string]any{"hostname": "mail.example.com", "missing": []any{"203.0.113.3"}}}
	if p := get(&secReport{Layers: []secLayer{bad}}); len(p) != 1 || p[0].Label != "At risk" || p[0].Now != "No PTR record for 203.0.113.3." || p[0].Act != "Expected PTR record: mail.example.com." {
		t.Fatalf("missing PTR not shown: %+v", p)
	}

	// Check again runs the PTR check again and saves it into the security center's report
	origPTR, origPath := secMailPTR, SecurityCenterCachePath
	SecurityCenterCachePath = filepath.Join(t.TempDir(), "security-center.json")
	t.Cleanup(func() { secMailPTR, SecurityCenterCachePath = origPTR, origPath })
	secMailPTR = func(context.Context) (secLayer, bool) { return ok, true }
	secCache.Lock()
	secCache.report = &secReport{CheckedAt: "2026-12-15T10:00:00Z", Layers: []secLayer{{ID: "crowdsec", State: "on"}, bad}}
	secCache.Unlock()
	rec := httptest.NewRecorder()
	(&Emails{}).ServeDeliverability(rec, httptest.NewRequest("GET", "/emails/deliverability?output=json&refresh=1", nil))
	if strings.Contains(rec.Body.String(), "At risk") {
		t.Fatalf("refresh still shows the old PTR: %s", rec.Body.String())
	}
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
