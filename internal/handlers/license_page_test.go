package handlers

import (
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"

	"openadmin/internal/admindb"
	"openadmin/internal/auth"

	"openadmin/internal/webtemplates"
)

func withStubLicenseRunOpenCLI(t *testing.T, fn func(args ...string) (string, string, error)) {
	t.Helper()
	orig := licenseRunOpenCLI
	licenseRunOpenCLI = fn
	t.Cleanup(func() { licenseRunOpenCLI = orig })
}

func newLicensePageTestServer(t *testing.T, l *LicensePage) (*httptest.Server, *http.Client) {
	t.Helper()
	dir := t.TempDir()
	origPath := admindb.Path
	admindb.Path = filepath.Join(dir, "users.db")
	t.Cleanup(func() { admindb.Path = origPath })

	db, err := admindb.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	hash, _ := auth.GeneratePasswordHash("pw")
	db.CreateUser("caller", hash, "admin")
	caller, err := db.UserByUsername("caller")
	if err != nil {
		t.Fatal(err)
	}

	sessions := auth.NewManager("test-secret", false)
	l.Sessions = sessions

	mux := http.NewServeMux()
	mux.HandleFunc("GET /license", l.ServeLicense)
	mux.HandleFunc("GET /license/key", l.ServeLicenseKey)
	mux.HandleFunc("POST /license/key", l.ServeLicenseKey)
	mux.HandleFunc("GET /license/info", l.ServeLicenseInfo)
	mux.HandleFunc("POST /license/verify", l.ServeLicenseVerify)
	mux.HandleFunc("DELETE /license/delete", l.ServeLicenseDelete)
	mux.HandleFunc("GET /support/report", l.ServeSupportReport)
	mux.HandleFunc("/login-as", func(w http.ResponseWriter, r *http.Request) {
		auth.LoginUser(w, r, sessions, caller, "203.0.113.1")
	})

	handler := auth.WithUserLoader(sessions, db)(mux)
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar}
	if _, err := client.Get(srv.URL + "/login-as"); err != nil {
		t.Fatal(err)
	}
	return srv, client
}

func TestServeLicenseGetHTMLAndJSON(t *testing.T) {
	withStubLicenseRunOpenCLI(t, func(args ...string) (string, string, error) {
		return "enterprise-abc123\n", "", nil
	})
	l := &LicensePage{}
	srv, client := newLicensePageTestServer(t, l)

	resp, err := client.Get(srv.URL + "/license")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	got := string(body)
	for _, want := range []string{"enterprise-abc123", "License key", "</html>"} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected page to contain %q (page may have been truncated by a template execution error), got %s", want, truncate(got))
		}
	}
	if strings.Contains(got, "What Enterprise adds") {
		t.Fatal("upgrade section shown with a license key")
	}

	resp2, err := client.Get(srv.URL + "/license?output=json")
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if !strings.Contains(string(body2), `"key":"enterprise-abc123"`) {
		t.Fatalf("expected JSON key, got %s", body2)
	}
}

func TestServeLicenseGetKeyFailure(t *testing.T) {
	withStubLicenseRunOpenCLI(t, func(args ...string) (string, string, error) {
		return "", "boom", &ftpStubError{"boom"}
	})
	l := &LicensePage{}
	srv, client := newLicensePageTestServer(t, l)

	resp, err := client.Get(srv.URL + "/license/key")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500, got %d: %s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "Failed to read license key") {
		t.Fatalf("expected error message, got %s", body)
	}
}

func TestServeLicenseKeyPostMissingKey(t *testing.T) {
	l := &LicensePage{}
	srv, client := newLicensePageTestServer(t, l)

	resp, err := client.Post(srv.URL+"/license/key", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", resp.StatusCode, body)
	}
}

func TestServeLicenseKeyPostSuccess(t *testing.T) {
	var gotArgs []string
	withStubLicenseRunOpenCLI(t, func(args ...string) (string, string, error) {
		gotArgs = args
		return "activated", "", nil
	})
	l := &LicensePage{}
	srv, client := newLicensePageTestServer(t, l)

	resp, err := client.Post(srv.URL+"/license/key", "application/json", strings.NewReader(`{"key":"enterprise-xyz"}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), `"response":"activated"`) {
		t.Fatalf("expected response JSON, got %s", body)
	}
	want := []string{"opencli", "license", "enterprise-xyz", "--json", "--no-restart"}
	if len(gotArgs) != len(want) {
		t.Fatalf("expected args %v, got %v", want, gotArgs)
	}
	for i := range want {
		if gotArgs[i] != want[i] {
			t.Fatalf("expected args %v, got %v", want, gotArgs)
		}
	}
}

func TestServeLicenseInfoVerifyDelete(t *testing.T) {
	withStubLicenseRunOpenCLI(t, func(args ...string) (string, string, error) {
		switch args[2] {
		case "info":
			return "info-output", "", nil
		case "verify":
			return "verify-output", "", nil
		case "delete":
			return "delete-output", "", nil
		}
		return "", "", nil
	})
	l := &LicensePage{}
	srv, client := newLicensePageTestServer(t, l)

	resp, err := client.Get(srv.URL + "/license/info")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), `"info":"info-output"`) {
		t.Fatalf("expected info JSON, got %s", body)
	}

	resp2, err := client.Post(srv.URL+"/license/verify", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if !strings.Contains(string(body2), `"verify":"verify-output"`) {
		t.Fatalf("expected verify JSON, got %s", body2)
	}

	req, _ := http.NewRequest(http.MethodDelete, srv.URL+"/license/delete", nil)
	resp3, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body3, _ := io.ReadAll(resp3.Body)
	resp3.Body.Close()
	if !strings.Contains(string(body3), `"delete":"delete-output"`) {
		t.Fatalf("expected delete JSON, got %s", body3)
	}
}

func TestServeSupportReportSuccessAndFailure(t *testing.T) {
	withStubLicenseRunOpenCLI(t, func(args ...string) (string, string, error) {
		return "report contents", "", nil
	})
	l := &LicensePage{}
	srv, client := newLicensePageTestServer(t, l)

	resp, err := client.Get(srv.URL + "/support/report?output=json")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), `"message":"report contents"`) {
		t.Fatalf("expected JSON message, got %s", body)
	}

	licenseRunOpenCLI = func(args ...string) (string, string, error) {
		return "", "err", &ftpStubError{"err"}
	}
	resp2, err := client.Get(srv.URL + "/support/report")
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	if !strings.Contains(string(body2), "Generating report failed") {
		t.Fatalf("expected failure flash, got %s", truncate(string(body2)))
	}
}

func TestLicenseKeyFromOutput(t *testing.T) {
	cases := map[string]string{
		`{"key": "enterprise-abc123"}`: "enterprise-abc123",
		`{"key": null}`:                "",
		"enterprise-abc123\n":          "enterprise-abc123",
		"No License Key":               "",
	}
	for in, want := range cases {
		if got := licenseKeyFromOutput(in); got != want {
			t.Errorf("licenseKeyFromOutput(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestServeLicenseWithoutKeyShowsUpgrade(t *testing.T) {
	withStubLicenseRunOpenCLI(t, func(args ...string) (string, string, error) {
		return `{"key": null}`, "", nil
	})
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"price":"14.95€ / month","limits":[{"name":"User Accounts","community":"3","enterprise":"Unlimited"}],"sections":[{"title":"Emails","features":["Webmail"]}]}`)
	}))
	defer feed.Close()
	origURL := enterpriseFeaturesURL
	enterpriseFeaturesURL = feed.URL
	enterpriseCache, enterpriseFetched = nil, time.Time{}
	t.Cleanup(func() { enterpriseFeaturesURL = origURL; enterpriseCache, enterpriseFetched = nil, time.Time{} })

	l := &LicensePage{}
	srv, client := newLicensePageTestServer(t, l)
	resp, err := client.Get(srv.URL + "/license")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	got := string(body)
	for _, want := range []string{"What Enterprise adds", "149.50€", "/ year per server", "Mailboxes, filters", "billingcycle=annually", `id="lic-coupon"`, "</html>"} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected page to contain %q, got %s", want, truncate(got))
		}
	}
	if strings.Contains(got, "license_data") || strings.Contains(got, "btn-downgrade") {
		t.Fatal("license info box shown without a key")
	}
	if strings.Contains(got, "Community limits on this server") {
		t.Fatal("limits shown before one is reached")
	}
}

func TestCommunityUsage(t *testing.T) {
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	mock.ExpectQuery("FROM users").WillReturnRows(sqlmock.NewRows([]string{"n"}).AddRow(5))
	mock.ExpectQuery("FROM domains").WillReturnError(sql.ErrConnDone)
	var f EnterpriseFeatures
	_ = json.Unmarshal([]byte(`{"limits":[{"name":"User Accounts","community":"3","enterprise":"Unlimited"},{"name":"Total Domains","community":"50","enterprise":"Unlimited"},{"name":"Other","community":"some","enterprise":"all"}]}`), &f)
	got := (&LicensePage{MySQL: db}).communityUsage(&f)
	want := []communityLimit{{Name: "Accounts", Enterprise: "Unlimited", Used: 5, Limit: 3, Percent: 100}, {Name: "Domains", Enterprise: "Unlimited", Used: -1, Limit: 50}}
	if !slices.Equal(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
}

func TestLicenseLimitsOnlyWhenOneIsReached(t *testing.T) {
	for used, want := range map[int]bool{2: false, 3: true, 5: true} {
		limits := []communityLimit{{Name: "Accounts", Used: used, Limit: 3}, {Name: "Domains", Used: -1, Limit: 50}}
		if anyLimitReached(limits) != want {
			t.Errorf("%d of 3: want %v", used, want)
		}
		w := httptest.NewRecorder()
		webtemplates.Render(w, "settings_license.html", mergeChrome(map[string]interface{}{"Key": "", "CSRFToken": "", "ServerIP": "", "Usage": limits, "LimitReached": want}, httptest.NewRequest("GET", "/license", nil), "License"))
		if got := strings.Contains(w.Body.String(), "Community limits on this server"); got != want {
			t.Errorf("%d of 3: block shown %v, want %v", used, got, want)
		}
	}
}

func TestEnterprisePriceYearAndShort(t *testing.T) {
	for in, want := range map[string]string{"14.95€ / month": "149.50€", "20€ / month": "200.00€", "149€ / year": "", "": ""} {
		if got := (EnterpriseFeatures{Price: in}).PriceYear(); got != want {
			t.Errorf("PriceYear(%q) = %q, want %q", in, got, want)
		}
	}
	if got := (enterpriseSection{Title: "New", Features: []string{"a", "b", "c", "d"}}).Short(); got != "a, b, c" {
		t.Errorf("unknown section: %q", got)
	}
}

func TestLicensedPageShowsWhatIsIncluded(t *testing.T) {
	withStubLicenseRunOpenCLI(t, func(args ...string) (string, string, error) { return `{"key":"enterprise-abc123"}`, "", nil })
	features := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"price":"14.95€ / month","sections":[{"title":"Emails","features":["Email Accounts"]},{"title":"New one","features":["A","B"]}]}`)
	}))
	defer features.Close()
	origURL, origCache, origFetched := enterpriseFeaturesURL, enterpriseCache, enterpriseFetched
	enterpriseFeaturesURL, enterpriseCache, enterpriseFetched = features.URL, nil, time.Time{}
	t.Cleanup(func() { enterpriseFeaturesURL, enterpriseCache, enterpriseFetched = origURL, origCache, origFetched })
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	for _, n := range []int{128, 342, 0} {
		mock.ExpectQuery("SELECT COUNT").WillReturnRows(sqlmock.NewRows([]string{"n"}).AddRow(n))
	}
	srv, client := newLicensePageTestServer(t, &LicensePage{MySQL: db})
	resp, err := client.Get(srv.URL + "/license")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	got := string(body)
	for _, want := range []string{"Included in your license", `href="/emails/accounts" class="lic-link"`, `<div class="lic-link">`, "<dd>128</dd>", "<dd>0</dd>", "data-hidden", "</html>"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q", want)
		}
	}
	if strings.Contains(got, "Buy a license") {
		t.Fatal("a paying customer is asked to buy")
	}
}

func TestLicenseInfoTellsTheClusterServers(t *testing.T) {
	withStubLicenseRunOpenCLI(t, func(args ...string) (string, string, error) { return `{"Owner":"amy"}`, "", nil })
	srv, client := newLicensePageTestServer(t, &LicensePage{Servers: func() []LicenseServer {
		return []LicenseServer{{IP: "203.0.113.10", Name: "server1.example.com", Accounts: 3, Online: true, Here: true}}
	}})
	resp, err := client.Get(srv.URL + "/license/info")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if got := string(body); !strings.Contains(got, `"name":"server1.example.com"`) || !strings.Contains(got, `"here":true`) || !strings.Contains(got, `amy`) {
		t.Fatalf("got %s", got)
	}
}
