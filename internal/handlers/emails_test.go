package handlers

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"openadmin/internal/admindb"
	"openadmin/internal/auth"
	"openadmin/internal/config"
)

func newEmailsTestServer(t *testing.T, e *Emails) (*httptest.Server, *http.Client) {
	t.Helper()
	dir := t.TempDir()
	origPath := admindb.Path
	admindb.Path = filepath.Join(dir, "users.db")
	t.Cleanup(func() { admindb.Path = origPath })

	origCompose := EmailsMailComposeFile
	EmailsMailComposeFile = filepath.Join(dir, "compose.yml")
	t.Cleanup(func() { EmailsMailComposeFile = origCompose })

	origEnv := EmailsMailserverEnvFile
	EmailsMailserverEnvFile = filepath.Join(dir, "mailserver.env")
	t.Cleanup(func() { EmailsMailserverEnvFile = origEnv })

	origRestart := emailsRestartMailserverRun
	emailsRestartMailserverRun = func() {}
	t.Cleanup(func() { emailsRestartMailserverRun = origRestart })

	origAccounts, origAccountsFile, origQuotasFile := emailsListAccountsRun, EmailsAccountsFile, EmailsQuotasFile
	emailsListAccountsRun = func() []emailQuota { return nil }
	EmailsAccountsFile, EmailsQuotasFile = filepath.Join(dir, "postfix-accounts.cf"), filepath.Join(dir, "dovecot-quotas.cf")
	resetEmailAccountsCache()
	t.Cleanup(func() {
		emailsListAccountsRun, EmailsAccountsFile, EmailsQuotasFile = origAccounts, origAccountsFile, origQuotasFile
		resetEmailAccountsCache()
	})

	origPs := emailsPodmanPsRun
	emailsPodmanPsRun = func(args ...string) (string, error) { return "", nil }
	resetMailserverStatus()
	t.Cleanup(func() { emailsPodmanPsRun = origPs; resetMailserverStatus() })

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
	e.Sessions = sessions

	mux := http.NewServeMux()
	mux.HandleFunc("GET /emails/settings", e.ServeEmailsSettings)
	mux.HandleFunc("POST /emails/settings", e.ServeEmailsSettings)
	mux.HandleFunc("POST /emails/api/update-password", e.ServeUpdatePassword)
	mux.HandleFunc("POST /emails/api/quota-set", e.ServeQuotaSet)
	mux.HandleFunc("POST /emails/api/quota-del", e.ServeQuotaDel)
	mux.HandleFunc("POST /emails/api/restrict", e.ServeRestrict)
	mux.HandleFunc("POST /emails/api/delete", e.ServeDeleteEmails)
	mux.HandleFunc("GET /emails/accounts", e.ServeEmailsAccounts)
	mux.HandleFunc("GET /emails/queue", e.ServeEmailsQueue)
	mux.HandleFunc("POST /emails/queue/action", e.ServeEmailsQueueAction)
	mux.HandleFunc("GET /emails/reports", e.ServeEmailsReports)
	mux.HandleFunc("GET /emails/reports/view", e.ServeReportsIndex)
	mux.HandleFunc("GET /emails/data/{filename}", e.ServeShowReport)
	mux.HandleFunc("GET /emails/webmail/{email}", e.ServeEmailsWebmailLink)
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

func TestIsIPv4(t *testing.T) {
	cases := map[string]bool{
		"1.2.3.4": true, "255.255.255.255": true, "0.0.0.0": true,
		"256.1.1.1": false, "1.2.3": false, "example.com": false, "": false,
	}
	for in, want := range cases {
		if got := isIPv4(in); got != want {
			t.Errorf("isIPv4(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestIsValidEmailStorageLocation(t *testing.T) {
	cases := map[string]bool{
		"":               false,
		"user_dir":       true,
		"/var/mail/":     true,
		"relative/path":  false,
		"/has/../dotdot": false,
	}
	for in, want := range cases {
		if got := isValidEmailStorageLocation(in); got != want {
			t.Errorf("isValidEmailStorageLocation(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestLoadDovecotMasterPassGeneratesAndPersistsWhenMissing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secret.key")

	orig := EmailsDovecotSecretKeyPath
	EmailsDovecotSecretKeyPath = path
	t.Cleanup(func() { EmailsDovecotSecretKeyPath = orig })

	got, err := LoadDovecotMasterPass()
	if err != nil {
		t.Fatal(err)
	}
	if got == "" {
		t.Fatal("expected a non-empty generated secret")
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("expected the generated secret persisted to disk: %v", err)
	}
	if strings.TrimSpace(string(raw)) != got {
		t.Fatalf("expected the persisted file to match the returned secret")
	}

	got2, err := LoadDovecotMasterPass()
	if err != nil {
		t.Fatal(err)
	}
	if got2 != got {
		t.Fatal("expected the second load to reuse the persisted secret")
	}
}

func TestParseAndUpdateMailserverEnvFile(t *testing.T) {
	dir := t.TempDir()
	origEnv := EmailsMailserverEnvFile
	EmailsMailserverEnvFile = filepath.Join(dir, "mailserver.env")
	t.Cleanup(func() { EmailsMailserverEnvFile = origEnv })

	os.WriteFile(EmailsMailserverEnvFile, []byte("# comment\nENABLE_CLAMAV=0\nENABLE_FAIL2BAN=1\n"), 0644)

	data, err := parseMailserverEnvFile(EmailsMailserverEnvFile)
	if err != nil {
		t.Fatal(err)
	}
	if data["ENABLE_CLAMAV"] != "0" || data["ENABLE_FAIL2BAN"] != "1" {
		t.Fatalf("unexpected parsed data: %+v", data)
	}

	if err := updateEnvVariable("ENABLE_CLAMAV", "1"); err != nil {
		t.Fatal(err)
	}
	data, _ = parseMailserverEnvFile(EmailsMailserverEnvFile)
	if data["ENABLE_CLAMAV"] != "1" {
		t.Fatalf("expected ENABLE_CLAMAV updated to 1, got %+v", data)
	}

	if err := updateEnvVariable("NONEXISTENT_KEY", "1"); err == nil {
		t.Fatal("expected an error updating a key that doesn't exist in the file")
	}
}

func TestParseEnvFileDerivesEnablePostfwdFromFileExistence(t *testing.T) {
	dir := t.TempDir()
	origEnv := EmailsMailserverEnvFile
	EmailsMailserverEnvFile = filepath.Join(dir, "mailserver.env")
	t.Cleanup(func() { EmailsMailserverEnvFile = origEnv })
	origPostfwd := PostfwdConfigPath
	PostfwdConfigPath = filepath.Join(dir, "postfwd.cf")
	t.Cleanup(func() { PostfwdConfigPath = origPostfwd })

	os.WriteFile(EmailsMailserverEnvFile, []byte("ENABLE_CLAMAV=1\n"), 0644)

	data, err := parseEnvFile()
	if err != nil {
		t.Fatal(err)
	}
	if data["ENABLE_POSTFWD"] != "0" {
		t.Fatalf("expected ENABLE_POSTFWD=0 without postfwd.cf present, got %+v", data)
	}

	os.WriteFile(PostfwdConfigPath, []byte(""), 0644)
	data, _ = parseEnvFile()
	if data["ENABLE_POSTFWD"] != "1" {
		t.Fatalf("expected ENABLE_POSTFWD=1 with postfwd.cf present, got %+v", data)
	}
}

func TestCheckMailserverStatusNotInstalled(t *testing.T) {
	dir := t.TempDir()
	origCompose := EmailsMailComposeFile
	EmailsMailComposeFile = filepath.Join(dir, "compose.yml")
	t.Cleanup(func() { EmailsMailComposeFile = origCompose })

	if got := checkMailserverStatus(); got != "not_installed" {
		t.Fatalf("expected not_installed, got %q", got)
	}
}

func TestCheckMailserverStatusRunningAndStopped(t *testing.T) {
	dir := t.TempDir()
	origCompose := EmailsMailComposeFile
	EmailsMailComposeFile = filepath.Join(dir, "compose.yml")
	t.Cleanup(func() { EmailsMailComposeFile = origCompose })
	os.WriteFile(EmailsMailComposeFile, []byte(""), 0644)

	origPs := emailsPodmanPsRun
	t.Cleanup(func() { emailsPodmanPsRun = origPs })

	emailsPodmanPsRun = func(args ...string) (string, error) { return "openadmin_mailserver\n", nil }
	if got := checkMailserverStatus(); got != "running" {
		t.Fatalf("expected running, got %q", got)
	}

	emailsPodmanPsRun = func(args ...string) (string, error) { return "", nil }
	if got := checkMailserverStatus(); got != "stopped" {
		t.Fatalf("expected stopped, got %q", got)
	}
}

func TestEmailsAPIRoutesRequireLogin(t *testing.T) {
	// Regression test: confirm these routes reject an unauthenticated
	// caller.
	e := &Emails{}
	dir := t.TempDir()
	origPath := admindb.Path
	admindb.Path = filepath.Join(dir, "users.db")
	t.Cleanup(func() { admindb.Path = origPath })

	db, err := admindb.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	sessions := auth.NewManager("test-secret", false)
	e.Sessions = sessions
	authOpts := auth.Options{}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /emails/api/update-password", auth.RequireLogin(sessions, authOpts, e.ServeUpdatePassword))
	mux.HandleFunc("POST /emails/api/delete", auth.RequireLogin(sessions, authOpts, e.ServeDeleteEmails))

	handler := auth.WithUserLoader(sessions, db)(mux)
	srv := httptest.NewServer(handler)
	defer srv.Close()

	client := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}

	resp, err := client.Post(srv.URL+"/emails/api/update-password", "application/json", strings.NewReader(`{"email":"a@b.com","password":"x"}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Fatal("expected an unauthenticated caller to be rejected, got 200")
	}

	resp, err = client.Post(srv.URL+"/emails/api/delete", "application/json", strings.NewReader(`{"emails":["a@b.com"]}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Fatal("expected an unauthenticated caller to be rejected, got 200")
	}
}

func TestServeUpdatePasswordSuccess(t *testing.T) {
	origRun := runEmailsCmd
	runEmailsCmd = func(args []string) (bool, string) { return true, "" }
	t.Cleanup(func() { runEmailsCmd = origRun })

	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)

	resp, err := client.Post(srv.URL+"/emails/api/update-password", "application/json", strings.NewReader(`{"email":"a@b.com","password":"secret"}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "Password updated.") {
		t.Fatalf("expected success message, got %s", truncate(string(body)))
	}
}

func TestServeUpdatePasswordMissingFieldsReturns400WithMessageShape(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)

	resp, err := client.Post(srv.URL+"/emails/api/update-password", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d", resp.StatusCode)
	}
	var parsed map[string]string
	if err := json.Unmarshal(body, &parsed); err != nil {
		t.Fatal(err)
	}
	if _, ok := parsed["message"]; !ok {
		t.Fatalf(`expected a "message" key (not "error"), got %s`, truncate(string(body)))
	}
}

func TestServeDeleteEmailsRequiresList(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)

	resp, err := client.Post(srv.URL+"/emails/api/delete", "application/json", strings.NewReader(`{"emails":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400, got %d: %s", resp.StatusCode, truncate(string(body)))
	}
}

func TestServeEmailsAccountsNotRunning(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)
	// compose.yml doesn't exist in the scratch dir -> not_installed.

	resp, err := client.Get(srv.URL + "/emails/accounts?output=json")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), `"status":"not_installed"`) {
		t.Fatalf("expected not_installed status, got %s", truncate(string(body)))
	}
}

func TestServeEmailsAccountsRunningListsAccounts(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)
	os.WriteFile(EmailsMailComposeFile, []byte(""), 0644)
	emailsPodmanPsRun = func(args ...string) (string, error) { return "openadmin_mailserver\n", nil }
	emailsListAccountsRun = func() []emailQuota { return []emailQuota{{Email: "a@b.com", Quota: "1024"}} }

	resp, err := client.Get(srv.URL + "/emails/accounts?output=json")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), `"email":"a@b.com"`) {
		t.Fatalf("expected the account listed, got %s", truncate(string(body)))
	}
}

func TestServeShowReportBlocksPathTraversal(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)

	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/emails/data/..%2f..%2fetc%2fpasswd", nil)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode == http.StatusOK {
		t.Fatalf("expected traversal attempt rejected, got 200: %s", truncate(string(body)))
	}
}

func TestServeShowReportServesRawFile(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)

	dir := t.TempDir()
	origDataDir := EmailsReportsDataDir
	EmailsReportsDataDir = dir
	t.Cleanup(func() { EmailsReportsDataDir = origDataDir })
	os.WriteFile(filepath.Join(dir, "2024-01-15.html"), []byte("<html>report</html>"), 0644)

	resp, err := client.Get(srv.URL + "/emails/data/2024-01-15.html")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "<html>report</html>" {
		t.Fatalf("expected raw report content, got %d: %s", resp.StatusCode, truncate(string(body)))
	}
}

func TestServeShowReportMissingFileReturns404(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)

	dir := t.TempDir()
	origDataDir := EmailsReportsDataDir
	EmailsReportsDataDir = dir
	t.Cleanup(func() { EmailsReportsDataDir = origDataDir })

	resp, err := client.Get(srv.URL + "/emails/data/nonexistent.html")
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", resp.StatusCode)
	}
}

func TestServeEmailsWebmailLinkInvalidEmailFormat(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)

	resp, err := client.Get(srv.URL + "/emails/webmail/not-an-email")
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected 500 for invalid email format, got %d", resp.StatusCode)
	}
}

func TestServeEmailsWebmailLinkNoMasterPassRedirects(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }

	resp, err := client.Get(srv.URL + "/emails/webmail/user@example.com")
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		t.Fatalf("expected a redirect when MasterPass is empty, got %d", resp.StatusCode)
	}
}

func TestServeEmailsWebmailLinkTokenFailureFlashes(t *testing.T) {
	origToken := createWebmailToken
	createWebmailToken = func(email, masterPass string) (string, bool) { return "", false }
	t.Cleanup(func() { createWebmailToken = origToken })

	e := &Emails{MasterPass: "secretpass"}
	srv, client := newEmailsTestServer(t, e)
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }

	resp, err := client.Get(srv.URL + "/emails/webmail/user@example.com")
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode < 300 || resp.StatusCode >= 400 {
		t.Fatalf("expected a redirect after token-creation failure, got %d", resp.StatusCode)
	}
}

func TestServeEmailsWebmailLinkTokenSuccessRedirectsWithToken(t *testing.T) {
	origToken := createWebmailToken
	createWebmailToken = func(email, masterPass string) (string, bool) { return "abc123", true }
	t.Cleanup(func() { createWebmailToken = origToken })

	e := &Emails{MasterPass: "secretpass"}
	srv, client := newEmailsTestServer(t, e)
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }

	resp, err := client.Get(srv.URL + "/emails/webmail/user@example.com")
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	if !strings.Contains(loc, "token=abc123") {
		t.Fatalf("expected the redirect to carry the token, got %q", loc)
	}
}

func TestServeEmailsSettingsPOSTStorageLocationRejectedWithExistingAccounts(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)
	os.WriteFile(EmailsAccountsFile, []byte("a@b.com|{SHA512-CRYPT}x|5000\n"), 0644)

	resp, err := client.PostForm(srv.URL+"/emails/settings", url.Values{
		"storage_type": {"user_dir"}, "email_storage_location": {"user_dir"},
	})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "cannot be changed when email accounts already exist") {
		t.Fatalf("expected rejection flash, got %s", truncate(string(body)))
	}
}

func TestServeEmailsSettingsPOSTStorageLocationSuccess(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)

	dir := t.TempDir()
	origAdminConfig := config.AdminConfigPath
	config.AdminConfigPath = filepath.Join(dir, "admin.ini")
	t.Cleanup(func() { config.AdminConfigPath = origAdminConfig })

	resp, err := client.PostForm(srv.URL+"/emails/settings", url.Values{
		"storage_type": {"custom"}, "email_storage_location": {"/mnt/mail/"},
	})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "storage location updated successfully") {
		t.Fatalf("expected success flash, got %s", truncate(string(body)))
	}
}

func TestServeEmailsSettingsPOSTChecklistTogglesAndRestarts(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)
	os.WriteFile(EmailsMailserverEnvFile, []byte("ENABLE_CLAMAV=0\nENABLE_FAIL2BAN=0\n"), 0644)

	// newEmailsTestServer already stubs emailsRestartMailserverRun to a
	// no-op; override it again here (after the helper, so this wins) to
	// also track whether it was actually invoked.
	restarted := false
	emailsRestartMailserverRun = func() { restarted = true }

	resp, err := client.PostForm(srv.URL+"/emails/settings", url.Values{
		"ENABLE_CLAMAV": {"1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !restarted {
		t.Fatal("expected the mailserver restart to be triggered")
	}
	if !strings.Contains(string(body), "ClamAV") {
		t.Fatalf("expected the ClamAV-specific info flash, got %s", truncate(string(body)))
	}

	data, _ := parseMailserverEnvFile(EmailsMailserverEnvFile)
	if data["ENABLE_CLAMAV"] != "1" {
		t.Fatalf("expected ENABLE_CLAMAV persisted as 1, got %+v", data)
	}
	if data["ENABLE_FAIL2BAN"] != "0" {
		t.Fatalf("expected an unchecked checkbox to be written as 0, got %+v", data)
	}
}

func TestServeEmailsSettingsPOSTRelaySavesAndKeepsComments(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)
	os.WriteFile(EmailsMailserverEnvFile, []byte("# relay\nRELAY_HOST=\nRELAY_PORT=25\n# creds\nRELAY_USER=\nRELAY_PASSWORD=\nENABLE_CLAMAV=1\n"), 0600)
	restarted := false
	emailsRestartMailserverRun = func() { restarted = true }

	resp, err := client.PostForm(srv.URL+"/emails/settings", url.Values{
		"DEFAULT_RELAY_HOST": {"[smtp.example.com]:587"},
		"RELAY_HOST":         {"smtp.example.com"},
		"RELAY_PORT":         {"587"},
		"RELAY_USER":         {"user@example.com"},
		"RELAY_PASSWORD":     {"p@ss!w0rd#%&"},
	})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if !restarted {
		t.Fatal("expected the mailserver restart to be triggered")
	}
	raw, _ := os.ReadFile(EmailsMailserverEnvFile)
	want := "# relay\nRELAY_HOST=smtp.example.com\nRELAY_PORT=587\n# creds\nRELAY_USER=user@example.com\nRELAY_PASSWORD=p@ss!w0rd#%&\nENABLE_CLAMAV=1\nDEFAULT_RELAY_HOST=[smtp.example.com]:587\n"
	if string(raw) != want {
		t.Fatalf("unexpected env file:\n%s", raw)
	}
	if st, _ := os.Stat(EmailsMailserverEnvFile); st.Mode().Perm() != 0600 {
		t.Fatalf("expected the file mode kept at 0600, got %v", st.Mode().Perm())
	}
}

func TestServeEmailsSettingsPOSTRelayRejectsBadValues(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)
	orig := "RELAY_HOST=\nRELAY_PORT=25\nRELAY_USER=\nRELAY_PASSWORD=\n"
	restarted := false
	emailsRestartMailserverRun = func() { restarted = true }

	for name, form := range map[string]url.Values{
		"newline in password": {"RELAY_HOST": {"smtp.example.com"}, "RELAY_PORT": {"587"}, "RELAY_PASSWORD": {"a\nENABLE_CLAMAV=0"}},
		"dollar in password":  {"RELAY_HOST": {"smtp.example.com"}, "RELAY_PORT": {"587"}, "RELAY_PASSWORD": {"a$HOME"}},
		"bad host":            {"RELAY_HOST": {"smtp.example.com;x"}, "RELAY_PORT": {"587"}},
		"port out of range":   {"RELAY_HOST": {"smtp.example.com"}, "RELAY_PORT": {"70000"}},
		"host without port":   {"RELAY_HOST": {"smtp.example.com"}, "RELAY_PORT": {""}},
	} {
		os.WriteFile(EmailsMailserverEnvFile, []byte(orig), 0644)
		resp, err := client.PostForm(srv.URL+"/emails/settings", form)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if raw, _ := os.ReadFile(EmailsMailserverEnvFile); string(raw) != orig {
			t.Fatalf("%s: env file changed:\n%s", name, raw)
		}
		if !strings.Contains(string(body), "Invalid") && !strings.Contains(string(body), "required") {
			t.Fatalf("%s: expected an error flash, got %s", name, truncate(string(body)))
		}
	}
	if restarted {
		t.Fatal("mailserver restarted after a rejected relay form")
	}
}

// --- Chrome-restyled page render tests -------------------------------
//
// These guard against a template silently truncating mid-render (the
// bug class this port hit earlier): each asserts 200 plus a few
// distinguishing content strings plus the literal "</html>".

func TestServeEmailsAccountsRendersHTMLNotInstalled(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)
	// compose.yml doesn't exist in the scratch dir -> not_installed.

	resp, err := client.Get(srv.URL + "/emails/accounts")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, truncate(string(body)))
	}
	for _, want := range []string{"Emails", "No emails yet.", "isn't installed", `action="/emails/install"`, "</html>"} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("expected body to contain %q, got %s", want, truncate(string(body)))
		}
	}
}

func TestServeEmailsAccountsRendersHTMLRunning(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)
	os.WriteFile(EmailsMailComposeFile, []byte(""), 0644)
	emailsPodmanPsRun = func(args ...string) (string, error) { return "openadmin_mailserver\n", nil }
	emailsListAccountsRun = func() []emailQuota { return []emailQuota{{Email: "a@b.com", Quota: "512M [10%]"}} }
	// the page lists accounts from the mailserver's file and takes the usage from the last opencli run
	os.WriteFile(EmailsAccountsFile, []byte("a@b.com|{SHA512-CRYPT}x\n"), 0644)
	cachedEmailAccounts()

	resp, err := client.Get(srv.URL + "/emails/accounts")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, truncate(string(body)))
	}
	for _, want := range []string{"emailsApp()", `"a@b.com","512M [10%]",10`, "email hosted on this server", "</html>"} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("expected body to contain %q, got %s", want, truncate(string(body)))
		}
	}
}

func TestServeEmailsAccountsShowsConnectionInfo(t *testing.T) {
	e := &Emails{PublicIP: "203.0.113.5"}
	srv, client := newEmailsTestServer(t, e)
	os.WriteFile(EmailsMailComposeFile, []byte(""), 0644)
	emailsPodmanPsRun = func(args ...string) (string, error) { return "openadmin_mailserver\n", nil }
	emailsListAccountsRun = func() []emailQuota { return []emailQuota{{Email: "a@b.com", Quota: "512M [10%]"}} }
	os.WriteFile(EmailsAccountsFile, []byte("a@b.com|{SHA512-CRYPT}x\n"), 0644)
	cachedEmailAccounts()
	get := func(q string) string {
		resp, err := client.Get(srv.URL + "/emails/accounts" + q)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return string(body)
	}

	origEnv := EmailsMailserverEnvFile
	EmailsMailserverEnvFile = filepath.Join(t.TempDir(), "mailserver.env")
	t.Cleanup(func() { EmailsMailserverEnvFile = origEnv })
	os.WriteFile(EmailsMailserverEnvFile, []byte("OVERRIDE_HOSTNAME=s2.example.com\nSSL_TYPE=manual\n"), 0644)
	body := get("?info=a@b.com")
	for _, want := range []string{"Connect a mail app", "s2.example.com", ">993<", ">465<", "SSL/TLS", `/emails/webmail/a@b.com`, "Connection info", "</html>"} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected body to contain %q, got %s", want, truncate(body))
		}
	}

	os.WriteFile(EmailsMailserverEnvFile, []byte("OVERRIDE_HOSTNAME=\nSSL_TYPE=\n"), 0644)
	body = get("?info=a@b.com")
	for _, want := range []string{"203.0.113.5", ">143<", ">587<", "No encryption"} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected body to contain %q without ssl, got %s", want, truncate(body))
		}
	}

	if body := get("?info=nobody@b.com"); strings.Contains(body, `id="emailConnInfo"`) {
		t.Fatalf("an address that isn't on this server shouldn't get the block")
	}
}

func TestEmailAccountsQuickWithoutUsageYet(t *testing.T) {
	e := &Emails{}
	newEmailsTestServer(t, e)
	ran := make(chan struct{}, 1)
	emailsListAccountsRun = func() []emailQuota { ran <- struct{}{}; return nil }
	os.WriteFile(EmailsAccountsFile, []byte("a@b.com|x\nc@d.com|x\n"), 0644)
	os.WriteFile(EmailsQuotasFile, []byte("a@b.com:2G\n"), 0644)

	accounts, fresh := emailAccountsQuick()
	if fresh || len(accounts) != 2 || accounts[0].Quota != "( - / 2G ) [0%]" || accounts[1].Quota != "( - / ~ ) [0%]" {
		t.Fatalf("got %+v fresh=%v", accounts, fresh)
	}
	select {
	case <-ran:
	case <-time.After(2 * time.Second):
		t.Fatal("usage should be refreshed in the background")
	}
}

func TestServeEmailsQueueRendersHTMLNotInstalled(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)
	// compose.yml doesn't exist in the scratch dir -> not_installed.

	resp, err := client.Get(srv.URL + "/emails/queue")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, truncate(string(body)))
	}
	for _, want := range []string{"Email queue", "isn't installed", `action="/emails/install"`, "</html>"} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("expected body to contain %q, got %s", want, truncate(string(body)))
		}
	}
}

func TestServeEmailsQueueRendersHTMLRunningEmpty(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)
	os.WriteFile(EmailsMailComposeFile, []byte(""), 0644)
	emailsPodmanPsRun = func(args ...string) (string, error) { return "openadmin_mailserver\n", nil }
	// getEmailQueue() shells out to the real podman binary directly (not
	// injectable), which isn't present in the test sandbox, so it always
	// returns a nil/empty queue here -- this still exercises the
	// "running" branch's empty-queue table rendering.

	resp, err := client.Get(srv.URL + "/emails/queue")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, truncate(string(body)))
	}
	for _, want := range []string{"queueManager()", "Queue is empty.", "</html>"} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("expected body to contain %q, got %s", want, truncate(string(body)))
		}
	}
}

func TestServeEmailsReportsRendersHTMLAllBranches(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)

	// Point at a scratch path so this test's "no reports yet" expectation
	// doesn't depend on whether the machine running the suite happens to
	// have a real reports index file on disk (newEmailsTestServer doesn't
	// scratch this path itself, unlike EmailsMailComposeFile/EmailsMailserverEnvFile).
	origIndex := EmailsReportsIndexFile
	EmailsReportsIndexFile = filepath.Join(t.TempDir(), "does-not-exist.html")
	t.Cleanup(func() { EmailsReportsIndexFile = origIndex })

	// not_installed: compose.yml missing (default scratch state).
	resp, err := client.Get(srv.URL + "/emails/reports")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, truncate(string(body)))
	}
	for _, want := range []string{"Email reports", "the mail server isn't installed", "</html>"} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("not_installed: expected body to contain %q, got %s", want, truncate(string(body)))
		}
	}

	// stopped: compose.yml present, but no matching running container.
	os.WriteFile(EmailsMailComposeFile, []byte(""), 0644)
	emailsPodmanPsRun = func(args ...string) (string, error) { return "", nil }
	resp, err = client.Get(srv.URL + "/emails/reports")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, truncate(string(body)))
	}
	for _, want := range []string{"Mail server isn't running", "</html>"} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("stopped: expected body to contain %q, got %s", want, truncate(string(body)))
		}
	}

	// running: mailserver container reports as running.
	emailsPodmanPsRun = func(args ...string) (string, error) { return "openadmin_mailserver\n", nil }
	resp, err = client.Get(srv.URL + "/emails/reports")
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, truncate(string(body)))
	}
	for _, want := range []string{"No reports yet", "Reports are generated every 24 hours.", "</html>"} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("running: expected body to contain %q, got %s", want, truncate(string(body)))
		}
	}
}

func TestServeEmailsReportsRunningWithReportsShowsIframe(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)
	os.WriteFile(EmailsMailComposeFile, []byte(""), 0644)
	emailsPodmanPsRun = func(args ...string) (string, error) { return "openadmin_mailserver\n", nil }

	dir := t.TempDir()
	origIndex := EmailsReportsIndexFile
	EmailsReportsIndexFile = filepath.Join(dir, "reports.html")
	t.Cleanup(func() { EmailsReportsIndexFile = origIndex })
	os.WriteFile(EmailsReportsIndexFile, []byte("{% extends 'base.html' %}\n\n{% block content %}\n<div>calendar</div>\n{% endblock %}"), 0644)

	resp, err := client.Get(srv.URL + "/emails/reports")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, truncate(string(body)))
	}
	if !strings.Contains(string(body), `src="/emails/reports/view"`) {
		t.Fatalf("expected an iframe pointed at /emails/reports/view once reports exist, got %s", truncate(string(body)))
	}
	if strings.Contains(string(body), "No reports yet") {
		t.Fatalf("expected the placeholder to be replaced by the iframe, got %s", truncate(string(body)))
	}
}

func TestServeReportsIndexStripsJinjaAndWraps(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)

	dir := t.TempDir()
	origIndex := EmailsReportsIndexFile
	EmailsReportsIndexFile = filepath.Join(dir, "reports.html")
	t.Cleanup(func() { EmailsReportsIndexFile = origIndex })
	os.WriteFile(EmailsReportsIndexFile, []byte("{% extends 'base.html' %}\n\n{% block content %}\n<div>calendar picker</div>\n{% endblock %}"), 0644)

	resp, err := client.Get(srv.URL + "/emails/reports/view")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, truncate(string(body)))
	}
	if strings.Contains(string(body), "{%") {
		t.Fatalf("expected leftover Jinja directives stripped, got %s", truncate(string(body)))
	}
	for _, want := range []string{"<div>calendar picker</div>", "/static/dist/output.css", "<!doctype html>"} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("expected wrapped standalone doc to contain %q, got %s", want, truncate(string(body)))
		}
	}
}

func TestServeReportsIndexMissingFileReturns404(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)

	dir := t.TempDir()
	origIndex := EmailsReportsIndexFile
	EmailsReportsIndexFile = filepath.Join(dir, "does-not-exist.html")
	t.Cleanup(func() { EmailsReportsIndexFile = origIndex })

	resp, err := client.Get(srv.URL + "/emails/reports/view")
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404, got %d", resp.StatusCode)
	}
}

func TestServeShowReportStripsJinjaWrapper(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)

	dir := t.TempDir()
	origDataDir := EmailsReportsDataDir
	EmailsReportsDataDir = dir
	t.Cleanup(func() { EmailsReportsDataDir = origDataDir })
	os.WriteFile(filepath.Join(dir, "2026-Aug-10.html"), []byte("{% extends 'base.html' %}\n\n{% block content %}\n<div>Summary Reports</div>\n{% endblock %}"), 0644)

	resp, err := client.Get(srv.URL + "/emails/data/2026-Aug-10.html")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, truncate(string(body)))
	}
	if strings.Contains(string(body), "{%") {
		t.Fatalf("expected leftover Jinja directives stripped, got %s", truncate(string(body)))
	}
	if !strings.Contains(string(body), "<div>Summary Reports</div>") {
		t.Fatalf("expected report content preserved, got %s", truncate(string(body)))
	}
}

func TestServeEmailsSettingsRendersHTMLRunning(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)
	os.WriteFile(EmailsMailComposeFile, []byte(""), 0644)
	emailsPodmanPsRun = func(args ...string) (string, error) { return "openadmin_mailserver\n", nil }
	os.WriteFile(EmailsMailserverEnvFile, []byte("ENABLE_CLAMAV=1\nRELAY_HOST=relay.example.com\n"), 0644)

	resp, err := client.Get(srv.URL + "/emails/settings")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, truncate(string(body)))
	}
	for _, want := range []string{"Email settings", "Mail server status", "Relay hosts", "relay.example.com", "</html>"} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("expected body to contain %q, got %s", want, truncate(string(body)))
		}
	}
}

func TestServeEmailsSettingsWarnsWhenEmailsModuleDisabled(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)
	os.WriteFile(EmailsMailComposeFile, []byte(""), 0644)
	emailsPodmanPsRun = func(args ...string) (string, error) { return "openadmin_mailserver\n", nil }
	origModules := ModulesConfigFilePath
	ModulesConfigFilePath = filepath.Join(t.TempDir(), "openpanel.config")
	t.Cleanup(func() { ModulesConfigFilePath = origModules })

	get := func() string {
		resp, err := client.Get(srv.URL + "/emails/settings")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return string(body)
	}

	os.WriteFile(ModulesConfigFilePath, []byte("enabled_modules=\"domains,dns\"\n"), 0644)
	body := get()
	if !strings.Contains(body, "the Emails module is disabled") {
		t.Fatal("expected the Emails module warning")
	}
	for _, want := range []string{"hourly email limits set on plans", "IMAP and POP3 are disabled", "Rspamd, Amavis and ClamAV are all off"} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected %q in the page", want)
		}
	}
	os.WriteFile(ModulesConfigFilePath, []byte("enabled_modules=\"domains,emails\"\n"), 0644)
	if strings.Contains(get(), "the Emails module is disabled") {
		t.Fatal("expected no warning with the Emails module enabled")
	}
}

func TestServeEmailsInstallStatusIdle(t *testing.T) {
	dir := t.TempDir()
	origLog, origPID := EmailsInstallLogPath, EmailsInstallPIDFile
	EmailsInstallLogPath, EmailsInstallPIDFile = dir+"/log", dir+"/pid"
	t.Cleanup(func() { EmailsInstallLogPath, EmailsInstallPIDFile = origLog, origPID })

	rec := httptest.NewRecorder()
	(&Emails{}).ServeEmailsInstallStatus(rec, httptest.NewRequest(http.MethodGet, "/emails/install/status", nil))
	if !strings.Contains(rec.Body.String(), `"status":"idle"`) {
		t.Fatalf("expected idle status, got %s", rec.Body.String())
	}
}

func TestServeEmailsInstallStartsOnce(t *testing.T) {
	dir := t.TempDir()
	origLog, origPID, origRun := EmailsInstallLogPath, EmailsInstallPIDFile, emailsInstallRun
	EmailsInstallLogPath, EmailsInstallPIDFile = dir+"/log", dir+"/pid"
	started := 0
	emailsInstallRun = func() error { started++; return nil }
	t.Cleanup(func() { EmailsInstallLogPath, EmailsInstallPIDFile, emailsInstallRun = origLog, origPID, origRun })

	rec := httptest.NewRecorder()
	(&Emails{}).ServeEmailsInstall(rec, httptest.NewRequest(http.MethodPost, "/emails/install", nil))
	if started != 1 || !strings.Contains(rec.Body.String(), `"success":true`) {
		t.Fatalf("expected the install to start, got %d %s", started, rec.Body.String())
	}
}

func TestCachedEmailAccountsReusesUntilTheAccountFilesChange(t *testing.T) {
	e := &Emails{}
	newEmailsTestServer(t, e)
	calls := 0
	emailsListAccountsRun = func() []emailQuota { calls++; return []emailQuota{{Email: "a@b.com"}} }
	os.WriteFile(EmailsAccountsFile, []byte("a@b.com|x|1\n"), 0644)

	cachedEmailAccounts()
	cachedEmailAccounts()
	if calls != 1 {
		t.Fatalf("expected one container call while nothing changed, got %d", calls)
	}

	// an account added from the user panel shows up straight away
	os.WriteFile(EmailsAccountsFile, []byte("a@b.com|x|1\nc@d.com|y|2\n"), 0644)
	cachedEmailAccounts()
	if calls != 2 {
		t.Fatalf("expected a refetch after the account file changed, got %d", calls)
	}

	os.WriteFile(EmailsQuotasFile, []byte("a@b.com:1G\n"), 0644)
	cachedEmailAccounts()
	if calls != 3 {
		t.Fatalf("expected a refetch after the quota file changed, got %d", calls)
	}
}

func TestServeEmailsAccountsFallsBackToTheAccountFileWhenStopped(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)
	os.WriteFile(EmailsMailComposeFile, []byte(""), 0644)
	emailsPodmanPsRun = func(args ...string) (string, error) { return "", nil }
	emailsListAccountsRun = func() []emailQuota { t.Fatal("the container must not be asked while it's down"); return nil }
	os.WriteFile(EmailsAccountsFile, []byte("a@b.com|{SHA512-CRYPT}x|5000\n"), 0644)

	resp, err := client.Get(srv.URL + "/emails/accounts?output=json")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, want := range []string{`"email":"a@b.com"`, `"from_file":true`, `"status":"stopped"`} {
		if !strings.Contains(string(body), want) {
			t.Fatalf("expected %s in %s", want, body)
		}
	}
}

func TestChangesEmailAccounts(t *testing.T) {
	for args, want := range map[string]bool{
		"opencli email-setup email add a@b.com pw": true,
		"opencli email-setup email del a@b.com":    true,
		"opencli email-setup quota set a@b.com 1G": true,
		"opencli email-setup quota del a@b.com":    true,
		"opencli email-setup email update a@b.com": false,
		"opencli email-setup email restrict add":   false,
		"opencli email-setup email list":           false,
	} {
		if got := changesEmailAccounts(strings.Fields(args)); got != want {
			t.Errorf("%s: got %v, want %v", args, got, want)
		}
	}
}

func TestQueueReasonSummary(t *testing.T) {
	for in, want := range map[string]string{
		"host gmail-smtp-in.l.google.com[142.250.1.27] said: 421-4.7.28 Gmail has detected an unusual rate of mail (in reply to end of DATA command)": "421-4.7.28 Gmail has detected an unusual rate of mail (gmail-smtp-in.l.google.com)",
		"connect to mx.example.com[203.0.113.9]:25: Connection timed out":                                                                             "Connection timed out (mx.example.com)",
		"delivery temporarily suspended: lost connection with x[1.2.3.4]":                                                                             "delivery temporarily suspended: lost connection with x[1.2.3.4]",
		"": "",
	} {
		if got := queueReasonSummary(in); got != want {
			t.Fatalf("%q:\n got %q\nwant %q", in, got, want)
		}
	}
}

func TestServeEmailsQueueSortsAndShowsDetails(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)
	os.WriteFile(EmailsMailComposeFile, []byte(""), 0644)
	emailsPodmanPsRun = func(args ...string) (string, error) { return "openadmin_mailserver\n", nil }
	origLoad, origHeaders := loadEmailQueueRows, queueMessageHeaders
	t.Cleanup(func() { loadEmailQueueRows, queueMessageHeaders = origLoad, origHeaders; invalidateEmailQueueCache() })
	invalidateEmailQueueCache()
	loadEmailQueueRows = func() []queueRow {
		return queueRowsFrom([]map[string]interface{}{
			{"queue_id": "AAA111", "queue_name": "deferred", "sender": "z@a.com", "message_size": float64(2048), "arrival_time": float64(100),
				"recipients": []interface{}{map[string]interface{}{"address": "x@gmail.com", "delay_reason": "connect to mx.gmail.com[1.2.3.4]:25: Connection timed out"}}},
			{"queue_id": "BBB222", "queue_name": "active", "sender": "a@a.com", "message_size": float64(512000), "arrival_time": float64(200),
				"recipients": []interface{}{map[string]interface{}{"address": "y@b.com"}}},
		})
	}
	queueMessageHeaders = func(id string) string { return "Subject: hello " + id }
	get := func(q string) string {
		resp, err := client.Get(srv.URL + "/emails/queue" + q)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return string(body)
	}

	body := get("?sort=size&direction=desc")
	if a, b := strings.Index(body, ">BBB222<"), strings.Index(body, ">AAA111<"); a < 0 || b < 0 || a > b {
		t.Fatalf("size desc should list BBB222 first: %d %d", a, b)
	}
	for _, want := range []string{"Connection timed out (mx.gmail.com)", `href="/emails/queue?view=AAA111"`, "sort=reason", "1 active", "1 deferred", "</html>"} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in %s", want, truncate(body))
		}
	}
	body = get("?view=AAA111")
	for _, want := range []string{`aria-label="Queued message AAA111"`, "Subject: hello AAA111", "connect to mx.gmail.com[1.2.3.4]:25: Connection timed out", "Retry now"} {
		if !strings.Contains(body, want) {
			t.Fatalf("details missing %q in %s", want, truncate(body))
		}
	}
	if body = get("?view=GONE999"); !strings.Contains(body, "no longer in the queue") {
		t.Fatalf("a message that left the queue should say so")
	}
}

func TestServeEmailsQueuePagesSearchesAndFilters(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)
	os.WriteFile(EmailsMailComposeFile, []byte(""), 0644)
	emailsPodmanPsRun = func(args ...string) (string, error) { return "openadmin_mailserver\n", nil }
	origLoad := loadEmailQueueRows
	t.Cleanup(func() { loadEmailQueueRows = origLoad; invalidateEmailQueueCache() })
	invalidateEmailQueueCache()
	loads := 0
	loadEmailQueueRows = func() []queueRow {
		loads++
		rows := make([]queueRow, 0, 250)
		for i := 0; i < 250; i++ {
			q := "hold"
			if i%5 == 0 {
				q = "deferred"
			}
			rows = append(rows, queueRow{ID: fmt.Sprintf("ID%05d", i), Queue: q, Sender: "no-reply@ex.com", Arrival: int64(i),
				Recipients: []queueRecipient{{Address: fmt.Sprintf("u%d@gmail.com", i)}, {Address: "other@gmail.com"}}})
		}
		return rows
	}
	get := func(q string) string {
		resp, err := client.Get(srv.URL + "/emails/queue" + q)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return string(body)
	}
	body := get("")
	// inline handlers resolve names against document first, so a bare URL there is document.URL, not the constructor
	if !strings.Contains(body, "new window.URL(window.location.href)") {
		t.Fatalf("Refresh must build its link with window.URL")
	}
	if n := strings.Count(body, `href="/emails/queue?view=`); n != 2*emailQueuePageSize {
		t.Fatalf("first page should hold %d messages (2 links each), got %d links", emailQueuePageSize, n)
	}
	for _, want := range []string{"<b>250</b> messages", "50 deferred", "200 hold", "1–100 of 250", "page 1 of 3", "page=2"} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q", want)
		}
	}
	if strings.Contains(body, "other@gmail.com&#10;") || strings.Contains(body, "includes(searchQuery") {
		t.Fatalf("recipients must not be inlined per row")
	}
	if body = get("?page=3"); !strings.Contains(body, "201–250 of 250") || !strings.Contains(body, ">ID00249<") {
		t.Fatalf("last page")
	}
	if body = get("?q=u42@gmail"); !strings.Contains(body, ">ID00042<") || strings.Contains(body, ">ID00043<") || !strings.Contains(body, "1 matching") {
		t.Fatalf("search by recipient")
	}
	if body = get("?queue=deferred&sort=id&direction=desc"); !strings.Contains(body, "50 matching") || strings.Index(body, ">ID00245<") > strings.Index(body, ">ID00240<") || !strings.Contains(body, "queue=deferred") {
		t.Fatalf("queue filter keeps sort and filter in links")
	}
	if loads != 1 {
		t.Fatalf("postqueue should be read once and cached, read %d times", loads)
	}
	if get("?refresh=1"); loads != 2 {
		t.Fatalf("refresh=1 should read the queue again, read %d times", loads)
	}
}

func TestEmailConfigurationFiles(t *testing.T) {
	conn := emailConnInfo{Address: "info@ex.com", Host: "s1.example.com", IMAPPort: 993, POP3Port: 995, SMTPPort: 465, Security: "SSL/TLS", SSL: true}
	tb, name, mime, ok := emailConfigurationFile("thunderbird", "info@ex.com", conn)
	if !ok || name != "info_thunderbird_profile.txt" || mime != "text/plain" || !strings.Contains(tb, "IncomingServer=s1.example.com\nIncomingProtocol=IMAP\nIncomingPort=993\nIncomingSecurity=SSL/TLS") || !strings.Contains(tb, "OutgoingPort=465") {
		t.Fatalf("thunderbird: %q", tb)
	}
	ol, name, _, ok := emailConfigurationFile("outlook", "info@ex.com", conn)
	if !ok || name != "info_outlook_profile.txt" || !strings.Contains(ol, "Outgoing Server (SMTP): s1.example.com\nPort: 465\nEncryption: SSL/TLS") {
		t.Fatalf("outlook: %q", ol)
	}
	ap, name, mime, ok := emailConfigurationFile("apple", "info@ex.com", conn)
	if !ok || name != "info_apple_mail.mobileconfig" || mime != "application/x-apple-aspen-config" || !strings.Contains(ap, "<key>IncomingMailServerUseSSL</key>\n                <true />") || !strings.Contains(ap, "<integer>993</integer>") || !strings.Contains(ap, "s1.example.com.ex.com.") {
		t.Fatalf("apple: %q", ap)
	}
	if _, _, _, ok := emailConfigurationFile("evil", "info@ex.com", conn); ok {
		t.Fatalf("unknown types must be refused")
	}
}

func TestServeEmailsWebmailLinkGolubRedirectsToSSO(t *testing.T) {
	origClient, origToken := runningWebmailClient, createGolubToken
	runningWebmailClient = func() string { return "golub" }
	createGolubToken = func(email string) (string, bool) { return "gtok", true }
	t.Cleanup(func() { runningWebmailClient, createGolubToken = origClient, origToken })

	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }

	resp, err := client.Get(srv.URL + "/emails/webmail/user@example.com")
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	resp.Body.Close()
	if loc := resp.Header.Get("Location"); !strings.HasSuffix(loc, "/sso?token=gtok") || strings.Contains(loc, "//sso") {
		t.Fatalf("expected a golub SSO redirect, got %q", loc)
	}
}

func TestGolubSSOTokenSignsPayload(t *testing.T) {
	secret := strings.Repeat("k", 64)
	now := time.Unix(1700000000, 0)
	token, err := golubSSOToken(secret, "ana@example.com", now)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		t.Fatalf("token %q", token)
	}
	payload, _ := base64.RawURLEncoding.DecodeString(parts[0])
	f := strings.Split(string(payload), "|")
	if len(f) != 5 || f[0] != "ana@example.com" || f[1] != strconv.FormatInt(now.Add(golubTokenTTL).Unix(), 10) {
		t.Fatalf("payload %q", payload)
	}
	m := hmac.New(sha256.New, []byte(secret))
	m.Write(payload)
	if parts[1] != base64.RawURLEncoding.EncodeToString(m.Sum(nil)) {
		t.Fatal("bad signature")
	}
	if _, err := golubSSOToken("short", "ana@example.com", now); err == nil {
		t.Fatal("short key accepted")
	}
}

func TestServeEmailsSettingsWarnsWhenHostnameMissing(t *testing.T) {
	e := &Emails{}
	srv, client := newEmailsTestServer(t, e)
	os.WriteFile(EmailsMailComposeFile, []byte(""), 0644)
	emailsPodmanPsRun = func(args ...string) (string, error) { return "openadmin_mailserver\n", nil }

	get := func() string {
		resp, err := client.Get(srv.URL + "/emails/settings")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return string(body)
	}

	const warning = "The mail server has no hostname"
	for _, env := range []string{"ENABLE_CLAMAV=1\n", "OVERRIDE_HOSTNAME=\n", "OVERRIDE_HOSTNAME=\"\"\n"} {
		os.WriteFile(EmailsMailserverEnvFile, []byte(env), 0644)
		if !strings.Contains(get(), warning) {
			t.Fatalf("expected the hostname warning with %q", env)
		}
	}
	os.WriteFile(EmailsMailserverEnvFile, []byte("OVERRIDE_HOSTNAME=panel.example.com\n"), 0644)
	if strings.Contains(get(), warning) {
		t.Fatal("expected no warning with a hostname set")
	}
	// an env file that can't be read says nothing about the hostname
	os.Remove(EmailsMailserverEnvFile)
	if strings.Contains(get(), warning) {
		t.Fatal("expected no warning without mailserver.env")
	}
}

func stubWebmailDNS(t *testing.T, domainOut string, missing bool) {
	origRun, origMissing := webmailDomainRun, webmailHostMissing
	webmailDomainRun = func() (string, error) { return domainOut, nil }
	webmailHostMissing = func(string) bool { return missing }
	webmailDNSCache.Lock()
	webmailDNSCache.m = map[string]webmailDNSEntry{}
	webmailDNSCache.Unlock()
	t.Cleanup(func() { webmailDomainRun, webmailHostMissing = origRun, origMissing })
}

func TestWebmailLinkBaseFallsBackWithoutDNS(t *testing.T) {
	stubWebmailDNS(t, "webmail.example.com/\n", true)
	if got := webmailLinkBase("203.0.113.5"); got != "http://203.0.113.5:8080/" {
		t.Fatalf("expected the ip fallback, got %q", got)
	}
	if got := getWebmailDomain("203.0.113.5"); got != "https://webmail.example.com/" {
		t.Fatalf("the settings page must keep showing the domain, got %q", got)
	}
}

func TestWebmailLinkBaseKeepsResolvingDomain(t *testing.T) {
	stubWebmailDNS(t, "webmail.example.com/\n", false)
	if got := webmailLinkBase("203.0.113.5"); got != "https://webmail.example.com/" {
		t.Fatalf("expected the domain, got %q", got)
	}
}

func TestGetWebmailDomainNoDomainIsFullURL(t *testing.T) {
	stubWebmailDNS(t, "", true)
	if got := getWebmailDomain("203.0.113.5"); got != "http://203.0.113.5:8080/" {
		t.Fatalf("expected a full url, got %q", got)
	}
}

func TestServeEmailsWebmailLinkFallsBackToIP(t *testing.T) {
	stubWebmailDNS(t, "webmail.example.com/\n", true)
	origToken := createWebmailToken
	createWebmailToken = func(email, masterPass string) (string, bool) { return "abc123", true }
	t.Cleanup(func() { createWebmailToken = origToken })

	e := &Emails{MasterPass: "secretpass", PublicIP: "203.0.113.5"}
	srv, client := newEmailsTestServer(t, e)
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }

	resp, err := client.Get(srv.URL + "/emails/webmail/user@example.com")
	if err != nil {
		t.Fatal(err)
	}
	io.ReadAll(resp.Body)
	resp.Body.Close()
	if loc := resp.Header.Get("Location"); loc != "http://203.0.113.5:8080/autologin.php?token=abc123" {
		t.Fatalf("expected the ip fallback, got %q", loc)
	}
}
