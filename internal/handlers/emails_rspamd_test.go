package handlers

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type rspamdFake struct {
	*httptest.Server
	last  *http.Request
	calls int
}

func setupRspamd(t *testing.T, env string) (*rspamdFake, *int) {
	t.Helper()
	fake := &rspamdFake{}
	fake.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ping" {
			_, _ = io.WriteString(w, "pong\r\n")
			return
		}
		fake.last, fake.calls = r.Clone(r.Context()), fake.calls+1
		http.SetCookie(w, &http.Cookie{Name: "x", Value: "y"})
		_, _ = io.WriteString(w, "rspamd "+r.URL.Path)
	}))
	t.Cleanup(fake.Close)

	dir := t.TempDir()
	oldEnv, oldCompose, oldFile, oldAddr, oldRestart, oldApply, oldPs := EmailsMailserverEnvFile, EmailsMailComposeFile, rspamdControllerFile, rspamdAddr, emailsRestartMailserverRun, rspamdApplyPasswordRun, emailsPodmanPsRun
	t.Cleanup(func() {
		EmailsMailserverEnvFile, EmailsMailComposeFile, rspamdControllerFile, rspamdAddr, emailsRestartMailserverRun, rspamdApplyPasswordRun, emailsPodmanPsRun = oldEnv, oldCompose, oldFile, oldAddr, oldRestart, oldApply, oldPs
		resetMailserverStatus()
	})
	EmailsMailserverEnvFile = filepath.Join(dir, "mailserver.env")
	EmailsMailComposeFile = filepath.Join(dir, "compose.yml")
	rspamdControllerFile = filepath.Join(dir, "rspamd", "override.d", "worker-controller.inc")
	rspamdAddr = fake.URL
	oldAccounts := EmailsAccountsFile
	t.Cleanup(func() { EmailsAccountsFile = oldAccounts })
	EmailsAccountsFile = filepath.Join(dir, "postfix-accounts.cf")
	if err := os.WriteFile(EmailsAccountsFile, []byte("info@example.com|{SHA512-CRYPT}x|1002\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	restarts := 0
	emailsRestartMailserverRun = func() { restarts++ }
	rspamdApplyPasswordRun = func() error { return nil }
	emailsPodmanPsRun = func(...string) (string, error) { return emailsMailserverContainerName + "\n", nil }
	resetMailserverStatus()
	if err := os.WriteFile(EmailsMailserverEnvFile, []byte(env), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(EmailsMailComposeFile, []byte("services:\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return fake, &restarts
}

func writeController(t *testing.T, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(rspamdControllerFile), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rspamdControllerFile, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestReadRspamdPassword(t *testing.T) {
	setupRspamd(t, "")
	for name, c := range map[string]struct {
		file, want string
		set        bool
	}{
		"plain":                    {`password = "abc";`, "abc", true},
		"enable password wins":     {"password = \"ro\";\nenable_password = \"rw\";", "rw", true},
		"hash":                     {`password = "$2$aa$bb";`, "", true},
		"plain with hashed enable": {"password = \"ro\";\nenable_password = \"$2$aa$bb\";", "", true},
		"commented out":            {`# password = "abc";`, "", false},
		"other settings":           {`count = 1;`, "", false},
	} {
		writeController(t, c.file)
		got, set, err := readRspamdPassword()
		if err != nil || got != c.want || set != c.set {
			t.Errorf("%s: got %q %v %v, want %q %v", name, got, set, err, c.want, c.set)
		}
	}
}

func TestEnsureRspamdPasswordKeepsSettings(t *testing.T) {
	setupRspamd(t, "")
	writeController(t, "count = 2;")
	if created, err := ensureRspamdPassword(); err != nil || !created {
		t.Fatalf("created %v, %v", created, err)
	}
	raw, _ := os.ReadFile(rspamdControllerFile)
	if !strings.Contains(string(raw), "count = 2;") {
		t.Fatalf("the settings in the file are gone: %s", raw)
	}
	first, _, _ := readRspamdPassword()
	if len(first) != 48 {
		t.Fatalf("password %q", first)
	}
	if created, _ := ensureRspamdPassword(); created {
		t.Fatal("made a second password")
	}
}

func TestRspamdTurnOnAndOff(t *testing.T) {
	srv, client := newEmailsTestServer(t, &Emails{})
	_, restarts := setupRspamd(t, "ENABLE_RSPAMD=0\nRSPAMD_LEARN=0\nENABLE_AMAVIS=1\nENABLE_SPAMASSASSIN=1\nENABLE_OPENDKIM=1\nENABLE_OPENDMARC=1\nENABLE_POLICYD_SPF=1\n")
	post := func(action string) int {
		resp, err := client.PostForm(srv.URL+"/emails/rspamd", url.Values{"action": {action}})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	check := func(want map[string]string) {
		t.Helper()
		env, err := parseEnvFile()
		if err != nil {
			t.Fatal(err)
		}
		for k, v := range want {
			if env[k] != v {
				t.Errorf("%s=%s, want %s", k, env[k], v)
			}
		}
	}
	post("enable")
	check(map[string]string{"ENABLE_RSPAMD": "1", "RSPAMD_LEARN": "1", "ENABLE_AMAVIS": "0", "ENABLE_SPAMASSASSIN": "0", "ENABLE_OPENDMARC": "0", "ENABLE_POLICYD_SPF": "0", "ENABLE_OPENDKIM": "1"})
	if p, _, _ := readRspamdPassword(); p == "" {
		t.Error("no password after turning it on")
	}
	post("disable")
	check(map[string]string{"ENABLE_RSPAMD": "0", "RSPAMD_LEARN": "0", "ENABLE_OPENDMARC": "1", "ENABLE_POLICYD_SPF": "1", "ENABLE_OPENDKIM": "1"})
	if *restarts != 2 {
		t.Errorf("%d restarts, want 2", *restarts)
	}
	if code := post("other"); code != http.StatusBadRequest {
		t.Errorf("unknown action: %d", code)
	}
}

func TestRspamdPageStates(t *testing.T) {
	srv, client := newEmailsTestServer(t, &Emails{})
	fake, _ := setupRspamd(t, "ENABLE_RSPAMD=0\n")
	page := func() string {
		resp, err := client.Get(srv.URL + "/emails/rspamd")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if !strings.Contains(string(b), "</html>") {
			t.Fatal("page is cut off")
		}
		return string(b)
	}
	if p := page(); !strings.Contains(p, "Turn on Rspamd") || strings.Contains(p, "<iframe") {
		t.Error("off page is wrong")
	}
	_ = os.WriteFile(EmailsMailserverEnvFile, []byte("ENABLE_RSPAMD=1\n"), 0o644)
	// on from an install without a password: it's made and loaded first
	if p := page(); !strings.Contains(p, `id="rspamd-starting"`) {
		t.Error("no starting page while the password is loaded")
	}
	if p := page(); !strings.Contains(p, `src="/emails/rspamd/gui/"`) {
		t.Error("no interface when it's on")
	}
	fake.Close()
	if p := page(); !strings.Contains(p, `id="rspamd-starting"`) {
		t.Error("no starting page while Rspamd doesn't answer")
	}
	_ = os.Remove(EmailsAccountsFile)
	if p := page(); !strings.Contains(p, "No email accounts yet") {
		t.Error("no message for a mail server without mailboxes")
	}
	emailsPodmanPsRun = func(...string) (string, error) { return "", nil }
	resetMailserverStatus()
	if p := page(); !strings.Contains(p, "The mail server is stopped") {
		t.Error("no message for a stopped mail server")
	}
	_ = os.Remove(EmailsMailComposeFile)
	resetMailserverStatus()
	if p := page(); !strings.Contains(p, "isn't installed") {
		t.Error("no message without a mail server")
	}
}

func TestRspamdGUIProxy(t *testing.T) {
	fake, _ := setupRspamd(t, "ENABLE_RSPAMD=1\n")
	writeController(t, `password = "secret";`)
	req := httptest.NewRequest("GET", "http://panel:2087/emails/rspamd/gui/js/main.js?v=3", nil)
	req.Header.Set("Cookie", "session=admin")
	req.Header.Set("Password", "null")
	req.Header.Set("File", "/etc/shadow")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec := httptest.NewRecorder()
	(&Emails{}).ServeRspamdGUI(rec, req)
	if rec.Code != 200 || rec.Body.String() != "rspamd /js/main.js" {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	h := fake.last.Header
	if h.Get("Password") != "secret" || h.Get("Cookie") != "" || h.Get("File") != "" {
		t.Errorf("headers sent to Rspamd: %v", h)
	}
	if fake.last.URL.RawQuery != "v=3" {
		t.Errorf("query %q", fake.last.URL.RawQuery)
	}
	if rec.Header().Get("Set-Cookie") != "" || !strings.Contains(rec.Header().Get("Content-Security-Policy"), "frame-ancestors 'self'") {
		t.Errorf("headers sent to the browser: %v", rec.Header())
	}
}

func TestRspamdGUIRefusesOtherSites(t *testing.T) {
	fake, _ := setupRspamd(t, "ENABLE_RSPAMD=1\n")
	for _, c := range []struct{ method, header, value string }{
		{"GET", "Sec-Fetch-Site", "cross-site"},
		{"GET", "Sec-Fetch-Site", "same-site"},
		{"POST", "Sec-Fetch-Site", "cross-site"},
		{"POST", "Origin", "https://evil.example"},
	} {
		req := httptest.NewRequest(c.method, "http://panel:2087/emails/rspamd/gui/historyreset", nil)
		req.Header.Set(c.header, c.value)
		rec := httptest.NewRecorder()
		(&Emails{}).ServeRspamdGUI(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%s with %s %s: %d", c.method, c.header, c.value, rec.Code)
		}
	}
	if fake.calls != 0 {
		t.Errorf("%d requests reached Rspamd", fake.calls)
	}
}

func TestRspamdLearnFollowsSettingsSwitch(t *testing.T) {
	srv, client := newEmailsTestServer(t, &Emails{})
	setupRspamd(t, "ENABLE_RSPAMD=1\nRSPAMD_LEARN=0\n")
	save := func(v string) string {
		resp, err := client.PostForm(srv.URL+"/emails/settings", url.Values{"ENABLE_RSPAMD": {v}, "ENABLE_IMAP": {"1"}})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		env, _ := parseEnvFile()
		return env["RSPAMD_LEARN"]
	}
	if got := save("1"); got != "0" {
		t.Errorf("saving without a change set RSPAMD_LEARN to %s", got)
	}
	save("0")
	if got := save("1"); got != "1" {
		t.Errorf("turning Rspamd on left RSPAMD_LEARN at %s", got)
	}
}

func TestRspamdGUIAddsStylesToPageOnly(t *testing.T) {
	setupRspamd(t, "ENABLE_RSPAMD=1\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		} else {
			w.Header().Set("Content-Type", "application/json")
		}
		_, _ = io.WriteString(w, "<head></head><body>")
	}))
	defer srv.Close()
	rspamdAddr = srv.URL
	get := func(path string) string {
		rec := httptest.NewRecorder()
		(&Emails{}).ServeRspamdGUI(rec, httptest.NewRequest("GET", "http://panel:2087/emails/rspamd/gui"+path, nil))
		return rec.Body.String()
	}
	if p := get("/"); !strings.Contains(p, "#preloader") || !strings.HasSuffix(p, "</head><body>") {
		t.Errorf("page: %s", p)
	}
	if p := get("/stat"); p != "<head></head><body>" {
		t.Errorf("data changed: %s", p)
	}
}

func TestRspamdServerListOnlyInACluster(t *testing.T) {
	if rspamdCluster() != nil {
		t.Fatal("a server that isn't in a cluster got a list of servers")
	}
}

func TestRspamdOnMakesThePasswordForTheCluster(t *testing.T) {
	setupRspamd(t, "ENABLE_RSPAMD=1\n")
	loaded := 0
	rspamdApplyPasswordRun = func() error { loaded++; return nil }
	if RspamdOn() {
		t.Error("ready while Rspamd restarts with the new password")
	}
	if p, _, _ := readRspamdPassword(); p == "" || loaded != 1 {
		t.Errorf("password %q, loaded %d times", p, loaded)
	}
	if !RspamdOn() || loaded != 1 {
		t.Error("not ready on the next ask")
	}
}

func TestRspamdNotApplied(t *testing.T) {
	setupRspamd(t, "ENABLE_RSPAMD=1\n")
	old, env := rspamdContainerEnvRun, "ENABLE_CLAMAV=0\nENABLE_RSPAMD=0\n"
	rspamdContainerEnvRun = func() (string, error) { return env, nil }
	t.Cleanup(func() { rspamdContainerEnvRun = old })
	if rspamdNotApplied() {
		t.Error("the restart is still under way")
	}
	past := time.Now().Add(-time.Hour)
	if err := os.Chtimes(EmailsMailserverEnvFile, past, past); err != nil {
		t.Fatal(err)
	}
	if !rspamdNotApplied() {
		t.Error("container with the old settings isn't noticed")
	}
	env = "ENABLE_RSPAMD=1\n"
	if rspamdNotApplied() {
		t.Error("container has the new settings")
	}
}
