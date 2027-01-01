package handlers

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"maps"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"openadmin/internal/activity"
	"openadmin/internal/auth"
	"openadmin/internal/config"
)

func wantHas(t *testing.T, what, text string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(text, p) {
			t.Fatalf("%s has no %q:\n%s", what, p, text)
		}
	}
}

func wantJob(t *testing.T, name, state, text string) {
	t.Helper()
	if j := setupJobList()[name]; j.State != state || !strings.Contains(j.Text, text) {
		t.Fatalf("job %s: want %s %q, got %+v", name, state, text, j)
	}
}

// --- who gets the page and where it starts ---

func TestSetupStartsOnTheRightStep(t *testing.T) {
	e := newSetupEnv(t, "Community")
	p := e.page()
	if p.State.Step != "license" || p.Options.First != "license" || p.Options.Enterprise {
		t.Fatalf("Community starts on the license: %+v", p.State)
	}
	if done, all := setupProgress(p.State); done != 0 || all != 10 {
		t.Fatalf("nothing is done yet: %d of %d", done, all)
	}
	chromeSite.LicenseType = "Enterprise"
	p = e.page()
	if p.State.Step != "server" || !p.Options.Enterprise {
		t.Fatalf("Enterprise starts on the server: %+v", p.State)
	}
	if done, _ := setupProgress(p.State); done != 1 {
		t.Fatalf("the license is done on Enterprise, got %d", done)
	}
}

func TestSetupIsNotForResellersOrVisitors(t *testing.T) {
	e := newSetupEnv(t, "Enterprise")
	e.c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	e.get("/as/reseller")
	resp, err := e.c.Get(e.srv.URL + "/onboarding")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/dashboard" {
		t.Fatalf("a reseller goes to the dashboard, got %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
	if code, _ := e.save("services", "done", map[string]string{"dns": "1"}); code != http.StatusForbidden {
		t.Fatalf("a reseller can't save, got %d", code)
	}
	for _, p := range []string{"close", "hide", "finish", "license", "dns", "domain/retry", "join", "ptr", "2fa", "brand", "test-email", "test-backup", "import", "billing"} {
		if code, _ := e.post("/onboarding/"+p, url.Values{}); code != http.StatusForbidden {
			t.Errorf("a reseller got %d from %s", code, p)
		}
	}
	for _, p := range []string{"status", "backups?panel=cpanel"} {
		if code, _ := e.get("/onboarding/" + p); code != http.StatusForbidden {
			t.Errorf("a reseller got %d from %s", code, p)
		}
	}
	e.c.Jar = nil
	if code, _ := e.save("services", "done", nil); code != http.StatusSeeOther {
		t.Fatalf("a visitor goes to the login, got %d", code)
	}
}

func TestSetupPageOffers(t *testing.T) {
	e := newSetupEnv(t, "Community")
	p := e.page()
	if strings.Contains(strings.Join(p.Options.Webservers, " "), "litespeed ") || len(p.Options.Webservers) != 4 {
		t.Fatalf("four webservers and never LiteSpeed: %v", p.Options.Webservers)
	}
	if len(p.Options.PHP) != 3 || p.Options.PHP[0].Version != "8.5" || p.Options.PHP[0].Until != "2099-12-31" || p.Options.PHP[2].Until != "" {
		t.Fatalf("PHP newest first, the old one without a date: %+v", p.Options.PHP)
	}
	if len(p.Options.Plans) != 2 || p.Options.Plans[0]["name"] != "Standard plan" {
		t.Fatalf("plans: %v", p.Options.Plans)
	}
	want := map[string]map[string]string{
		"services": {"dns": "1", "mail": "", "ftp": "", "gavran": ""}, "security": {"firewall": "1", "crowdsec": "", "ssh": "", "scanner": "", "fixes": "1", "features": "1", "twofa": ""},
		"notifications": {"via": "smtp", "port": "587", "logins": "1", "changes": "", "resources": "1"}, "defaults": {"webserver": "apache", "database": "mariadb", "php": "8.5", "wizard": "1"},
		"look": {"theme": "default", "brand": "", "own_theme": ""}, "languages": {"installed": "en-us", "default": "en"}, "finish": {"share": "1"},
	}
	for step, vals := range want {
		for k, v := range vals {
			if got := p.Form[step][k]; got != v {
				t.Errorf("%s.%s starts with %q, want %q", step, k, got, v)
			}
		}
	}
	if _, body := e.get("/onboarding"); !strings.Contains(body, "Let&#39;s get your server ready") && !strings.Contains(body, "Let's get your server ready") {
		t.Fatal("no title on the page")
	}
	if _, body := e.get("/onboarding?next=//evil.example.com"); strings.Contains(body, "evil.example.com") {
		t.Fatal("next must stay on this server")
	}
}

// --- state: F5, another browser, going back ---

func TestSetupContinuesWhereItStopped(t *testing.T) {
	e := newSetupEnv(t, "Enterprise")
	e.save("server", "skip", nil)
	if code, _ := e.save("backups", "draft", map[string]string{"mode": "admin", "to": "ssh", "host": "backup.example.com", "password": "secret-1", "token": "secret-2", "nonsense": "x"}); code != http.StatusOK {
		t.Fatal("draft not saved")
	}
	p := e.page()
	if p.State.Step != "accounts" && p.State.Step != "backups" {
		t.Fatalf("step: %s", p.State.Step)
	}
	if p.Form["backups"]["host"] != "backup.example.com" || p.Form["backups"]["mode"] != "admin" {
		t.Fatalf("what was typed is back: %v", p.Form["backups"])
	}
	if raw := e.read("setup.json"); strings.Contains(raw, "secret-") || strings.Contains(raw, "nonsense") {
		t.Fatalf("passwords and unknown fields are never saved: %s", raw)
	}
	if info, err := os.Stat(SetupStatePath); err != nil || info.Mode().Perm() != 0600 {
		t.Fatalf("only root reads the state: %v %v", info.Mode(), err)
	}
	if p.State.Done["server"] != "skip" {
		t.Fatalf("skipped: %v", p.State.Done)
	}
	// only another step was opened
	if code, _ := e.save("license", "go", nil); code != http.StatusOK {
		t.Fatal("go")
	}
	if p = e.page(); p.Form["backups"]["host"] != "backup.example.com" {
		t.Fatal("opening another step must not drop a draft")
	}
}

// the firewall already runs, so leaving Security in any way is enough, but not with choices that weren't saved
func TestSetupStepThatAlreadyWorksIsDone(t *testing.T) {
	for name, leave := range map[string]func(e *setupEnv){
		"menu": func(e *setupEnv) {
			e.postJSON("/onboarding/save", `{"step":"notifications","action":"go","next":"notifications","left":"security"}`)
		},
		"skip": func(e *setupEnv) { e.save("security", "skip", nil) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newSetupEnv(t, "Community")
			leave(e)
			if st := loadSetupState(); st.Done["security"] != "done" {
				t.Fatalf("the firewall is on: %v", st.Done)
			}
			if e.ran("security") || len(e.calls) > 0 {
				t.Fatalf("nothing is changed by leaving: %v", e.calls)
			}

			e = newSetupEnv(t, "Community")
			e.save("security", "draft", map[string]string{"crowdsec": "1"})
			leave(e)
			if st := loadSetupState(); st.Done["security"] == "done" {
				t.Fatal("CrowdSec was picked and not saved")
			}

			e = newSetupEnv(t, "Community")
			_ = os.Remove(e.path("units/csf"))
			leave(e)
			if st := loadSetupState(); st.Done["security"] == "done" {
				t.Fatal("nothing protects this server")
			}
		})
	}
}

func TestSetupRefusesTheSameAsTheOtherPages(t *testing.T) {
	e := newSetupEnv(t, "Enterprise")
	acc := map[string]string{"mode": "create", "username": "customer1", "email": "customer@example.com", "password": "Good-Pass-123", "plan": "Standard plan"}
	smtp := map[string]string{"email": "admin@example.com", "via": "smtp", "host": "smtp.example.com", "port": "587", "username": "me", "password": "pw"}
	for _, c := range []struct {
		step, field, value string
		all                map[string]string
	}{
		{"accounts", "username", "ab", acc}, {"accounts", "username", strings.Repeat("a", 21), acc}, {"accounts", "username", "1shop", acc}, {"accounts", "username", "a;reboot", acc},
		{"accounts", "email", "--local", acc}, {"accounts", "email", "a b@example.com", acc}, {"accounts", "email", "x@example.com\ny=1", acc},
		{"accounts", "password", "", acc}, {"accounts", "password", "--server=192.0.2.1", acc}, {"accounts", "password", "a\nb", acc}, {"accounts", "plan", "--local", acc}, {"accounts", "plan", "", acc},
		{"notifications", "email", "a@example.com\n[X]", smtp}, {"notifications", "email", "a b@example.com", smtp}, {"notifications", "host", "smtp example.com", smtp}, {"notifications", "port", "70000", smtp},
		{"notifications", "port", "", smtp}, {"notifications", "username", "a b", smtp}, {"notifications", "password", "a\nb", smtp}, {"notifications", "webhook", "javascript:alert(1)", smtp},
	} {
		v := maps.Clone(c.all)
		v[c.field] = c.value
		if msg := e.refused(c.step, c.field, v); msg == "" {
			t.Errorf("%s %s %q has no message", c.step, c.field, c.value)
		}
	}
	if len(e.calls) > 0 {
		t.Fatalf("nothing may run: %v", e.calls)
	}
}

// what is set up on its own page is ticked as soon as the setup opens, a new server starts with nothing ticked
func TestSetupTicksWhatIsAlreadySetUp(t *testing.T) {
	ini := func(path, sec, key, val string) func(*setupEnv) {
		return func(*setupEnv) { _, _ = setIniValues(path, map[string]map[string]string{sec: {key: val}}) }
	}
	for step, set := range map[string]func(*setupEnv){
		"services":      func(e *setupEnv) { _, _ = setupModules([]string{"ftp"}, nil); e.setContainer("openadmin_ftp", true) },
		"security":      func(e *setupEnv) { e.write("imunify-installed", "") },
		"notifications": ini(config.OpenpanelConfigPath, "DEFAULT", "email", "admin@example.com"),
		"defaults": func(e *setupEnv) {
			e.write("defaults.env", strings.Replace(e.read("defaults.env"), "apache", "nginx", 1))
		},
		"look":      ini(config.OpenpanelConfigPath, "DEFAULT", "brand_name", "Example Hosting"),
		"languages": func(e *setupEnv) { e.write("translations/de/LC_MESSAGES/messages.po", "") },
		"backups":   func(*setupEnv) { _, _ = setupModules([]string{"backups"}, nil) },
	} {
		t.Run(step, func(t *testing.T) {
			e := newSetupEnv(t, "Enterprise")
			if p := e.page(); len(p.State.Done) != 0 {
				t.Fatalf("nothing is ticked on a new server: %v", p.State.Done)
			}
			_ = os.Remove(SetupStatePath)
			// the paths belong to this test's server, so the closure is made again
			switch step {
			case "notifications":
				set = ini(config.OpenpanelConfigPath, "DEFAULT", "email", "admin@example.com")
			case "look":
				set = ini(config.OpenpanelConfigPath, "DEFAULT", "brand_name", "Example Hosting")
			}
			set(e)
			p := e.page()
			if len(p.State.Done) != 1 || p.State.Done[step] != "done" || p.State.Step != "server" {
				t.Fatalf("want only %s ticked: %+v", step, p.State)
			}
			// an answer of a later save keeps the tick
			e.save("server", "skip", nil)
			if st := loadSetupState(); st.Done[step] != "done" {
				t.Fatalf("the tick is gone: %v", st.Done)
			}
		})
	}
	e := newSetupEnv(t, "Enterprise")
	e.save("notifications", "draft", map[string]string{"email": "new@example.com"})
	_, _ = setIniValues(config.OpenpanelConfigPath, map[string]map[string]string{"DEFAULT": {"email": "admin@example.com"}})
	if p := e.page(); p.State.Done["notifications"] == "done" {
		t.Fatal("not ticked while something typed isn't saved")
	}
}

func (e *setupEnv) postJSON(path, body string) {
	e.Helper()
	resp, err := e.c.Post(e.srv.URL+path, "application/json", strings.NewReader(body))
	if err != nil {
		e.Fatal(err)
	}
	_ = resp.Body.Close()
}

func TestSetupSkipKeepsADoneStep(t *testing.T) {
	e := newSetupEnv(t, "Community")
	e.done("defaults", map[string]string{"webserver": "nginx"})
	e.save("defaults", "skip", nil)
	if st := loadSetupState(); st.Done["defaults"] != "done" {
		t.Fatalf("it is still done: %v", st.Done)
	}
}

// a setting changed on its own page after the setup is what the form shows, or the next Continue would put the old one back
func TestSetupShowsTheServerAndNotOldAnswers(t *testing.T) {
	e := newSetupEnv(t, "Community")
	e.done("defaults", map[string]string{"webserver": "nginx", "database": "mysql", "php": "8.4", "wizard": "1"})
	e.write("defaults.env", strings.Replace(e.read("defaults.env"), "nginx", "openresty", 1))
	if got := e.page().Form["defaults"]["webserver"]; got != "openresty" {
		t.Fatalf("want openresty, got %s", got)
	}
	e.save("defaults", "draft", map[string]string{"webserver": "apache"})
	if got := e.page().Form["defaults"]["webserver"]; got != "apache" {
		t.Fatalf("a newer draft wins, got %s", got)
	}
}

func TestSetupBadRequests(t *testing.T) {
	e := newSetupEnv(t, "Community")
	for _, c := range []struct{ step, action string }{{"nope", "done"}, {"services", "nope"}, {"", ""}} {
		if code, _ := e.save(c.step, c.action, nil); code != http.StatusBadRequest {
			t.Fatalf("%+v: %d", c, code)
		}
	}
	if code, _ := e.save("look", "draft", map[string]string{"name": strings.Repeat("x", setupValueMax+1)}); code != http.StatusBadRequest {
		t.Fatalf("too long: %d", code)
	}
	resp, err := e.c.Post(e.srv.URL+"/onboarding/save", "application/json", strings.NewReader("{"))
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := e.answer(resp); code != http.StatusBadRequest {
		t.Fatalf("broken JSON: %d", code)
	}
	e.write("setup.json", "{broken")
	if p := e.page(); p.State.Step != "license" {
		t.Fatalf("a broken file starts over: %+v", p.State)
	}
}

func TestSetupSavesAreFastAndWriteOnce(t *testing.T) {
	e := newSetupEnv(t, "Enterprise")
	e.slow = 300 * time.Millisecond
	for step, v := range map[string]map[string]string{
		"services": {"dns": "1", "mail": "1", "ftp": "1", "gavran": "1"}, "security": {"firewall": "1", "crowdsec": "1", "scanner": "imunify", "fixes": "1", "features": "1"},
		"languages": {"installed": "en-us,de-de", "default": "de-de"}, "accounts": {"mode": "create", "username": "customer1", "email": "customer@example.com", "password": "Good-Pass-123", "plan": "Standard plan"},
	} {
		start := time.Now()
		if code, out := e.save(step, "done", v); code != http.StatusOK {
			t.Fatalf("%s: %v", step, out)
		}
		if d := time.Since(start); d > 250*time.Millisecond {
			t.Errorf("%s waited %s for something that runs in the background", step, d)
		}
	}
	setupJobs.wg.Wait()
	before := e.reloads.Load()
	info, _ := os.Stat(config.OpenpanelConfigPath)
	e.done("services", map[string]string{"dns": "1", "mail": "1", "ftp": "1", "gavran": "1"})
	after, _ := os.Stat(config.OpenpanelConfigPath)
	if e.reloads.Load() != before || !info.ModTime().Equal(after.ModTime()) {
		t.Fatal("saving the same choices again must not write or reload anything")
	}
}

// --- license ---

func TestSetupLicense(t *testing.T) {
	e := newSetupEnv(t, "Community")
	for _, key := range []string{"", "short", "no key at all here", "--enterprise-x-12345", "enterprise-1\n2345"} {
		if code, _ := e.post("/onboarding/license", url.Values{"key": {key}}); code != http.StatusBadRequest || e.ran("opencli license") {
			t.Fatalf("%q must be refused before opencli runs: %d", key, code)
		}
	}
	code, out := e.post("/onboarding/license", url.Values{"key": {"enterprise-bad123"}})
	if code != http.StatusBadRequest || out["error"] != "License is invalid." || e.restarts.Load() != 0 {
		t.Fatalf("a wrong key: %d %v", code, out)
	}
	if code, _ = e.post("/onboarding/license", url.Values{"key": {"enterprise-good123"}}); code != http.StatusOK || e.restarts.Load() != 1 {
		t.Fatalf("a good key loads OpenAdmin again: %d", code)
	}
	_, _ = setIniValues(config.OpenpanelConfigPath, map[string]map[string]string{"LICENSE": {"key": "enterprise-good4821"}})
	p := e.page()
	if !p.Options.Enterprise || p.State.Done["license"] != "done" {
		t.Fatalf("Enterprise is on: %+v", p.State)
	}
	if p.Options.License != "enterprise-••••••4821" {
		t.Fatalf("only the end of the key is shown: %s", p.Options.License)
	}
	if _, body := e.get("/onboarding"); strings.Contains(body, "good4821") {
		t.Fatal("the whole key is on the page")
	}
}

func TestSetupCommunityCantUseEnterprise(t *testing.T) {
	e := newSetupEnv(t, "Community")
	for _, c := range []struct {
		step string
		v    map[string]string
	}{
		{"services", map[string]string{"mail": "1"}}, {"services", map[string]string{"ftp": "1"}}, {"security", map[string]string{"scanner": "clamav"}},
		{"backups", map[string]string{"mode": "users"}}, {"accounts", map[string]string{"mode": "import"}}, {"accounts", map[string]string{"mode": "billing"}},
	} {
		if msg := e.refused(c.step, "", c.v); !strings.Contains(msg, "Enterprise") {
			t.Fatalf("%v: %s", c, msg)
		}
	}
	for _, p := range []string{"/onboarding/import", "/onboarding/billing"} {
		if code, _ := e.post(p, url.Values{}); code != http.StatusForbidden {
			t.Fatalf("%s: %d", p, code)
		}
	}
	if len(e.calls) > 0 {
		t.Fatalf("nothing may run: %v", e.calls)
	}
}

// --- domain ---

func TestSetupDNSCheck(t *testing.T) {
	e := newSetupEnv(t, "Community")
	e.dns = map[string][]string{
		"here.example.com": {setupTestIP}, "both.example.com": {setupTestIP, "2001:db8::10"}, "cf.example.com": {"104.16.1.1", "172.64.1.1"},
		"other.example.com": {"198.51.100.7"}, "six.example.com": {setupTestIP, "2001:db8:ffff::1"}, "mixed.example.com": {setupTestIP, "198.51.100.7"},
	}
	for d, want := range map[string]string{
		"here.example.com": "here", "both.example.com": "here", "cf.example.com": "cloudflare", "other.example.com": "other", "six.example.com": "ipv6",
		"mixed.example.com": "other", "none.example.com": "none", " HTTPS://Here.Example.com/ ": "",
	} {
		code, out := e.post("/onboarding/dns", url.Values{"domain": {d}})
		if want == "" {
			continue
		}
		if code != http.StatusOK || out["state"] != want {
			t.Errorf("%s: want %s, got %d %v", d, want, code, out)
		}
	}
	for d, want := range map[string]int{"localhost": 400, "a b.example.com": 400, "x;reboot.example.com": 400, "203.0.113.10": 400, "broken.example.com": 502} {
		if code, _ := e.post("/onboarding/dns", url.Values{"domain": {d}}); code != want {
			t.Errorf("%q: want %d, got %d", d, want, code)
		}
	}
}

func TestSetupDomainWorks(t *testing.T) {
	e := newSetupEnv(t, "Community")
	e.dns["panel.example.com"] = []string{setupTestIP}
	e.done("server", map[string]string{"domain": "https://Panel.example.com/"})
	d := loadSetupState().Domain
	if d.Name != "panel.example.com" || d.Stage != "ready" || d.Error != "" || !e.ran("domain set panel.example.com") {
		t.Fatalf("domain: %+v %v", d, e.calls)
	}
	if e.read("restart") == "" || e.reloads.Load() == 0 {
		t.Fatal("OpenPanel is loaded again and OpenAdmin knows it has to be")
	}
	n := len(e.calls)
	e.done("server", map[string]string{"domain": "panel.example.com"})
	if len(e.calls) != n {
		t.Fatalf("the same domain again does nothing: %v", e.calls[n:])
	}
}

func TestSetupDomainProblems(t *testing.T) {
	e := newSetupEnv(t, "Community")
	e.dns = map[string][]string{"old.example.com": {"198.51.100.7"}, "blocked.example.com": {setupTestIP}, "slow.example.com": {setupTestIP}, "cf.example.com": {"104.16.1.1"}}
	e.refused("server", "domain", map[string]string{"domain": "not a domain"})
	// no domain is fine, the server keeps its address
	e.done("server", map[string]string{"domain": ""})
	if loadSetupState().Domain.Name != "" || len(e.calls) > 0 {
		t.Fatal("nothing to set")
	}
	e.done("server", map[string]string{"domain": "old.example.com"})
	if d := loadSetupState().Domain; d.Stage != "dns" || !strings.Contains(d.Error, "does not point") || e.ran("domain set") {
		t.Fatalf("a domain that points elsewhere is never set: %+v", d)
	}
	logs := ""
	setupCaddyLog = func(time.Time) string { return logs }
	for log, want := range map[string]string{
		"": "no certificate yet",
		`{"level":"error","identifier":"blocked.example.com","detail":"Timeout during connect (likely firewall problem)"}`: "port 80",
		`{"level":"error","identifier":"blocked.example.com","detail":"NXDOMAIN looking up A"}`:                            "does not see the DNS record",
		`{"level":"error","identifier":"blocked.example.com","type":"urn:ietf:params:acme:error:rateLimited"}`:             "too many certificates",
		`{"level":"error","identifier":"blocked.example.com","type":"urn:ietf:params:acme:error:caa"}`:                     "CAA record",
		`{"level":"error","identifier":"another.example.com","detail":"NXDOMAIN"}`:                                         "no certificate yet",
	} {
		logs = log
		e.done("server", map[string]string{"domain": "blocked.example.com"})
		if d := loadSetupState().Domain; d.Stage != "ssl" || !strings.Contains(d.Error, want) {
			t.Errorf("%s: want %q, got %+v", log, want, d)
		}
	}
	e.https["2083"] = true
	e.done("server", map[string]string{"domain": "slow.example.com"})
	if d := loadSetupState().Domain; d.Stage != "panel" || d.Error == "" {
		t.Fatalf("OpenPanel does not open: %+v", d)
	}
	e.https = map[string]bool{"cert": true, "2087": true}
	e.post("/onboarding/domain/retry", nil)
	setupJobs.wg.Wait()
	if d := loadSetupState().Domain; d.Stage != "admin" || d.Error == "" {
		t.Fatalf("OpenAdmin does not open: %+v", d)
	}
	e.https = map[string]bool{}
	e.post("/onboarding/domain/retry", nil)
	setupJobs.wg.Wait()
	if d := loadSetupState().Domain; d.Stage != "ready" || d.Error != "" {
		t.Fatalf("try again works: %+v", d)
	}
	e.done("server", map[string]string{"domain": "cf.example.com"})
	if d := loadSetupState().Domain; d.Stage != "ready" {
		t.Fatalf("Cloudflare is only a note: %+v", d)
	}
}

// a domain that waits for its certificate gives way at once when another one is entered
func TestSetupAnotherDomainDoesNotWait(t *testing.T) {
	e := newSetupEnv(t, "Community")
	setupDomainWait = 20 * time.Second
	e.dns = map[string][]string{"blocked.example.com": {setupTestIP}, "panel.example.com": {setupTestIP}}
	start := time.Now()
	e.save("server", "done", map[string]string{"domain": "blocked.example.com"})
	time.Sleep(20 * time.Millisecond)
	e.done("server", map[string]string{"domain": "panel.example.com"})
	if d := loadSetupState().Domain; d.Name != "panel.example.com" || d.Stage != "ready" || time.Since(start) > 5*time.Second {
		t.Fatalf("after %s: %+v", time.Since(start), d)
	}
	wantJob(t, "domain", "ok", "")
}

func TestSetupOpensOnlyOnANewServer(t *testing.T) {
	e := newSetupEnv(t, "Community")
	domain, accounts := "server.example.com", true
	swapSetup(t, &generalAdminDomainRun, func() (string, error) { return domain, nil })
	swapSetup(t, &SetupHasAccounts, func() bool { return accounts })
	if !setupNeeded() {
		t.Fatal("no address for alerts yet")
	}
	_, _ = setIniValues(config.OpenpanelConfigPath, map[string]map[string]string{"DEFAULT": {"email": "admin@example.com"}})
	if setupNeeded() {
		t.Fatal("everything important was set from the terminal")
	}
	if domain = "example.net"; !setupNeeded() {
		t.Fatal("no domain")
	}
	if domain, accounts = "server.example.com", false; !setupNeeded() {
		t.Fatal("no account")
	}
	e.post("/onboarding/close", nil)
	if setupNeeded() {
		t.Fatal("closed for good")
	}
}

func TestSetupRetryWithoutADomain(t *testing.T) {
	e := newSetupEnv(t, "Community")
	if code, _ := e.post("/onboarding/domain/retry", nil); code != http.StatusBadRequest {
		t.Fatalf("got %d", code)
	}
}

// OpenAdmin loads again in the middle, for a license or an update, and the check goes on in the new process
func TestSetupDomainGoesOnAfterAReload(t *testing.T) {
	e := newSetupEnv(t, "Community")
	e.dns["panel.example.com"] = []string{setupTestIP}
	setSetupDomain(setupDomain{Name: "panel.example.com", Stage: "ssl"})
	e.get("/onboarding/status")
	setupJobs.wg.Wait()
	if d := loadSetupState().Domain; d.Stage != "ready" {
		t.Fatalf("got %+v", d)
	}
}

// --- services ---

func TestSetupServices(t *testing.T) {
	e := newSetupEnv(t, "Enterprise")
	e.done("services", map[string]string{"dns": "1", "mail": "1", "ftp": "1", "gavran": "1"})
	mods := modulesEnabledList(ModulesConfigFilePath)
	for _, m := range []string{"dns", "emails", "webmail", "ftp", "gavran", "mysql"} {
		if !hasModule(mods, m) {
			t.Errorf("module %s is not on: %v", m, mods)
		}
	}
	if hasModule(mods, "phpmyadmin") {
		t.Error("Gavran takes the place of phpMyAdmin")
	}
	for _, name := range []string{"mail", "ftp", "gavran"} {
		wantJob(t, name, "ok", "")
	}
	if e.reloads.Load() != 1 {
		t.Fatalf("one reload for all of them, got %d", e.reloads.Load())
	}
	wantHas(t, "config", e.read("openpanel.config"), "# a comment that has to stay")
	p := e.page()
	if f := p.Form["services"]; f["mail"] != "1" || f["ftp"] != "1" || f["gavran"] != "1" {
		t.Fatalf("they show as running: %v", f)
	}
	e.done("services", map[string]string{"dns": "", "mail": "", "ftp": "", "gavran": ""})
	mods = modulesEnabledList(ModulesConfigFilePath)
	if hasModule(mods, "dns") || hasModule(mods, "emails") || hasModule(mods, "gavran") || !hasModule(mods, "phpmyadmin") {
		t.Fatalf("all off and phpMyAdmin is back: %v", mods)
	}
	for _, c := range []string{"control openpanel_dns stop", "control openadmin_mailserver stop", "control openadmin_ftp stop"} {
		if !e.ran(c) {
			t.Errorf("not stopped: %s in %v", c, e.calls)
		}
	}
	// the webmail comes back with the mail server
	e.done("services", map[string]string{"mail": "1"})
	if !e.ran("control openadmin_mailserver start") || !e.ran("control openadmin_golub start") {
		t.Errorf("mail or webmail is not back: %v", e.calls)
	}
}

func TestSetupServiceFailsAndIsTriedAgain(t *testing.T) {
	e := newSetupEnv(t, "Enterprise")
	e.fail["install mail"] = "Not enough disk space."
	e.done("services", map[string]string{"dns": "1", "mail": "1"})
	wantJob(t, "mail", "bad", "Not enough disk space.")
	if f := e.page().Form["services"]; f["mail"] != "1" {
		t.Fatalf("it is still picked, so Try again is possible: %v", f)
	}
	delete(e.fail, "install mail")
	e.done("services", map[string]string{"dns": "1", "mail": "1"})
	wantJob(t, "mail", "ok", "")
}

func TestSetupLastServiceChoiceWins(t *testing.T) {
	e := newSetupEnv(t, "Enterprise")
	e.slow = 50 * time.Millisecond
	e.save("services", "done", map[string]string{"gavran": "1"})
	e.save("services", "done", map[string]string{"gavran": ""})
	setupJobs.wg.Wait()
	if setupContainers()["gavran"] || hasModule(modulesEnabledList(ModulesConfigFilePath), "gavran") {
		t.Fatal("it was turned off last")
	}
}

func TestSetupPTRWarning(t *testing.T) {
	e := newSetupEnv(t, "Enterprise")
	bad := func() bool {
		_, out := e.post("/onboarding/ptr", nil)
		_ = out
		setupJobs.wg.Wait()
		_, body := e.get("/onboarding/status")
		return strings.Contains(body, `"bad":{`)
	}
	if e.done("services", map[string]string{"dns": "1"}); strings.Contains(func() string { _, b := e.get("/onboarding/status"); return b }(), `"ptr"`) {
		t.Fatal("no mail, nothing to warn about")
	}
	e.done("services", map[string]string{"mail": "1"})
	if !bad() {
		t.Fatal("warn when email is on and there is no PTR")
	}
	e.call("ptr is fine")
	if bad() {
		t.Fatal("gone after Check again")
	}
}

// --- security ---

const setupTestKey = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl you@laptop"

func TestSetupSSH(t *testing.T) {
	for name, key := range map[string]string{
		"empty": "", "private": "-----BEGIN OPENSSH PRIVATE KEY-----\nabc", "text": "hello there", "two": setupTestKey + "\n" + setupTestKey,
		"options": `command="reboot" ` + setupTestKey, "cut": "ssh-ed25519 AAAAC3Nza",
	} {
		t.Run(name, func(t *testing.T) {
			e := newSetupEnv(t, "Community")
			e.refused("security", "ssh_key", map[string]string{"ssh": "key", "ssh_key": key})
			if len(e.calls) > 0 {
				t.Fatalf("nobody gets locked out: %v", e.calls)
			}
		})
	}
	t.Run("key", func(t *testing.T) {
		e := newSetupEnv(t, "Community")
		e.done("security", map[string]string{"ssh": "key", "ssh_key": setupTestKey + "\n"})
		wantHas(t, "authorized_keys", e.read("ssh/authorized_keys"), "you@laptop")
		if !e.ran("sshd password=no") {
			t.Fatalf("passwords are off: %v", e.calls)
		}
		if e.page().Form["security"]["ssh"] != "key" {
			t.Fatal("shown as key only")
		}
		n := len(e.calls)
		e.done("security", map[string]string{"ssh": "key", "ssh_key": setupTestKey})
		if len(e.calls) != n {
			t.Fatalf("the same key isn't added twice: %v", e.calls[n:])
		}
		e.done("security", map[string]string{"ssh": "", "ssh_open": "1"})
		if !e.ran("sshd password=yes") {
			t.Fatal("unticked, passwords are back")
		}
	})
	t.Run("sshd refuses", func(t *testing.T) {
		e := newSetupEnv(t, "Community")
		e.fail["sshd "] = "sshd refused the new config"
		if msg := e.refused("security", "ssh_key", map[string]string{"ssh": "key", "ssh_key": setupTestKey}); !strings.Contains(msg, "passwords stay on") {
			t.Fatal(msg)
		}
	})
	t.Run("root logins off", func(t *testing.T) {
		e := newSetupEnv(t, "Community")
		e.write("sshd_config", "PasswordAuthentication yes\nPermitRootLogin no\n")
		e.done("security", map[string]string{"ssh": "key", "ssh_key": setupTestKey})
		if !e.ran("root=prohibit-password") {
			t.Fatalf("the key has to work for root: %v", e.calls)
		}
	})
	t.Run("close and open", func(t *testing.T) {
		e := newSetupEnv(t, "Community")
		e.done("security", map[string]string{"ssh": "close"})
		if !e.ran("disable --now ssh.socket") || fileExists(e.path("units/ssh")) || e.page().Form["security"]["ssh"] != "close" {
			t.Fatalf("closed: %v", e.calls)
		}
		e.done("security", map[string]string{"ssh": "", "ssh_open": "1"})
		if !fileExists(e.path("units/ssh")) {
			t.Fatal("open again")
		}
	})
}

func TestSetupSecurityServicesAndUpdates(t *testing.T) {
	e := newSetupEnv(t, "Community")
	e.done("security", map[string]string{"firewall": "", "crowdsec": "1", "fixes": "1", "features": ""})
	if fileExists(e.path("units/csf")) || !e.ran("install crowdsec") {
		t.Fatalf("firewall off, CrowdSec installed: %v", e.calls)
	}
	if e.ini("PANEL", "autopatch") != "on" || e.ini("PANEL", "autoupdate") != "off" {
		t.Fatal("only fixes are installed by themselves")
	}
	e.done("security", map[string]string{"firewall": "1", "crowdsec": "", "fixes": "", "features": "1"})
	if !fileExists(e.path("units/csf")) || !e.ran("opencli crowdsec stop") || e.ini("PANEL", "autopatch") != "off" || e.ini("PANEL", "autoupdate") != "on" {
		t.Fatalf("the other way around: %v", e.calls)
	}
	e.done("security", map[string]string{"crowdsec": "1"})
	if !e.ran("opencli crowdsec start") {
		t.Fatal("installed before, only started now")
	}
	e.refused("security", "", map[string]string{"scanner": "nope"})
	e.refused("security", "", map[string]string{"ssh": "nope"})
}

func TestSetupScanners(t *testing.T) {
	e := newSetupEnv(t, "Enterprise")
	e.done("security", map[string]string{"scanner": "imunify", "realtime": "1"})
	wantJob(t, "scanner", "ok", "")
	if !e.ran("install imunify") || !e.ran("malware-realtime enable --scanner=imunify") {
		t.Fatalf("ImunifyAV: %v", e.calls)
	}
	e.done("security", map[string]string{"scanner": "clamav", "realtime": ""})
	if !e.ran("opencli imunify stop") || !e.ran("malware-realtime disable") || !hasModule(modulesEnabledList(ModulesConfigFilePath), "malware_scan") || !e.ran("prepare clamav") {
		t.Fatalf("ClamAV took over: %v", e.calls)
	}
	if e.page().Form["security"]["scanner"] != "clamav" {
		t.Fatal("shown")
	}
	if setupImunifyOn() {
		t.Fatal("ImunifyAV still scans on its schedule")
	}
	e.done("security", map[string]string{"scanner": "imunify"})
	if !setupImunifyOn() || e.page().Form["security"]["scanner"] != "imunify" {
		t.Fatal("ImunifyAV is back without a new install")
	}
	e.done("security", map[string]string{"scanner": "", "realtime": "1"})
	if setupImunifyOn() || e.page().Form["security"]["scanner"] != "" {
		t.Fatal("off stays off after a reload")
	}
	if hasModule(modulesEnabledList(ModulesConfigFilePath), "malware_scan") || fileExists(e.path("units/openpanel-realtime-scan")) {
		t.Fatal("no scanner, nothing to watch files with")
	}
}

func TestSetupTwoFA(t *testing.T) {
	e := newSetupEnv(t, "Community")
	e.refused("security", "twofa_code", map[string]string{"twofa": "1"})
	_, out := e.post("/onboarding/2fa", nil)
	secret, _ := out["secret"].(string)
	if qr, _ := out["qr"].(string); secret == "" || !strings.HasPrefix(qr, "data:image/png") {
		t.Fatalf("no QR: %v", out)
	}
	if _, again := e.post("/onboarding/2fa", nil); again["secret"] != secret {
		t.Fatal("a reload keeps the code that was scanned")
	}
	if code, _ := e.post("/onboarding/2fa", url.Values{"code": {"000000"}}); code != http.StatusBadRequest {
		t.Fatalf("a wrong code: %d", code)
	}
	code, _ := totp.GenerateCode(secret, time.Now())
	if st, out := e.post("/onboarding/2fa", url.Values{"code": {code[:3] + " " + code[3:]}}); st != http.StatusOK || out["on"] != true {
		t.Fatalf("the right code: %d %v", st, out)
	}
	u, _ := e.db.UserByUsername("admin")
	if !u.TOTPEnabled {
		t.Fatal("2FA is not on")
	}
	e.done("security", map[string]string{"twofa": "1"})
	if e.page().Form["security"]["twofa"] != "1" {
		t.Fatal("shown as on")
	}
}

// --- notifications ---

func TestSetupNotifications(t *testing.T) {
	e := newSetupEnv(t, "Community")
	v := map[string]string{"email": "admin@example.com", "via": "smtp", "host": "smtp.example.com", "port": "587", "username": "me@example.com", "password": "p=a#ss", "webhook": "https://hooks.example.com/x",
		"resources": "", "logins": "", "attacks": "1", "version": "", "backups": "", "changes": "1"}
	e.done("notifications", v)
	for k, want := range map[string]string{"mail_server": "smtp.example.com", "mail_port": "587", "mail_use_tls": "True", "mail_use_ssl": "False", "mail_password": "p=a#ss", "mail_default_sender": "me@example.com"} {
		if got := e.ini("SMTP", k); got != want {
			t.Errorf("%s: %q, want %q", k, got, want)
		}
	}
	n := config.Load(NotificationsConfigPath)
	for k, want := range map[string]string{"login": "no", "ssh": "no", "attack": "yes", "update": "no", "ram": "100", "du": "100", "webhook_url": "https://hooks.example.com/x", "mail": "yes", "services": "panel,admin,caddy"} {
		if got := n.Get("DEFAULT", k, ""); got != want {
			t.Errorf("%s: %q, want %q", k, got, want)
		}
	}
	if n.Get("ACTIONS", "docker_backup", "") != "no" || n.Get("ACTIONS", "user_create", "") != "yes" {
		t.Error("actions")
	}
	if f := e.page().Form["notifications"]; f["resources"] != "" || f["changes"] != "1" || f["host"] != "smtp.example.com" || f["password"] != "" {
		t.Errorf("form: %v", f)
	}
	// the saved password stays when the field is left empty, the limits come back
	v["password"], v["resources"], v["port"] = "", "1", "465"
	e.done("notifications", v)
	if e.ini("SMTP", "mail_password") != "p=a#ss" || e.ini("SMTP", "mail_use_ssl") != "True" || e.ini("SMTP", "mail_use_tls") != "False" {
		t.Error("password or SSL")
	}
	if got := config.Load(NotificationsConfigPath).Get("DEFAULT", "ram", ""); got != "85" {
		t.Errorf("ram: %s", got)
	}
	v["via"] = "local"
	e.done("notifications", v)
	if e.ini("SMTP", "mail_server") != "" || e.ini("SMTP", "mail_password") != "" {
		t.Error("the server's own mail server needs no SMTP settings")
	}
	e.refused("notifications", "email", map[string]string{"email": "not an address"})
	e.refused("notifications", "port", map[string]string{"host": "smtp.example.com", "port": "x"})
	e.refused("notifications", "host", map[string]string{"host": "smtp .example.com", "port": "587"})
	e.refused("notifications", "webhook", map[string]string{"webhook": "ftp://example.com"})
}

func TestSetupTestEmail(t *testing.T) {
	e := newSetupEnv(t, "Community")
	v := url.Values{"via": {"smtp"}, "host": {"smtp.example.com"}, "port": {"587"}, "username": {"me"}, "password": {"pw"}}
	if code, _ := e.post("/onboarding/test-email", v); code != http.StatusBadRequest {
		t.Fatalf("no address: %d", code)
	}
	v.Set("email", "admin@example.com")
	if code, out := e.post("/onboarding/test-email", v); code != http.StatusOK || !strings.Contains(out["message"].(string), "admin@example.com") || !strings.HasPrefix(e.mails[0], "smtp.example.com me pw > admin@example.com") {
		t.Fatalf("%d %v %v", code, out, e.mails)
	}
	if e.ini("SMTP", "mail_server") != "" {
		t.Fatal("a test saves nothing")
	}
	e.fail["mail smtp"] = "535 login failed"
	if code, out := e.post("/onboarding/test-email", v); code != http.StatusBadGateway || !strings.Contains(out["error"].(string), "535") {
		t.Fatalf("the reason is shown: %d %v", code, out)
	}
	v.Set("via", "local")
	if code, _ := e.post("/onboarding/test-email", v); code != http.StatusConflict {
		t.Fatalf("no mail server yet: %d", code)
	}
}

// --- defaults ---

func TestSetupDefaults(t *testing.T) {
	e := newSetupEnv(t, "Community")
	e.done("defaults", map[string]string{"webserver": "openlitespeed", "database": "percona", "php": "8.4", "wizard": ""})
	wantHas(t, "env", e.read("defaults.env"), `WEB_SERVER="openlitespeed"`, `MYSQL_TYPE="mysql"`, `DEFAULT_PHP_VERSION="8.4"`, "# defaults", "OTHER=1")
	wantHas(t, "compose", e.read("defaults.yml"), "percona")
	if e.ini("USERS", "onboarding") != "no" {
		t.Fatal("wizard for users is off")
	}
	if f := e.page().Form["defaults"]; f["database"] != "percona" || f["php"] != "8.4" || f["wizard"] != "" {
		t.Fatalf("form: %v", f)
	}
	e.done("defaults", map[string]string{"database": "mysql", "wizard": "1"})
	if strings.Contains(e.read("defaults.yml"), "percona") || e.ini("USERS", "onboarding") != "yes" {
		t.Fatal("back to MySQL")
	}
	e.refused("defaults", "webserver", map[string]string{"webserver": "litespeed"})
	e.refused("defaults", "webserver", map[string]string{"webserver": "iis"})
	e.refused("defaults", "database", map[string]string{"database": "oracle"})
	e.refused("defaults", "php", map[string]string{"php": "9.9"})
}

// --- look ---

func (e *setupEnv) upload(field, name string, body []byte) (int, map[string]any) {
	e.Helper()
	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	f, _ := w.CreateFormFile(field, name)
	_, _ = f.Write(body)
	_ = w.Close()
	resp, err := e.c.Post(e.srv.URL+"/onboarding/brand", w.FormDataContentType(), &buf)
	if err != nil {
		e.Fatal(err)
	}
	return e.answer(resp)
}

var setupTestPNG = func() []byte {
	b, _ := base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==")
	return b
}()

func TestSetupLook(t *testing.T) {
	e := newSetupEnv(t, "Community")
	urls := map[string]string{}
	for _, k := range []string{"logo", "logo_dark", "favicon"} {
		code, out := e.upload(k+"_file", "x.png", setupTestPNG)
		if code != http.StatusOK || out["key"] != k {
			t.Fatalf("%s: %d %v", k, code, out)
		}
		urls[k] = out["url"].(string)
	}
	if e.ini("DEFAULT", "logo") != "" {
		t.Fatal("an upload is only used after Continue")
	}
	v := map[string]string{"brand": "1", "name": "  Example   Hosting ", "logo": urls["logo"], "logo_dark": urls["logo_dark"], "favicon": urls["favicon"], "dark": "1", "theme": "default", "own_theme": "1"}
	e.done("look", v)
	if e.ini("DEFAULT", "brand_name") != "Example Hosting" || e.ini("DEFAULT", "logo") != urls["logo"] || e.ini("DEFAULT", "logo_dark") != urls["logo_dark"] || e.ini("DEFAULT", "favicon") != urls["favicon"] || e.ini("PANEL", "allow_user_theme") != "yes" {
		t.Fatalf("not saved:\n%s", e.read("openpanel.config"))
	}
	if code, _ := e.get(urls["favicon"]); code != http.StatusOK {
		t.Fatalf("the preview after F5: %d", code)
	}
	v["dark"], v["own_theme"] = "", ""
	e.done("look", v)
	if e.ini("DEFAULT", "logo_dark") != "" || fileExists(e.path("brand/logo_dark.png")) || !fileExists(e.path("brand/logo.png")) {
		t.Fatal("only the dark logo is gone")
	}
	// an address from somewhere else can't be slipped in
	v["logo"] = "https://evil.example.com/x.png"
	e.done("look", v)
	if e.ini("DEFAULT", "logo") != "" {
		t.Fatal("not an uploaded file")
	}
	e.done("look", map[string]string{"brand": "", "theme": "default"})
	if e.ini("DEFAULT", "brand_name") != "" || fileExists(e.path("brand/favicon.png")) {
		t.Fatal("back to OpenPanel")
	}
	e.refused("look", "name", map[string]string{"brand": "1", "name": strings.Repeat("x", 61)})
	e.refused("look", "theme", map[string]string{"theme": "../../etc"})
}

func TestSetupBrandUploadRefuses(t *testing.T) {
	e := newSetupEnv(t, "Community")
	for name, c := range map[string]struct {
		field string
		body  []byte
	}{"not an image": {"logo_file", []byte("<html><script>")}, "too big": {"favicon_file", bytes.Repeat([]byte("x"), brandUploadMax+100<<10)}, "nothing": {"other_file", setupTestPNG}, "empty": {"logo_file", nil}} {
		if code, _ := e.upload(c.field, "x.png", c.body); code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, code)
		}
	}
}

func TestSetupTheme(t *testing.T) {
	e := newSetupEnv(t, "Community")
	if err := os.MkdirAll(e.path("templates/saturn"), 0755); err != nil {
		t.Fatal(err)
	}
	e.write("templates/saturn/base.html", "x")
	installed := validPanelThemeFolder("saturn")
	list := e.write("themes.yml", "- name: Saturn\n  folder: saturn\n")
	swapSetup(t, &PanelThemesListURL, "")
	swapSetup(t, &PanelThemesListLocal, list)
	e.done("look", map[string]string{"theme": "saturn"})
	if installed {
		if e.ini("PANEL", "template") != "saturn" {
			t.Fatal("an installed theme is used right away")
		}
	}
	e.done("look", map[string]string{"theme": "minimal"})
	wantJob(t, "theme", "bad", "not found in the theme list")
	if e.page().Form["look"]["theme"] != "minimal" {
		t.Fatal("still picked for another try")
	}
	e.done("look", map[string]string{"theme": "default"})
	if j, still := setupJobList()["theme"]; still {
		t.Fatalf("another theme was picked, the old error is gone: %+v", j)
	}
	if e.ini("PANEL", "template") != "" {
		t.Fatal("back to the default")
	}
}

// --- languages ---

func TestSetupLanguages(t *testing.T) {
	e := newSetupEnv(t, "Community")
	e.write("translations/xx/LC_MESSAGES/messages.po", "")
	e.done("languages", map[string]string{"installed": "en-us,sr-rs,de-de", "default": "sr-rs"})
	wantJob(t, "languages", "ok", "")
	if !e.ran("locales sr-rs de-de") || strings.TrimSpace(e.read("default_locale")) != "sr" {
		t.Fatalf("%v, default %q", e.calls, e.read("default_locale"))
	}
	if f := e.page().Form["languages"]; f["installed"] != "en-us,de-de,sr-rs" || f["default"] != "sr" {
		t.Fatalf("form: %v", f)
	}
	e.done("languages", map[string]string{"installed": "en-us", "default": "en-us"})
	if dirExists(e.path("translations/sr")) || !dirExists(e.path("translations/xx")) {
		t.Fatal("taken off the list, one added by hand stays")
	}
	e.refused("languages", "default", map[string]string{"installed": "en-us", "default": "de-de"})
	e.refused("languages", "installed", map[string]string{"installed": "../../x", "default": "en-us"})
	e.fail["locales"] = "GitHub does not answer"
	e.done("languages", map[string]string{"installed": "en-us,fr-fr", "default": "fr-fr"})
	wantJob(t, "languages", "bad", "GitHub does not answer")
	if strings.TrimSpace(e.read("default_locale")) == "fr" {
		t.Fatal("a language that isn't here can't be the default")
	}
}

// --- backups ---

var setupBackupCases = map[string]map[string]string{
	"ssh":     {"host": "backup.example.com", "port": "2222", "user": "backups", "password": "p w'1", "folder": "/backups"},
	"s3":      {"endpoint": "https://s3.eu-central-1.example.com", "bucket": "b", "access_key": "AK", "secret": "SK"},
	"webdav":  {"url": "https://dav.example.com", "folder": "/b", "user": "u", "password": "p"},
	"azure":   {"account": "acc", "secret": "a2V5", "container": "c"},
	"dropbox": {"access_key": "k", "secret": "s", "token": "t", "folder": "/b"},
}

func TestSetupBackupsByAdmin(t *testing.T) {
	want := map[string]string{"ssh": "SSH_HOST_NAME=", "s3": "AWS_S3_BUCKET_NAME=", "webdav": "WEBDAV_URL=", "azure": "AZURE_STORAGE_ACCOUNT_NAME=", "dropbox": "DROPBOX_REFRESH_TOKEN="}
	for to, fields := range setupBackupCases {
		t.Run(to, func(t *testing.T) {
			e := newSetupEnv(t, "Community")
			v := map[string]string{"mode": "admin", "to": to, "often": "weekly", "keep": "30"}
			for k, x := range fields {
				v[k] = x
			}
			e.done("backups", v)
			if st := loadSetupState(); st.Done["backups"] != "done" {
				t.Fatalf("done: %v", st.Done)
			}
			env := e.read("backup.env")
			wantHas(t, "backup.env", env, "\n"+want[to], "# backups")
			if got := backupEnvValues(env)["BACKUP_RETENTION_DAYS"]; got != "30" {
				t.Fatalf("keep: %q in\n%s", got, env)
			}
			wantHas(t, "cron", e.read("cron"), backupScheduleChoices["weekly"])
			if !fileExists(adminBackupsSkeletonMarker) {
				t.Fatal("new accounts have to know the admin makes backups")
			}
			f := e.page().Form["backups"]
			if f["mode"] != "admin" || f["to"] != to || f["often"] != "weekly" || f["keep"] != "30" {
				t.Fatalf("form: %v", f)
			}
			// a second visit without the password keeps the saved one
			for _, k := range []string{"password", "secret", "token"} {
				delete(v, k)
			}
			e.done("backups", v)
			// one missing field at a time
			for k := range fields {
				if k == "port" || k == "folder" || k == "password" || k == "secret" || k == "token" || to == "webdav" && k == "user" {
					continue
				}
				bad := map[string]string{}
				for x, y := range v {
					bad[x] = y
				}
				bad[k] = " "
				e.refused("backups", k, bad)
			}
		})
	}
}

func TestSetupBackupsOther(t *testing.T) {
	e := newSetupEnv(t, "Enterprise")
	for _, v := range []map[string]string{{"mode": ""}, {"mode": "admin", "to": "later"}} {
		e.done("backups", v)
		if st := loadSetupState(); st.Done["backups"] != "skip" {
			t.Fatalf("%v is left for later: %v", v, st.Done)
		}
	}
	ssh := map[string]string{"mode": "admin", "to": "ssh", "host": "backup.example.com", "user": "u", "often": "daily", "keep": "14"}
	e.refused("backups", "password", ssh)
	ssh["password"] = "x"
	e.fail["hostkey"] = "timeout"
	e.refused("backups", "host", ssh)
	ssh["port"] = "99999"
	e.refused("backups", "port", ssh)
	ssh["port"], ssh["often"] = "22", "hourly"
	e.refused("backups", "often", ssh)
	ssh["often"], ssh["keep"] = "daily", "0"
	e.refused("backups", "keep", ssh)
	e.refused("backups", "url", map[string]string{"mode": "admin", "to": "webdav", "url": "dav.example.com", "password": "x", "often": "daily", "keep": "7"})
	e.refused("backups", "to", map[string]string{"mode": "admin", "to": "floppy", "often": "daily", "keep": "7"})
	if strings.Contains(e.read("cron"), " 3 * * ") {
		t.Fatal("nothing was turned on")
	}
	e.done("backups", map[string]string{"mode": "users"})
	if !hasModule(modulesEnabledList(ModulesConfigFilePath), "backups") || fileExists(adminBackupsSkeletonMarker) || e.page().Form["backups"]["mode"] != "users" {
		t.Fatal("users make their own")
	}
}

func TestSetupBackupConnections(t *testing.T) {
	var got []string
	status := http.StatusCreated
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		got = append(got, r.Method+" "+r.URL.Path+" "+strings.SplitN(r.Header.Get("Authorization"), " ", 2)[0])
		w.WriteHeader(status)
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	swapSetup(t, &azureHost, func(string) string { return srv.URL })
	swapSetup(t, &dropboxTokenURL, srv.URL+"/oauth2/token")
	cases := map[string]struct {
		env  map[string]string
		reqs string
		msg  string
	}{
		"s3":     {map[string]string{"AWS_ENDPOINT_PROTO": "http", "AWS_ENDPOINT": host, "AWS_S3_BUCKET_NAME": "b", "AWS_ACCESS_KEY_ID": "AK", "AWS_SECRET_ACCESS_KEY": "SK"}, "PUT /b/openpanel-test.txt AWS4-HMAC-SHA256|DELETE /b/openpanel-test.txt AWS4-HMAC-SHA256", setupBackupWrote},
		"webdav": {map[string]string{"WEBDAV_URL": srv.URL, "WEBDAV_PATH": "/b", "WEBDAV_USERNAME": "u", "WEBDAV_PASSWORD": "p"}, "PUT /b/openpanel-test.txt Basic|DELETE /b/openpanel-test.txt Basic", setupBackupWrote},
		"azure":  {map[string]string{"AZURE_STORAGE_ACCOUNT_NAME": "acc", "AZURE_STORAGE_CONTAINER_NAME": "c", "AZURE_STORAGE_PRIMARY_ACCOUNT_KEY": "a2V5"}, "GET /c SharedKey", setupBackupSigned},
	}
	for to, c := range cases {
		for st, want := range map[int]string{http.StatusCreated: "", http.StatusForbidden: "login is not right", http.StatusNotFound: "was not found", http.StatusTeapot: "418"} {
			got, status = nil, st
			msg, err := setupTestBackup(context.Background(), to, c.env)
			if want == "" && (err != nil || msg != c.msg || strings.Join(got, "|") != c.reqs) {
				t.Errorf("%s: %q %v %v", to, msg, err, got)
			}
			if want != "" && (err == nil || !strings.Contains(err.Error(), want)) {
				t.Errorf("%s %d: %v", to, st, err)
			}
		}
	}
	dropbox := map[string]string{"DROPBOX_APP_KEY": "k", "DROPBOX_APP_SECRET": "s", "DROPBOX_REFRESH_TOKEN": "t"}
	status = http.StatusOK
	if msg, err := setupTestBackup(context.Background(), "dropbox", dropbox); err != nil || msg != setupBackupSigned {
		t.Errorf("dropbox: %q %v", msg, err)
	}
	status = http.StatusBadRequest
	if _, err := setupTestBackup(context.Background(), "dropbox", dropbox); err == nil {
		t.Error("dropbox with a wrong token")
	}
	srv.Close()
	if _, err := setupTestBackup(context.Background(), "webdav", cases["webdav"].env); err == nil || !strings.Contains(err.Error(), "no answer") {
		t.Errorf("nobody there: %v", err)
	}
	if _, err := setupTestBackup(context.Background(), "ssh", map[string]string{"SSH_HOST_NAME": "127.0.0.1", "SSH_PORT": "1"}); err == nil || !strings.Contains(err.Error(), "no answer") {
		t.Errorf("ssh: %v", err)
	}
}

// from the AWS documentation of Signature Version 4, a GET of an object without a query
func TestSetupS3Signature(t *testing.T) {
	req, _ := http.NewRequest(http.MethodPut, "https://examplebucket.s3.amazonaws.com/test.txt", nil)
	now := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
	signS3(req, "", "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1", now)
	first := req.Header.Get("Authorization")
	wantHas(t, "header", first, "Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request", "SignedHeaders=host;x-amz-content-sha256;x-amz-date")
	if m := s3RegionRe.FindStringSubmatch("s3.eu-central-1.amazonaws.com"); m == nil || m[1] != "eu-central-1" {
		t.Fatalf("region: %v", m)
	}
}

func TestSetupTestBackupEndpoint(t *testing.T) {
	e := newSetupEnv(t, "Community")
	var dest string
	swapSetup(t, &setupTestBackup, func(_ context.Context, d string, env map[string]string) (string, error) {
		dest = d + " " + env["SSH_HOST_NAME"]
		if env["SSH_PASSWORD"] == "wrong" {
			return "", errors.New("the username or the password is not right")
		}
		return setupBackupWrote, nil
	})
	if code, _ := e.post("/onboarding/test-backup", url.Values{"to": {"ssh"}}); code != http.StatusBadRequest || dest != "" {
		t.Fatalf("nothing to connect to: %d", code)
	}
	v := url.Values{"to": {"ssh"}, "host": {"backup.example.com"}, "user": {"u"}, "password": {"p"}}
	if code, out := e.post("/onboarding/test-backup", v); code != http.StatusOK || out["message"] != setupBackupWrote || dest != "ssh backup.example.com" {
		t.Fatalf("%d %v %s", code, out, dest)
	}
	v.Set("password", "wrong")
	if code, out := e.post("/onboarding/test-backup", v); code != http.StatusBadGateway || out["error"] != "The username or the password is not right." {
		t.Fatalf("%d %v", code, out)
	}
	if strings.Contains(e.read("backup.env"), "backup.example.com") {
		t.Fatal("a test saves nothing")
	}
}

// --- accounts ---

func TestSetupCreateAccount(t *testing.T) {
	e := newSetupEnv(t, "Community")
	for _, v := range []map[string]string{{"mode": ""}, {"mode": "create", "username": ""}} {
		e.done("accounts", v)
		if loadSetupState().Done["accounts"] != "skip" {
			t.Fatal("nothing picked, nothing done")
		}
	}
	ok := map[string]string{"mode": "create", "username": "Customer1", "email": "customer@example.com", "password": "Good-Pass-123", "plan": "Standard plan"}
	for field, bad := range map[string]string{"username": "1 x", "email": "nope", "plan": ""} {
		v := map[string]string{}
		for k, x := range ok {
			v[k] = x
		}
		v[field] = bad
		e.refused("accounts", field, v)
	}
	if e.ran("user-add") {
		t.Fatal("not with bad values")
	}
	e.fail["user-add"] = "Username customer1 is taken."
	e.done("accounts", ok)
	wantJob(t, "account", "bad", "is taken")
	if st := loadSetupState(); st.Account != "" || st.Done["accounts"] == "done" {
		t.Fatalf("a failed account isn't done: %+v", st)
	}
	delete(e.fail, "user-add")
	e.done("accounts", ok)
	if !e.ran("opencli user-add customer1 Good-Pass-123 customer@example.com Standard plan") || loadSetupState().Account != "customer1" {
		t.Fatalf("%v", e.calls)
	}
	n := len(e.calls)
	e.done("accounts", ok)
	if len(e.calls) != n {
		t.Fatal("going through the step again doesn't make it twice")
	}
	if strings.Contains(e.read("setup.json"), "Good-Pass") {
		t.Fatal("the password is saved")
	}
}

func TestSetupImport(t *testing.T) {
	e := newSetupEnv(t, "Enterprise")
	fakeSetupImport(e)
	file := e.write("root/cpmove-shop.tar.gz", "x")
	e.write("root/notes.txt", "x")
	e.write("root/user.admin.shop.tar.zst", "x")
	_, body := e.get("/onboarding/backups?panel=cpanel")
	if !strings.Contains(body, "cpmove-shop.tar.gz") || strings.Contains(body, "notes.txt") || strings.Contains(body, "user.admin") {
		t.Fatalf("only cPanel backups: %s", body)
	}
	if _, body = e.get("/onboarding/backups?panel=directadmin"); !strings.Contains(body, "user.admin.shop") {
		t.Fatalf("DirectAdmin: %s", body)
	}
	if code, _ := e.get("/onboarding/backups?panel=plesk"); code != http.StatusBadRequest {
		t.Fatal(code)
	}
	for name, v := range map[string]url.Values{
		"panel": {"panel": {"plesk"}, "file": {file}, "plan": {"Standard plan"}}, "no file": {"panel": {"cpanel"}, "plan": {"Standard plan"}}, "another file": {"panel": {"cpanel"}, "file": {e.path("root/notes.txt")}, "plan": {"Standard plan"}}, "missing": {"panel": {"cpanel"}, "file": {"/nope.tar.gz"}, "plan": {"Standard plan"}},
		"relative": {"panel": {"cpanel"}, "file": {"cpmove-shop.tar.gz"}, "plan": {"Standard plan"}}, "plan": {"panel": {"cpanel"}, "file": {file}}, "quote": {"panel": {"cpanel"}, "file": {file}, "plan": {"x'; reboot"}},
		"username": {"panel": {"directadmin"}, "file": {e.path("root/user.admin.shop.tar.zst")}, "plan": {"Standard plan"}, "new_username": {"a b;c"}},
	} {
		if code, _ := e.post("/onboarding/import", v); code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, code)
		}
	}
	e.done("accounts", map[string]string{"mode": "import", "panel": "cpanel"})
	if loadSetupState().Done["accounts"] != "skip" {
		t.Fatal("not started, not done")
	}
	e.fail["import cPanel"] = "git clone failed"
	if code, out := e.post("/onboarding/import", url.Values{"panel": {"cpanel"}, "file": {file}, "plan": {"Standard plan"}}); code != http.StatusBadGateway || !strings.Contains(out["error"].(string), "git clone failed") {
		t.Fatalf("%d %v", code, out)
	}
	delete(e.fail, "import cPanel")
	code, out := e.post("/onboarding/import", url.Values{"panel": {"cpanel"}, "file": {file}, "plan": {"Standard plan"}})
	imp, _ := out["import"].(map[string]any)
	if code != http.StatusOK || imp["file"] != "cpmove-shop.tar.gz" || imp["status"] != "completed" {
		t.Fatalf("%d %v", code, out)
	}
	e.done("accounts", map[string]string{"mode": "import", "panel": "cpanel"})
	if loadSetupState().Done["accounts"] != "done" {
		t.Fatal("started, so done")
	}
}

func TestSetupBilling(t *testing.T) {
	e := newSetupEnv(t, "Enterprise")
	e.done("accounts", map[string]string{"mode": "billing", "billing": "WHMCS"})
	if loadSetupState().Done["accounts"] != "skip" {
		t.Fatal("no login yet")
	}
	code, out := e.post("/onboarding/billing", nil)
	pw, _ := out["password"].(string)
	if code != http.StatusOK || out["username"] != "billing" || len(pw) < 20 || out["host"] != setupTestIP || out["port"] != "2087" || e.ini("PANEL", "api") != "on" {
		t.Fatalf("%d %v", code, out)
	}
	u, err := e.db.UserByUsername("billing")
	if err != nil || u.Role == "admin" || !auth.CheckPasswordHash(u.PasswordHash, pw) {
		t.Fatalf("a separate login, not the Super Admin: %+v %v", u, err)
	}
	if _, out = e.post("/onboarding/billing", nil); out["username"] != "billing2" {
		t.Fatalf("a taken name gets a number: %v", out)
	}
	e.done("accounts", map[string]string{"mode": "billing", "billing": "WHMCS"})
	if loadSetupState().Done["accounts"] != "done" || strings.Contains(e.read("setup.json"), pw) {
		t.Fatal("done, without the password in the state")
	}
}

func TestSetupJoinWithoutACluster(t *testing.T) {
	e := newSetupEnv(t, "Enterprise")
	swapSetup(t, &ClusterManager, nil)
	if code, _ := e.post("/onboarding/join", nil); code != http.StatusConflict {
		t.Fatal(code)
	}
}

// --- finish ---

func TestSetupFinish(t *testing.T) {
	e := newSetupEnv(t, "Community")
	e.done("finish", map[string]string{"share": ""})
	if e.ini("PANEL", "usage_stats_share") != "off" {
		t.Fatal("sharing is off")
	}
	e.done("finish", map[string]string{"share": "1"})
	if e.ini("PANEL", "usage_stats_share") != "on" {
		t.Fatal("sharing is on")
	}
	if st := loadSetupState(); st.Done["finish"] != "" {
		t.Fatal("the last page is not a step that counts")
	}
	code, out := e.post("/onboarding/finish", url.Values{"switch": {"1"}})
	if code != http.StatusOK || out["url"] != "" || !quickStartDismissed() || !loadSetupState().Celebrated || e.restarts.Load() != 0 {
		t.Fatalf("no domain, so it stays here: %d %v", code, out)
	}
}

func TestSetupFinishMovesToTheDomain(t *testing.T) {
	e := newSetupEnv(t, "Community")
	e.dns["panel.example.com"] = []string{setupTestIP}
	e.done("server", map[string]string{"domain": "panel.example.com"})
	_, out := e.post("/onboarding/finish", url.Values{"switch": {"1"}})
	setupJobs.wg.Wait()
	link, _ := out["url"].(string)
	token, ok := strings.CutPrefix(link, "https://panel.example.com:2087/onboarding/login/")
	if !ok || len(token) != 64 || e.restarts.Load() != 1 {
		t.Fatalf("%v, %d restarts", out, e.restarts.Load())
	}
	if raw := e.read("login.json"); strings.Contains(raw, token) {
		t.Fatal("only a hash of the token is saved")
	}
	// another browser, without a login
	visit := func(path string) (string, string) {
		c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := c.Get(e.srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.Header.Get("Location"), resp.Header.Get("Set-Cookie")
	}
	if to, cookie := visit("/onboarding/login/" + strings.Repeat("0", 64)); to != "/login" || cookie != "" {
		t.Fatalf("a wrong token: %s", to)
	}
	if to, cookie := visit("/onboarding/login/" + token + "?to=passkey"); to != "/security/passkeys" || cookie == "" {
		t.Fatalf("signed in on the new address: %s %q", to, cookie)
	}
	if to, _ := visit("/onboarding/login/" + token); to != "/login" {
		t.Fatalf("it works once: %s", to)
	}
}

func TestSetupLoginExpiresAndChecksTheAccount(t *testing.T) {
	e := newSetupEnv(t, "Community")
	u, _ := e.db.UserByUsername("admin")
	token, err := newSetupLogin(u.ID, true)
	if err != nil {
		t.Fatal(err)
	}
	var l setupLogin
	_ = json.Unmarshal([]byte(e.read("login.json")), &l)
	l.Expires = time.Now().Add(-time.Second)
	raw, _ := json.Marshal(l)
	e.write("login.json", string(raw))
	e.c.Jar = nil
	login := func(token string) string {
		_, body := e.get("/onboarding/login/" + token)
		return body
	}
	e.c.CheckRedirect = func(r *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	if body := login(token); !strings.Contains(body, "/login") {
		t.Fatalf("expired: %s", body)
	}
	token, _ = newSetupLogin(u.ID, true)
	_ = e.db.SetActive("admin", false)
	if body := login(token); !strings.Contains(body, `"/login"`) {
		t.Fatalf("a suspended administrator can't use it: %s", body)
	}
}

func TestSetupCloseAndResumeCard(t *testing.T) {
	e := newSetupEnv(t, "Community")
	if setupResumeCard() != nil {
		t.Fatal("never opened, nothing to continue")
	}
	e.done("defaults", map[string]string{"webserver": "nginx"})
	if code, _ := e.post("/onboarding/close", nil); code != http.StatusOK || !quickStartDismissed() {
		t.Fatal("closed")
	}
	if c := setupResumeCard(); c == nil || c.Done != 1 || c.All != 10 {
		t.Fatalf("card: %+v", c)
	}
	e.post("/onboarding/hide", nil)
	if setupResumeCard() != nil {
		t.Fatal("hidden")
	}
	_ = os.Remove(SetupResumeHiddenPath)
	_, _ = updateSetupState(func(st *setupState) {
		for _, s := range setupSteps {
			st.Done[s] = "done"
		}
	})
	if setupResumeCard() != nil {
		t.Fatal("all done, no card")
	}
}

// going through it again without touching anything leaves every file as it is, whatever is half on
func TestSetupSavingAgainChangesNothing(t *testing.T) {
	e := newSetupEnv(t, "Enterprise")
	_, _ = setupModules([]string{"emails", "gavran", "phpmyadmin", "malware_scan"}, []string{"webmail"})
	_, _ = setIniValues(NotificationsConfigPath, map[string]map[string]string{"DEFAULT": {"ssh": "no", "login": "yes", "services": "panel"}, "ACTIONS": {"user_create": "yes", "admin_create": "no"}})
	_, _ = setIniValues(config.OpenpanelConfigPath, map[string]map[string]string{"SMTP": {"mail_server": "localhost", "mail_port": "25", "mail_use_tls": "True", "mail_use_ssl": "False", "mail_username": "me"}, "DEFAULT": {"email": ""}})
	e.write("imunify-installed", "")
	e.write("defaults.env", strings.ReplaceAll(e.read("defaults.env"), `"`, ""))
	p := e.page()
	files := []string{"openpanel.config", "notifications.ini", "defaults.env", "defaults.yml"}
	before := map[string]string{}
	for _, f := range files {
		before[f] = e.read(f)
	}
	for _, step := range []string{"services", "security", "notifications", "defaults", "look", "languages"} {
		v := p.Form[step]
		if step == "services" {
			v["mail"] = "1"
		}
		e.done(step, v)
	}
	for _, f := range files {
		if got := e.read(f); got != before[f] {
			t.Errorf("%s changed:\n%s\n--- was\n%s", f, got, before[f])
		}
	}
	if e.ran("imunify stop") || e.ran("malware-realtime") {
		t.Errorf("the scanners stay as they are: %v", e.calls)
	}
}

// --- files are changed in place ---

func TestSetIniValues(t *testing.T) {
	e := newSetupEnv(t, "Community")
	p := e.write("x.ini", "# top\n[A]\none=1\n# two=old\n\n[B]\nthree = 3\n")
	changed, err := setIniValues(p, map[string]map[string]string{"A": {"one": "x=y", "two": "2"}, "B": {"three": "3"}, "C": {"new": "4"}})
	if err != nil || !changed {
		t.Fatal(changed, err)
	}
	if got, want := e.read("x.ini"), "# top\n[A]\none=x=y\n# two=old\ntwo=2\n\n[B]\nthree=3\n\n[C]\nnew=4\n"; got != want {
		t.Fatalf("got\n%s", got)
	}
	if changed, err = setIniValues(p, map[string]map[string]string{"A": {"one": "x=y"}}); changed || err != nil {
		t.Fatal("nothing to change")
	}
	if _, err = setIniValues(p, map[string]map[string]string{"A": {"one": "1\n[PANEL]\napi=on"}}); err == nil {
		t.Fatal("a line break would add settings")
	}
}

// --- activity log ---

func TestSetupActivityLog(t *testing.T) {
	e := newSetupEnv(t, "Community")
	e.save("defaults", "draft", map[string]string{"webserver": "nginx"})
	e.save("defaults", "go", nil)
	if n := len(activity.Read("admin")); n != 0 {
		t.Fatalf("typing isn't an action: %d", n)
	}
	e.done("defaults", map[string]string{"webserver": "nginx"})
	lines := activity.Read("admin")
	if len(lines) != 1 || lines[0].Action != "Saved the Defaults step of the server setup" {
		t.Fatalf("log: %+v", lines)
	}
}

// the request has to carry the port, OpenAdmin drops everything that comes without it
func TestSetupHTTPSAsksWithThePort(t *testing.T) {
	var host string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { host = r.Host }))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	if setupHTTPS("example.com", port) {
		t.Fatal("a certificate nobody trusts can't pass")
	}
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	swapSetup(t, &setupRootCAs, pool)
	if !setupHTTPS("example.com", port) || host != "example.com:"+port {
		t.Fatalf("asked for %q", host)
	}
}
