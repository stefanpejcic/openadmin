package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	sqlmock "github.com/DATA-DOG/go-sqlmock"

	"openadmin/internal/activity"
	"openadmin/internal/admindb"
	"openadmin/internal/auth"
	"openadmin/internal/config"
	"openadmin/static"
)

const setupTestIP = "203.0.113.10"

// setupEnv is a whole fake server for the setup: files in a temp folder and commands that only write down that they ran
type setupEnv struct {
	shop *licenseShop
	*testing.T
	dir      string
	db       *admindb.DB
	setup    *Setup
	srv      *httptest.Server
	c        *http.Client
	reloads  atomic.Int32
	restarts atomic.Int32
	slow     time.Duration

	mu         sync.Mutex
	calls      []string
	containers map[string]bool
	fail       map[string]string
	mails      []string
	dns        map[string][]string
	https      map[string]bool
}

func swapSetup[T any](t *testing.T, p *T, v T) {
	t.Helper()
	old := *p
	*p = v
	t.Cleanup(func() { *p = old })
}

func (e *setupEnv) call(s string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.calls = append(e.calls, s)
}

// run writes the command down, waits like a real one in the preview and fails when the test asked for it
func (e *setupEnv) run(s string) error {
	e.call(s)
	time.Sleep(e.slow)
	e.mu.Lock()
	defer e.mu.Unlock()
	for k, msg := range e.fail {
		if strings.Contains(s, k) {
			return errors.New(msg)
		}
	}
	return nil
}

func (e *setupEnv) ran(s string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return slices.ContainsFunc(e.calls, func(c string) bool { return strings.Contains(c, s) })
}

func (e *setupEnv) setContainer(name string, on bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.containers[name] = on
}

func (e *setupEnv) path(name string) string { return filepath.Join(e.dir, name) }

func (e *setupEnv) write(name, text string) string {
	e.Helper()
	p := e.path(name)
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		e.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0644); err != nil {
		e.Fatal(err)
	}
	return p
}

func (e *setupEnv) read(name string) string {
	raw, _ := os.ReadFile(e.path(name))
	return string(raw)
}

func (e *setupEnv) unit(name string) string { return filepath.Join("units", name) }

const setupTestConfig = `# a comment that has to stay
[DEFAULT]
ns1=
email=
brand_name=
logo=
logo_dark=
favicon=
enabled_modules="dns,phpmyadmin,mysql,php"

[USERS]
onboarding=yes

[PANEL]
template=
allow_user_theme=no
autopatch=on
autoupdate=on
api=off

[LICENSE]
key=

[SMTP]
mail_server=
mail_port=465
mail_use_tls=False
mail_use_ssl=True
mail_username=
mail_password=
mail_default_sender=
`

const setupTestNotifications = `[DEFAULT]
services=panel,admin,caddy
webhook_url=
login=yes
ssh=yes
attack=yes
limit=yes
update=yes
mail=yes
rbl=yes
smtp_block=yes
load=20
cpu=90
ram=85
du=85
swap=80

[ACTIONS]
docker_update=yes
docker_backup=yes
user_create=no
`

func newSetupEnv(t *testing.T, edition string) *setupEnv {
	t.Helper()
	e := &setupEnv{T: t, dir: t.TempDir(), containers: map[string]bool{"openpanel": true, "openpanel_dns": true}, fail: map[string]string{}, dns: map[string][]string{}, https: map[string]bool{}}
	cfg := e.write("openpanel.config", setupTestConfig)
	swapSetup(t, &config.OpenpanelConfigPath, cfg)
	swapSetup(t, &ModulesConfigFilePath, cfg)
	swapSetup(t, &UpdatesConfigFilePath, cfg)
	swapSetup(t, &chromeSite.ModulesConfig, cfg)
	swapSetup(t, &chromeSite.LicenseType, edition)
	swapSetup(t, &chromeSite.PublicIP, setupTestIP)
	swapSetup(t, &ChromeLicenseValid, nil)
	swapSetup(t, &NotificationsConfigPath, e.write("notifications.ini", setupTestNotifications))
	swapSetup(t, &FeaturesDir, filepath.Dir(e.write("features/default.txt", "phpmyadmin\n"))+"/")
	swapSetup(t, &SetupStatePath, e.path("setup.json"))
	swapSetup(t, &SetupResumeHiddenPath, e.path("card"))
	swapSetup(t, &SetupLoginPath, e.path("login.json"))
	swapSetup(t, &ChromeQuickStartSkipFilePath, e.path("quick_start.dismissed"))
	swapSetup(t, &ChromeTourSkipFilePath, e.path("tour.skip"))
	swapSetup(t, &DefaultsEnvPath, e.write("defaults.env", "# defaults\nWEB_SERVER=\"apache\"\nMYSQL_TYPE=\"mariadb\"\nDEFAULT_PHP_VERSION=8.5\nOTHER=1\n"))
	compose, err := os.ReadFile("testdata/defaults-compose.yml")
	if err != nil {
		compose = []byte("services:\n  apache:\n    image: x\n  nginx:\n    image: x\n  openresty:\n    image: x\n  openlitespeed:\n    image: x\n  litespeed:\n    image: x\n  mysql:\n    image: docker.io/library/mysql:8.4\n  mariadb:\n    image: x\n")
	}
	swapSetup(t, &DefaultsComposeFilePath, e.write("defaults.yml", string(compose)))
	for _, v := range []string{"7.4", "8.4", "8.5"} {
		e.write("php/"+v+".ini", "")
	}
	swapSetup(t, &phpIniDir, e.path("php"))
	swapSetup(t, &defaultsPHPWatchRun, func() (map[string]phpVersionStatus, error) {
		return map[string]phpVersionStatus{"7.4": {EOLDate: "2022-11-28"}, "8.4": {EOLDate: "2098-12-31"}, "8.5": {EOLDate: "2099-12-31"}}, nil
	})
	resetPHPWatchCache()
	t.Cleanup(resetPHPWatchCache)
	swapSetup(t, &TranslationsDir, e.path("translations"))
	swapSetup(t, &DefaultLocaleFilePath, e.path("default_locale"))
	swapSetup(t, &BackupEnvPath, e.write("backup.env", "# backups\nBACKUP_RETENTION_DAYS=-1\n#SSH_HOST_NAME=\n"))
	swapSetup(t, &adminBackupsSkeletonMarker, e.path("skeleton/admin.backups"))
	swapSetup(t, &CronFilePath, e.write("cron", "59 23 31 2 * root /usr/local/bin/opencli docker-backup\n"))
	swapSetup(t, &BrandDir, e.path("brand"))
	swapSetup(t, &PanelThemesDir, e.path("templates"))
	swapSetup(t, &SSHAuthorizedKeysPath, e.path("ssh/authorized_keys"))
	swapSetup(t, &SSHDConfigPath, e.write("sshd_config", "PasswordAuthentication yes\nPermitRootLogin yes\n"))
	swapSetup(t, &sshEffectiveRun, func() (sshSettings, bool) { return sshSettings{}, false })
	swapSetup(t, &sshStatusRun, func() string {
		if fileExists(e.path("units/ssh")) {
			return "active"
		}
		return "inactive"
	})
	swapSetup(t, &ImporterOpenPanelImportLogDir, e.path("imports"))
	swapSetup(t, &importerBackupSearchDirs, []string{e.path("root")})
	swapSetup(t, &EmailsMailComposeFile, e.path("mail/compose.yml"))
	swapSetup(t, &EmailsInstallPIDFile, e.path("mail.pid"))
	swapSetup(t, &EmailsInstallLogPath, e.path("mail.log"))
	swapSetup(t, &FTPInstallPIDFile, e.path("ftp.pid"))
	swapSetup(t, &FTPInstallLogPath, e.path("ftp.log"))
	swapSetup(t, &FTPUsersFilePath, e.path("ftp.users"))
	swapSetup(t, &CrowdSecInstallPIDFile, e.path("crowdsec.pid"))
	swapSetup(t, &CrowdSecInstallLogPath, e.path("crowdsec.log"))
	swapSetup(t, &ImunifyInstallPIDFile, e.path("imunify.pid"))
	swapSetup(t, &ImunifyInstallLogPath, e.path("imunify.log"))
	swapSetup(t, &ModulesDockerComposePath, e.write("docker-compose.yml", "services:\n  gavran:\n    image: x\n  phpmyadmin:\n    image: x\n"))
	swapSetup(t, &ModulesRndcKeyPath, e.write("rndc.key", "x"))
	swapSetup(t, &GavranEnvPath, e.path("gavran/gavran.env"))
	swapSetup(t, &GeneralOpenadminRestartFlagPath, e.path("restart"))
	swapSetup(t, &activity.Dir, e.path("activity"))
	swapSetup(t, &UsageNoticeSeenFile, e.path("usage_seen"))
	resetMailserverStatus()
	t.Cleanup(resetMailserverStatus)

	e.write("units/csf", "")
	e.write("units/ssh", "")
	on := func(u string) bool { return fileExists(e.path(e.unit(u))) }
	setUnit := func(u string, up bool) {
		if up {
			e.write(e.unit(u), "")
		} else {
			_ = os.Remove(e.path(e.unit(u)))
		}
	}
	swapSetup(t, &setupInstallPoll, time.Millisecond)
	swapSetup(t, &setupDomainPoll, time.Millisecond)
	swapSetup(t, &setupDomainWait, 30*time.Millisecond)
	swapSetup(t, &setupFinishWait, time.Second)
	swapSetup(t, &setupReloadPanel, func() { e.reloads.Add(1) })
	swapSetup(t, &setupContainers, func() map[string]bool {
		e.mu.Lock()
		defer e.mu.Unlock()
		out := map[string]bool{}
		for k, v := range e.containers {
			out[k] = v
		}
		return out
	})
	swapSetup(t, &controlServiceRun, func(name, kind, action string) (bool, string) {
		if err := e.run("control " + name + " " + action); err != nil {
			return false, err.Error()
		}
		if kind == "docker" {
			e.setContainer(name, action == "start")
		} else {
			setUnit(name, action == "start")
		}
		return true, ""
	})
	swapSetup(t, &setupCommand, func(name string, args ...string) error {
		if name == "systemctl" && strings.Contains(strings.Join(args, " "), "imunify") {
			if args[0] == "disable" {
				e.write("imunify-off", "")
			} else {
				_ = os.Remove(e.path("imunify-off"))
			}
		}
		cmd := name + " " + strings.Join(args, " ")
		if err := e.run(cmd); err != nil {
			return err
		}
		switch {
		case strings.HasPrefix(cmd, "opencli crowdsec"):
			setUnit("crowdsec", args[1] == "start")
		case strings.HasPrefix(cmd, "opencli malware-realtime"):
			setUnit("openpanel-realtime-scan", args[1] == "enable")
		}
		return nil
	})
	swapSetup(t, &setupUnitActive, on)
	swapSetup(t, &setupHasCrowdSec, func() bool { return fileExists(e.path("crowdsec-installed")) })
	swapSetup(t, &setupSSHSystemctl, func(args ...string) error {
		u := args[len(args)-1]
		setUnit(strings.Replace(u, "sshd", "ssh", 1), args[0] == "enable")
		return e.run("systemctl " + strings.Join(args, " "))
	})
	swapSetup(t, &sshUpdateSettingsRun, func(s sshSettings) error {
		if err := e.run("sshd password=" + s.PasswordAuth + " root=" + s.PermitRootLogin); err != nil {
			return err
		}
		raw, _ := sshReadConfig()
		if s.PasswordAuth != "" {
			raw = "PasswordAuthentication " + s.PasswordAuth + "\nPubkeyAuthentication yes\nPermitRootLogin yes\n"
		}
		return os.WriteFile(SSHDConfigPath, []byte(raw), 0644)
	})
	swapSetup(t, &sshAddAuthorizedKeyRun, func(k string) error {
		e.write("ssh/authorized_keys", k+"\n")
		return e.run("add key")
	})
	swapSetup(t, &emailsInstallRun, func() error {
		if err := e.run("install mail"); err != nil {
			e.write("mail.log", err.Error()+"\n")
			return nil
		}
		e.write("mail/compose.yml", "")
		e.setContainer("openadmin_mailserver", true)
		return nil
	})
	swapSetup(t, &emailsPodmanPsRun, func(...string) (string, error) { return "openadmin_mailserver\n", nil })
	swapSetup(t, &ftpInstallRun, func() error {
		if err := e.run("install ftp"); err != nil {
			e.write("ftp.log", err.Error()+"\n")
			return nil
		}
		e.setContainer("openadmin_ftp", true)
		return nil
	})
	swapSetup(t, &ftpPsRun, func() (string, error) {
		if setupContainers()["openadmin_ftp"] {
			return "openadmin_ftp", nil
		}
		return "", nil
	})
	swapSetup(t, &crowdsecInstallRun, func() error {
		if err := e.run("install crowdsec"); err != nil {
			e.write("crowdsec.log", err.Error()+"\n")
			return nil
		}
		e.write("crowdsec-installed", "")
		setUnit("crowdsec", true)
		return nil
	})
	swapSetup(t, &imunifyCommandAvailableRun, func(string) bool { return fileExists(e.path("imunify-installed")) })
	swapSetup(t, &setupImunifyOn, func() bool { return fileExists(e.path("imunify-installed")) && !fileExists(e.path("imunify-off")) })
	swapSetup(t, &imunifyInstallRun, func() error {
		if err := e.run("install imunify"); err != nil {
			e.write("imunify.log", err.Error()+"\n")
			return nil
		}
		e.write("imunify-installed", "")
		return nil
	})
	swapSetup(t, &clamavPrepareRun, func() { e.call("prepare clamav") })
	swapSetup(t, &gavranBackground, func(f func()) { f() })
	swapSetup(t, &gavranRun, func(name string, args ...string) (string, error) {
		cmd := name + " " + strings.Join(args, " ")
		if strings.Contains(cmd, "inspect") {
			return "", errors.New("no such container")
		}
		if err := e.run(cmd); err != nil {
			return err.Error(), err
		}
		e.setContainer(args[len(args)-1], !strings.Contains(cmd, " rm "))
		return "", nil
	})
	swapSetup(t, &localesInstallAllRun, func(l []string) error {
		if err := e.run("locales " + strings.Join(l, " ")); err != nil {
			return err
		}
		for _, x := range l {
			e.write("translations/"+localeBase(x)+"/LC_MESSAGES/messages.po", "")
			if p := localePoPath(x); !fileExists(p) {
				_ = os.MkdirAll(filepath.Dir(p), 0755)
				_ = os.WriteFile(p, nil, 0644)
			}
		}
		return nil
	})
	swapSetup(t, &localesFlushCacheRun, func() { e.call("flush locales") })
	swapSetup(t, &backupsFetchSSHHostKey, func(host, _, _ string) (string, error) {
		if err := e.run("hostkey " + host); err != nil {
			return "", err
		}
		return host + " ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEh0dHA", nil
	})
	swapSetup(t, &mailerSendRun, func(c mailerSMTPConfig, to, subject, _ string) error {
		e.mu.Lock()
		e.mails = append(e.mails, c.Server+" "+c.Username+" "+c.Password+" > "+to+": "+subject)
		e.mu.Unlock()
		return e.run("mail " + c.Server)
	})
	swapSetup(t, &setupPTRRun, func() (deliverabilityPTR, bool) {
		time.Sleep(e.slow)
		return deliverabilityPTR{Label: "PTR"}, e.ran("install mail") && !e.ran("ptr is fine")
	})
	setupPTR.asked, setupPTR.bad = false, nil
	swapSetup(t, &setupLocalIPs, func() []net.IP { return []net.IP{net.ParseIP("2001:db8::10")} })
	swapSetup(t, &setupLookup, func(_ context.Context, d string) ([]net.IP, error) {
		time.Sleep(e.slow / 4)
		if d == "broken.example.com" {
			return nil, errors.New("timeout")
		}
		var out []net.IP
		for _, ip := range e.dns[d] {
			out = append(out, net.ParseIP(ip))
		}
		return out, nil
	})
	domain := ""
	swapSetup(t, &generalAdminDomainRun, func() (string, error) {
		e.mu.Lock()
		defer e.mu.Unlock()
		return domain, nil
	})
	swapSetup(t, &generalOpenadminPortRun, func() (string, error) { return "2087", nil })
	swapSetup(t, &generalOpenpanelPortRun, func() (string, error) { return "2083", nil })
	swapSetup(t, &generalSetDomainRun, func(d string) {
		_ = e.run("domain set " + d)
		e.mu.Lock()
		domain = d
		e.mu.Unlock()
	})
	swapSetup(t, &setupHasCert, func(d string) bool { time.Sleep(e.slow); return !strings.HasPrefix(d, "blocked.") })
	swapSetup(t, &SetupMailEnvPath, e.write("mail.env", "WEBMAIL_CLIENT=golub\n"))
	swapSetup(t, &setupReach, func(string, string) error { return nil })
	swapSetup(t, &setupCertLoads, func(string) bool { return !e.https["cert"] })
	swapSetup(t, &setupHTTPS, func(d, port string) bool { time.Sleep(e.slow); return !e.https[port] })
	swapSetup(t, &setupCaddyLog, func(time.Time) string { return "" })
	swapSetup(t, &setupCreateAccount, func(args []string) error { return e.run(strings.Join(args, " ")) })
	swapSetup(t, &licenseRunOpenCLI, func(args ...string) (string, string, error) {
		e.call(strings.Join(args, " "))
		if strings.HasPrefix(args[2], "enterprise-good") {
			chromeSite.LicenseType = "Enterprise"
			return "{}", "", nil
		}
		return `{"error":"License is invalid."}`, "", errors.New("exit status 1")
	})
	setupJobs.Lock()
	setupJobs.list, setupJobs.locks = map[string]setupJob{}, map[string]*sync.Mutex{}
	setupJobs.Unlock()

	swapSetup(t, &admindb.Path, e.path("users.db"))
	if e.db, err = admindb.Open(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.db.Close() })
	sql, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sql.Close() })
	mock.MatchExpectationsInOrder(false)
	for range 200 {
		mock.ExpectQuery("SELECT .* FROM plans").WillReturnRows(sqlmock.NewRows([]string{"id", "name", "disk_limit", "cpu", "ram"}).AddRow(1, "Standard plan", "5 GB", "2", "2g").AddRow(2, "Developer Plus", "10 GB", "4", "6g"))
	}
	e.setup = &Setup{MySQL: sql, DB: e.db, Sessions: auth.NewManager("test-secret", false), PublicIP: setupTestIP, Restart: func() { e.restarts.Add(1) }}
	// jobs of this test end before its fakes are put back
	t.Cleanup(setupJobs.wg.Wait)

	mux := http.NewServeMux()
	opts := auth.Options{}
	mux.HandleFunc("GET /onboarding", e.setup.ServePage)
	mux.HandleFunc("GET /onboarding/login/{token}", e.setup.ServeLogin)
	for path, h := range map[string]http.HandlerFunc{
		"GET /onboarding/status": e.setup.ServeStatus, "GET /onboarding/backups": e.setup.ServeBackupFiles, "POST /onboarding/save": e.setup.ServeSave,
		"POST /onboarding/close": e.setup.ServeClose, "POST /onboarding/hide": e.setup.ServeHideCard, "POST /onboarding/finish": e.setup.ServeFinish,
		"POST /onboarding/license": e.setup.ServeLicense, "POST /onboarding/dns": e.setup.ServeDNS, "POST /onboarding/domain/retry": e.setup.ServeDomainRetry,
		"POST /onboarding/join": e.setup.ServeJoin, "POST /onboarding/ptr": e.setup.ServePTR, "POST /onboarding/2fa": e.setup.ServeTwoFA,
		"POST /onboarding/brand": e.setup.ServeBrand, "POST /onboarding/test-email": e.setup.ServeTestEmail, "POST /onboarding/test-backup": e.setup.ServeTestBackup,
		"POST /onboarding/import": e.setup.ServeImport, "POST /onboarding/billing": e.setup.ServeBilling, "GET /brand/{file}": ServeBrandFile,
	} {
		mux.HandleFunc(path, auth.RequireAdmin(e.setup.Sessions, opts, h))
	}
	fakeLicenseShop(t, e)
	order := &LicenseOrder{Restart: func() { e.restarts.Add(1) }}
	for path, h := range map[string]http.HandlerFunc{
		"GET /license/order": order.ServeState, "POST /license/order/start": order.ServeStart, "POST /license/order/confirm": order.ServeConfirm,
		"POST /license/order/check": order.ServeCheck, "POST /license/order/pay": order.ServePay, "POST /license/order/forget": order.ServeForget,
		"GET /license": (&LicensePage{Sessions: e.setup.Sessions}).ServeLicense,
	} {
		mux.HandleFunc(path, auth.RequireAdmin(e.setup.Sessions, opts, h))
	}
	mux.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static.Files)))
	mux.HandleFunc("GET /as/{role}", func(w http.ResponseWriter, r *http.Request) {
		role := r.PathValue("role")
		if u, err := e.db.UserByUsername(role); err != nil || u == nil {
			_ = e.db.CreateUser(role, "x", role)
		}
		u, err := e.db.UserByUsername(role)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = auth.LoginUser(w, r, e.setup.Sessions, u, "203.0.113.1")
		http.Redirect(w, r, "/onboarding", http.StatusSeeOther)
	})
	for _, p := range []string{"/dashboard", "/plans", "/server/cluster", "/security/passkeys"} {
		mux.HandleFunc("GET "+p, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "page "+p) })
	}
	e.srv = httptest.NewServer(auth.WithUserLoader(e.setup.Sessions, e.db)(ActivityMiddleware(mux)))
	t.Cleanup(e.srv.Close)
	jar, _ := cookiejar.New(nil)
	e.c = &http.Client{Jar: jar}
	e.get("/as/admin")
	return e
}

func (e *setupEnv) get(path string) (int, string) {
	e.Helper()
	resp, err := e.c.Get(e.srv.URL + path)
	if err != nil {
		e.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func (e *setupEnv) post(path string, form url.Values) (int, map[string]any) {
	e.Helper()
	resp, err := e.c.PostForm(e.srv.URL+path, form)
	if err != nil {
		e.Fatal(err)
	}
	return e.answer(resp)
}

func (e *setupEnv) answer(resp *http.Response) (int, map[string]any) {
	defer func() { _ = resp.Body.Close() }()
	out := map[string]any{}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (e *setupEnv) save(step, action string, v map[string]string) (int, map[string]any) {
	e.Helper()
	next := ""
	if i := slices.Index(setupSteps, step); i >= 0 && i+1 < len(setupSteps) {
		next = setupSteps[i+1]
	}
	raw, _ := json.Marshal(setupSaveRequest{Step: step, Action: action, Next: next, Values: v})
	resp, err := e.c.Post(e.srv.URL+"/onboarding/save", "application/json", strings.NewReader(string(raw)))
	if err != nil {
		e.Fatal(err)
	}
	return e.answer(resp)
}

// done saves a step that has to be accepted and waits for everything it started
func (e *setupEnv) done(step string, v map[string]string) {
	e.Helper()
	if code, out := e.save(step, "done", v); code != http.StatusOK {
		e.Fatalf("%s was not saved: %d %v", step, code, out)
	}
	setupJobs.wg.Wait()
}

// refused saves a step that has to be turned down because of one field
func (e *setupEnv) refused(step, field string, v map[string]string) string {
	e.Helper()
	code, out := e.save(step, "done", v)
	if code != http.StatusBadRequest || out["field"] != field {
		e.Fatalf("%s with %v: want an error on %q, got %d %v", step, v, field, code, out)
	}
	msg, _ := out["error"].(string)
	return msg
}

func (e *setupEnv) ini(section, key string) string {
	return config.Load(config.OpenpanelConfigPath).Get(section, key, "")
}

type setupPageJSON struct {
	State   setupState                   `json:"state"`
	Now     map[string]map[string]string `json:"now"`
	Form    map[string]map[string]string `json:"form"`
	Status  map[string]any               `json:"status"`
	Options struct {
		First      string              `json:"first"`
		Enterprise bool                `json:"enterprise"`
		Webservers []string            `json:"webservers"`
		PHP        []setupPHP          `json:"php"`
		Plans      []map[string]string `json:"plans"`
		License    string              `json:"license"`
	} `json:"options"`
	Next string `json:"next"`
}

func (e *setupEnv) page() setupPageJSON {
	e.Helper()
	code, body := e.get("/onboarding")
	if code != http.StatusOK {
		e.Fatalf("page: %d", code)
	}
	_, raw, ok := strings.Cut(body, `id="setup-data">`)
	if !ok {
		e.Fatalf("no data in the page: %s", truncate(body))
	}
	raw, _, _ = strings.Cut(raw, "</script>")
	var p setupPageJSON
	if err := json.Unmarshal([]byte(raw), &p); err != nil {
		e.Fatal(err)
	}
	return p
}

// TestSetupPreview keeps the fake server open for a look in a browser or for Playwright, SETUP_PREVIEW=127.0.0.1:8818 go test -run TestSetupPreview -timeout 0 ./internal/handlers
func TestSetupPreview(t *testing.T) {
	addr := os.Getenv("SETUP_PREVIEW")
	if addr == "" {
		t.Skip("only with SETUP_PREVIEW")
	}
	edition := os.Getenv("SETUP_EDITION")
	if edition == "" {
		edition = "Community"
	}
	e := newSetupEnv(t, edition)
	e.slow = 1500 * time.Millisecond
	setupDomainWait, setupDomainPoll = 4*time.Second, 200*time.Millisecond
	e.dns = map[string][]string{"panel.example.com": {setupTestIP}, "blocked.example.com": {setupTestIP}, "cloudflare.example.com": {"104.16.1.1"}, "old.example.com": {"198.51.100.7"}, "six.example.com": {setupTestIP, "2001:db8:ffff::1"}}
	for _, theme := range []string{"modern", "saturn", "minimal"} {
		e.write("themes/"+theme+"/base.html", "x")
		e.write("themes/"+theme+"/readme.txt", "Theme Name: "+theme+"\n")
	}
	swapSetup(t, &PanelThemesDir, e.path("themes"))
	e.write("root/user.admin.shop.tar.zst", "x")
	e.write("root/backup_customer1_2026-12-29.tar.gz", "x")
	e.write("root/cpmove-shop.tar.gz", "x")
	e.write("root/backup-12.29.2026_04-12-08_blog.tar.gz", "x")
	fakeSetupImport(e)
	swapSetup(t, &setupTestBackup, func(context.Context, string, map[string]string) (string, error) {
		return setupBackupWrote, e.run("test backup")
	})
	swapSetup(t, &setupJoinCode, func() (string, error) { return "opjoin-example", nil })
	l, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("http://%s/as/admin", addr)
	_ = (&http.Server{Handler: e.srv.Config.Handler, ReadHeaderTimeout: time.Minute}).Serve(l)
}

func fakeSetupImport(e *setupEnv) {
	start := func(name string) error {
		if err := e.run("import " + name); err != nil {
			return err
		}
		e.write("imports/2026.log", "Import started\nPID: 0\nCopying files\nSUCCESS: done\n")
		return nil
	}
	swapSetup(e.T, &importerRestoreOpenPanelBackupRun, func(p, _ string) error { return start("openpanel " + p) })
	swapSetup(e.T, &importerCloneAndRunImportScriptRun, func(n, p, plan string, extra []string) (bool, error) {
		return false, start(n + " " + p + " " + plan + " " + strings.Join(extra, " "))
	})
}
