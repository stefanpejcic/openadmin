package handlers

import (
	"database/sql/driver"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	sqlmock "github.com/DATA-DOG/go-sqlmock"

	"openadmin/internal/paneldb"
)

const syncEnv = `# image versions
WEB_SERVER="nginx"
MYSQL_TYPE="mysql"
NGINX_CPU="0.5"
NGINX_RAM="0.5G"
MYSQL_ROOT_PASSWORD="secret"
HTTP_PORT="8080"
#PROXY_HTTP_PORT="8081"
`

const syncCompose = `services:
  nginx:
    container_name: nginx
    ports:
      - "${HTTP_PORT}"
      - "${HTTPS_PORT}"
  apache:
    container_name: apache
    ports:
      - "${HTTP_PORT}"
      - "${HTTPS_PORT}"
  redis:
    container_name: redis
`

func syncDefaultsFiles(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	oe, oc, oa := DefaultsEnvPath, DefaultsComposeFilePath, DefaultsAutostartServicesPath
	t.Cleanup(func() { DefaultsEnvPath, DefaultsComposeFilePath, DefaultsAutostartServicesPath = oe, oc, oa })
	DefaultsEnvPath, DefaultsComposeFilePath, DefaultsAutostartServicesPath = filepath.Join(dir, ".env"), filepath.Join(dir, "c.yml"), filepath.Join(dir, "auto")
	os.WriteFile(DefaultsEnvPath, []byte(syncEnv), 0644)
	os.WriteFile(DefaultsComposeFilePath, []byte(syncCompose), 0644)
	os.WriteFile(DefaultsAutostartServicesPath, []byte("nginx\n"), 0644)
}

func TestDefaultsSync(t *testing.T) {
	syncDefaultsFiles(t)
	local := readDefaultsSync()
	if _, leaked := local["MYSQL_ROOT_PASSWORD"]; leaked || local["HTTP_PORT"] != "" || local["VARNISH"] != "off" || local["AUTOSTART"] != "nginx" || local["NGINX_RAM"] != "0.5G" {
		t.Fatalf("%v", local)
	}
	remote := map[string]string{"WEB_SERVER": "apache", "NGINX_CPU": "2", "NEW_KEY": "1", "NGINX_RAM": "1G\"; rm -rf /", "VARNISH": "on", "AUTOSTART": "nginx,redis,missing"}
	fitDefaults(local, remote)
	if want := map[string]string{"WEB_SERVER": "apache", "NGINX_CPU": "2", "VARNISH": "on", "AUTOSTART": "nginx,redis"}; !maps.Equal(remote, want) {
		t.Fatalf("%v", remote)
	}
	if err := applyDefaultsSync(remote); err != nil {
		t.Fatal(err)
	}
	after := readDefaultsSync()
	if after["WEB_SERVER"] != "apache" || after["NGINX_CPU"] != "2" || after["NGINX_RAM"] != "0.5G" || after["VARNISH"] != "on" || after["AUTOSTART"] != "nginx,redis" {
		t.Fatalf("%v", after)
	}
	env, _ := os.ReadFile(DefaultsEnvPath)
	compose, _ := os.ReadFile(DefaultsComposeFilePath)
	if !strings.Contains(string(env), `MYSQL_ROOT_PASSWORD="secret"`) || strings.Count(string(compose), "${PROXY_HTTP_PORT}") != 2 {
		t.Fatalf("%s\n%s", env, compose)
	}
	// what undo does
	if err := applyDefaultsSync(local); err != nil {
		t.Fatal(err)
	}
	env, _ = os.ReadFile(DefaultsEnvPath)
	compose, _ = os.ReadFile(DefaultsComposeFilePath)
	if string(env) != syncEnv || string(compose) != syncCompose {
		t.Fatalf("undo changed something else:\n%s\n%s", env, compose)
	}
	bad := map[string]string{"WEB_SERVER": "caddy"}
	if fitDefaults(local, bad); len(bad) != 0 {
		t.Fatal("a webserver this template doesn't have")
	}
}

func TestLimitsSyncFitsTheServer(t *testing.T) {
	old, cores := GlobalEnvPath, hostCores
	oldCompose := LimitsComposePath
	t.Cleanup(func() { GlobalEnvPath, hostCores, LimitsComposePath = old, cores, oldCompose })
	GlobalEnvPath = filepath.Join(t.TempDir(), ".env")
	LimitsComposePath = filepath.Join(t.TempDir(), "none.yml")
	hostCores = func() int { return 2 }
	os.WriteFile(GlobalEnvPath, []byte("VERSION=\"2.2.1\"\nMYSQL_VERSION=\"8.0\"\nMYSQL_CPUS=\"1\"\nMYSQL_RAM=\"1G\"\n"), 0600)
	local := readLimitsSync()
	if len(local) != 2 {
		t.Fatalf("only CPU and RAM sync: %v", local)
	}
	remote := map[string]string{"MYSQL_CPUS": "16", "MYSQL_RAM": "4G", "CADDY_CPUS": "1", "MYSQL_VERSION": "9"}
	fitLimits(local, remote)
	if want := map[string]string{"MYSQL_CPUS": "2", "MYSQL_RAM": "4G"}; !maps.Equal(remote, want) {
		t.Fatalf("%v", remote)
	}
	if err := applyLimitsSync(remote); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(GlobalEnvPath)
	if st, _ := os.Stat(GlobalEnvPath); string(raw) != "VERSION=\"2.2.1\"\nMYSQL_VERSION=\"8.0\"\nMYSQL_CPUS=\"2\"\nMYSQL_RAM=\"4G\"\n" || st.Mode().Perm() != 0600 {
		t.Fatalf("%s", raw)
	}
}

func TestPlansSync(t *testing.T) {
	old, oldDir := planSyncRun, paneldb.ResellerConfigDir
	t.Cleanup(func() { planSyncRun, paneldb.ResellerConfigDir = old, oldDir })
	paneldb.ResellerConfigDir = t.TempDir()
	os.WriteFile(filepath.Join(paneldb.ResellerConfigDir, "res.json"), []byte(`{"allowed_plans":[1,3],"own_plans":[3]}`), 0600)
	db, mock, _ := sqlmock.New()
	defer db.Close()
	cols := []string{"id", "name", "description", "disk_limit", "inodes_limit", "domains_limit", "websites_limit", "email_limit", "max_email_quota", "max_hourly_email", "ftp_limit", "db_limit", "cpu", "ram", "bandwidth", "feature_set", "upsell_plan_id"}
	row := func(id int, name, desc string) []driver.Value {
		return []driver.Value{id, name, desc, "10 GB", 100, 5, 5, 0, "2G", 500, 0, 3, "1", "2g", 100, "default", nil}
	}
	mock.ExpectQuery("SELECT \\* FROM plans").WillReturnRows(sqlmock.NewRows(cols).AddRow(row(1, "Standard plan", "small, cheap = 100%")...).AddRow(row(3, "res_plan", "x")...))
	plans := readPlansSync(db)
	if len(plans) != 1 {
		t.Fatalf("the reseller's own plan must stay: %v", plans)
	}
	text := plans["Standard plan"]
	args, err := planArgs(text)
	if err != nil || args[0] != "description=small, cheap = 100%" || !slices.Contains(args, "disk=10") || !slices.Contains(args, "ram=2") || !slices.Contains(args, "databases=3") {
		t.Fatal(text, args, err)
	}

	var ran []string
	planSyncRun = func(args ...string) (bool, string) {
		ran = append(ran, strings.Join(args[:3], " "))
		return !slices.Contains(args, "name=Bad"), "Error: cpu must be a number."
	}
	mock.ExpectQuery("SELECT id FROM plans").WithArgs("Bad").WillReturnRows(sqlmock.NewRows([]string{"id"}))
	mock.ExpectQuery("SELECT id FROM plans").WithArgs("Standard plan").WillReturnRows(sqlmock.NewRows([]string{"id"}).AddRow(7))
	err = applyPlansSync(db, map[string]string{"Standard plan": text, "Bad": text, "Old": "disk=1"})
	if err == nil || !strings.Contains(err.Error(), "plan Bad failed: Error: cpu must be a number") || !strings.Contains(err.Error(), "plan Old failed") {
		t.Fatal(err)
	}
	if want := []string{"plan-create name=Bad description=small, cheap = 100%", "plan-edit id=7 --no-apply"}; !slices.Equal(ran, want) {
		t.Fatalf("%q", ran)
	}
}

func TestLocalesSync(t *testing.T) {
	od, of, oi, og, on, ob := TranslationsDir, DefaultLocaleFilePath, localesInstallAllRun, localesFetchFolders, clusterNotify, localesInBackground
	t.Cleanup(func() {
		TranslationsDir, DefaultLocaleFilePath, localesInstallAllRun, localesFetchFolders, clusterNotify, localesInBackground = od, of, oi, og, on, ob
	})
	TranslationsDir, DefaultLocaleFilePath = t.TempDir(), filepath.Join(t.TempDir(), "default_locale")
	os.Mkdir(filepath.Join(TranslationsDir, "de"), 0755)
	localesInBackground = func(f func()) { f() }
	var notes []string
	clusterNotify = func(title, msg string) { notes = append(notes, title+": "+msg) }
	localesFetchFolders = func() ([]githubContentItem, int, error) {
		return []githubContentItem{{Name: "sr-rs", Type: "dir"}, {Name: "de-de", Type: "dir"}}, 200, nil
	}
	var asked []string
	localesInstallAllRun = func(l []string) error {
		asked = append(asked, l...)
		dir := filepath.Join(TranslationsDir, "sr", "LC_MESSAGES")
		os.MkdirAll(dir, 0755)
		return os.WriteFile(filepath.Join(dir, "messages.po"), []byte("x"), 0644)
	}
	if got := readLocalesSync(); got["de"] != "installed" || got["default"] != "en" {
		t.Fatal(got)
	}
	if err := applyLocalesSync(map[string]string{"sr": "installed", "default": "sr", "../x": "installed"}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(asked, []string{"sr-rs"}) || readDefaultLocale() != "sr" || len(notes) != 0 {
		t.Fatal(asked, readDefaultLocale(), notes)
	}
	// undo sets the default back and leaves the language
	if err := applyLocalesSync(map[string]string{"sr": "", "default": "en"}); err != nil || readDefaultLocale() != "en" {
		t.Fatal(err, readDefaultLocale())
	}
}
