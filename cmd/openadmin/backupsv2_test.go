package main

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"openadmin/internal/admindb"
	"openadmin/internal/auth"
	"openadmin/internal/cluster"
	"openadmin/internal/config"
	"openadmin/internal/handlers"
	"openadmin/internal/license"
)

// ownersDB answers every query about users from a fixed list
type ownersDB struct{ users [][2]string }

func (d ownersDB) Connect(context.Context) (driver.Conn, error) { return ownersConn{d.users}, nil }
func (d ownersDB) Driver() driver.Driver                        { return nil }

type ownersConn struct{ users [][2]string }

func (ownersConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not here") }
func (ownersConn) Close() error                        { return nil }
func (ownersConn) Begin() (driver.Tx, error)           { return nil, errors.New("not here") }

func (c ownersConn) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	rows := &ownersRows{cols: []string{"username", "owner"}}
	switch {
	case q == "SELECT username, owner FROM users":
		for _, u := range c.users {
			rows.rows = append(rows.rows, []driver.Value{u[0], u[1]})
		}
	case strings.HasPrefix(q, "SELECT 1 FROM users WHERE (username = ? OR"):
		// the check in front of the API routes, it takes the plain name of a suspended account too
		rows.cols = []string{"1"}
		for _, u := range c.users {
			if (u[0] == args[0].Value || strings.HasPrefix(u[0], "SUSPENDED_") && u[0][25:] == args[1].Value) && u[1] == args[2].Value {
				rows.rows = append(rows.rows, []driver.Value{int64(1)})
			}
		}
	case strings.HasPrefix(q, "SELECT COUNT(*) FROM users WHERE username"):
		rows.cols = []string{"n"}
		n := int64(0)
		for _, u := range c.users {
			if u[0] == args[0].Value {
				n++
			}
		}
		rows.rows = append(rows.rows, []driver.Value{n})
	default:
		return nil, errors.New("not here")
	}
	return rows, nil
}

type ownersRows struct {
	cols []string
	rows [][]driver.Value
}

func (r *ownersRows) Columns() []string { return r.cols }
func (r *ownersRows) Close() error      { return nil }
func (r *ownersRows) Next(dest []driver.Value) error {
	if len(r.rows) == 0 {
		return io.EOF
	}
	copy(dest, r.rows[0])
	r.rows = r.rows[1:]
	return nil
}

type cliCall struct {
	actor, stdin string
	args         []string
}

// fakeBackups stands in for opencli and remembers what it was asked
type fakeBackups struct {
	mu       sync.Mutex
	calls    []cliCall
	answer   func(args []string) (string, error)
	download []byte
	cutOff   error // comes after download was sent
}

func (f *fakeBackups) note(actor, stdin string, args []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, cliCall{actor, stdin, args})
}

func (f *fakeBackups) take() []cliCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.calls
	f.calls = nil
	return c
}

func (f *fakeBackups) Output(_ context.Context, actor string, stdin []byte, args ...string) ([]byte, error) {
	f.note(actor, string(stdin), args)
	if f.answer == nil {
		return []byte("{}"), nil
	}
	out, err := f.answer(args)
	return []byte(out), err
}

func (f *fakeBackups) Stream(_ context.Context, actor string, w io.Writer, args ...string) error {
	f.note(actor, "", args)
	_, _ = w.Write(f.download)
	return f.cutOff
}

func (f *fakeBackups) Start(actor string, commands ...[]string) error {
	for _, c := range commands {
		f.note(actor, "", c)
	}
	return nil
}

var backupUsers = [][2]string{
	{"alice", ""}, {"rita1", "rita"}, {"SUSPENDED_20270101000000_rita2", "rita"},
	{"omar1", "omar"}, {"bob", "omar"}, {"SUSPENDED_20270101000000_bob", "rita"},
}

const (
	adminSettings = `{"enabled":true,"destination":{"type":"s3","values":{"AWS_S3_BUCKET_NAME":"admin-bucket","AWS_SECRET_ACCESS_KEY":"********"}},"schedule":"0 3 * * *","retention":{"mode":"days","days":14},"limits":{"cpu":"1.0","memory":"1g","parallel":2},"notify":{"urls":["slack://********"],"level":"error"}}`
	ritaSettings  = `{"enabled":true,"destination":{"type":"s3","values":{"AWS_S3_BUCKET_NAME":"rita","AWS_ENDPOINT":"s3.example.com","AWS_ACCESS_KEY_ID":"a","AWS_SECRET_ACCESS_KEY":"********"}},"schedule":"0 4 * * *","retention":{"mode":"last","last":7},"limits":{"cpu":"1.0","memory":"1g"},"notify":{"urls":[],"level":"error"}}`
)

func backupAnswers(args []string) (string, error) {
	switch strings.Join(args[:min(2, len(args))], " ") {
	case "backups-config get":
		if slices.Contains(args, "--reseller=rita") {
			return ritaSettings, nil
		}
		return adminSettings, nil
	}
	if args[0] == "backups-accounts" {
		// everything, as if opencli forgot to look at --reseller
		var rows []map[string]any
		for _, u := range backupUsers {
			rows = append(rows, map[string]any{"username": u[0], "owner": u[1], "source": "admin", "enabled": true, "last_ok": "2027-01-01T03:00:00Z", "last_run": nil, "last_error": "", "progress": nil, "paused": false, "running": false, "old_backups": false, "context": "x", "snapshots": 3, "repo_bytes": 1 << 20})
		}
		b, _ := json.Marshal(append(rows, map[string]any{"username": "ghost", "source": "admin"}))
		return string(b), nil
	}
	// the shapes of opencli internal/commands/backupscmd
	switch args[0] {
	case "backups-list":
		return `[{"id":"` + strings.Repeat("0123abcd", 8) + `","time":"2027-01-01T03:00:00+01:00","bytes":10,"added_bytes":5,"files":1,"duration":3,"types":["files","databases"],"databases":[{"name":"shop","engine":"mysql","bytes":8}],"mailboxes":[],"domains":[],"incomplete":true}]`, nil
	case "backups-files":
		return `{"dirs":[{"name":"example.com"}],"files":[]}`, nil
	case "backups-log":
		return `[{"time":"2027-01-01T03:00:00+01:00","action":"backup","status":"ok","duration":3,"detail":"","log":"done"}]`, nil
	case "backups-stats":
		return `{"total_size":1048576,"total_uncompressed_size":2097152,"snapshots_count":3,"last_check":"0001-01-01T00:00:00Z","last_prune":"2027-01-01T03:00:00+01:00","folder":"rita1-abc"}`, nil
	case "backups-key":
		return `[{"account":"alice","folder":"alice-abc","password":"the-key","created":"2027-01-01"}]`, nil
	}
	return `{"success":true,"message":"Done."}`, nil
}

type backupsPanel struct {
	t   *testing.T
	url string
	cli *fakeBackups
}

func newBackupsPanel(t *testing.T, cli *fakeBackups) *backupsPanel {
	t.Helper()
	return newBackupsPanelWith(t, cli, nil)
}

// testLicense is valid because of a saved check, it asks nobody
func testLicense(t *testing.T) *license.Checker {
	t.Helper()
	orig := license.CacheFilePath
	license.CacheFilePath = filepath.Join(t.TempDir(), "license.json")
	t.Cleanup(func() { license.CacheFilePath = orig })
	if err := os.WriteFile(license.CacheFilePath, fmt.Appendf(nil, `{"checked_at":%d}`, time.Now().Unix()), 0o600); err != nil {
		t.Fatal(err)
	}
	return license.NewChecker("enterprise-test", "")
}

func newBackupsPanelWith(t *testing.T, cli *fakeBackups, lic *license.Checker) *backupsPanel {
	t.Helper()
	dir := t.TempDir()
	origPath, origConfig := admindb.Path, config.OpenpanelConfigPath
	admindb.Path = filepath.Join(dir, "users.db")
	config.OpenpanelConfigPath = filepath.Join(dir, "openpanel.config")
	t.Cleanup(func() { admindb.Path, config.OpenpanelConfigPath = origPath, origConfig })
	if err := os.WriteFile(config.OpenpanelConfigPath, []byte("[LICENSE]\nkey=enterprise-test\n[PANEL]\napi=on\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	adminDB, err := admindb.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { adminDB.Close() })
	hash, err := auth.GeneratePasswordHash("backups-test-password")
	if err != nil {
		t.Fatal(err)
	}
	for name, role := range map[string]string{"admin": "admin", "rita": "reseller", "omar": "reseller"} {
		if err := adminDB.CreateUser(name, hash, role); err != nil {
			t.Fatal(err)
		}
	}
	db := sql.OpenDB(ownersDB{backupUsers})
	t.Cleanup(func() { db.Close() })
	h, err := newHandler(appDeps{AdminDB: adminDB, MySQL: db, SecretKey: "backups-test-secret", LicenseType: "Enterprise", LoginBlockLimit: 20, LoginRatePerMin: 1000, BackupsCLI: cli, LicenseChecker: lic})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return &backupsPanel{t, srv.URL, cli}
}

var backupsCSRF = regexp.MustCompile(`<meta name="csrf-token" content="([^"]+)"`)

// backupsLogin sends requests as one login, over the pages or the API
type backupsLogin struct {
	p      *backupsPanel
	client *http.Client
	csrf   string
	bearer string
}

func (p *backupsPanel) page(user string) *backupsLogin {
	p.t.Helper()
	jar, _ := cookiejar.New(nil)
	l := &backupsLogin{p: p, client: &http.Client{Jar: jar}}
	l.csrf = extractCSRFToken(p.t, l.get("/login").body)
	res, err := l.client.PostForm(p.url+"/login", url.Values{"username": {user}, "password": {"backups-test-password"}, "csrf_token": {l.csrf}})
	if err != nil {
		p.t.Fatal(err)
	}
	res.Body.Close()
	m := backupsCSRF.FindStringSubmatch(l.get("/backups/settings").body)
	if m == nil {
		p.t.Fatalf("%s could not log in", user)
	}
	l.csrf = html.UnescapeString(m[1])
	p.cli.take()
	return l
}

func (p *backupsPanel) api(user string) *backupsLogin {
	p.t.Helper()
	l := &backupsLogin{p: p, client: &http.Client{}}
	var got struct {
		Token string `json:"access_token"`
	}
	r := l.post("/api/", map[string]string{"username": user, "password": "backups-test-password"})
	if json.Unmarshal([]byte(r.body), &got) != nil || got.Token == "" {
		p.t.Fatalf("no token for %s: %d %s", user, r.code, r.body)
	}
	l.bearer = got.Token
	return l
}

type backupsReply struct {
	code   int
	body   string
	header http.Header
	path   string
	err    error
}

func (l *backupsLogin) send(method, path string, body any) backupsReply {
	l.p.t.Helper()
	var in io.Reader
	if s, ok := body.(string); ok {
		in = strings.NewReader(s)
	} else if body != nil {
		b, _ := json.Marshal(body)
		in = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, l.p.url+path, in)
	if err != nil {
		l.p.t.Fatal(err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if l.csrf != "" {
		req.Header.Set("X-CSRFToken", l.csrf)
	}
	if l.bearer != "" {
		req.Header.Set("Authorization", "Bearer "+l.bearer)
	}
	res, err := l.client.Do(req)
	if err != nil {
		return backupsReply{err: err}
	}
	defer res.Body.Close()
	b, err := io.ReadAll(res.Body)
	return backupsReply{res.StatusCode, string(b), res.Header, res.Request.URL.Path, err}
}

func (l *backupsLogin) get(path string) backupsReply            { return l.send("GET", path, nil) }
func (l *backupsLogin) post(path string, body any) backupsReply { return l.send("POST", path, body) }

const backupSnap = "0123abcd"

// every route of one account with a request that works for its owner
var backupAccountRoutes = []struct {
	method, path string
	body         any
}{
	{"GET", "?output=json", nil},
	{"GET", "/snapshots", nil},
	{"GET", "/files?snapshot=" + backupSnap, nil},
	{"GET", "/stats", nil},
	{"GET", "/log", nil},
	{"GET", "/download?snapshot=" + backupSnap + "&type=files&item=/html/a.txt", nil},
	{"POST", "/restore", map[string]any{"snapshot": backupSnap, "type": "files", "items": []string{"/html/a.txt"}}},
	{"POST", "/delete", map[string]any{"snapshot": backupSnap}},
	{"POST", "/enable", map[string]any{}}, {"POST", "/disable", map[string]any{}}, {"POST", "/pause", map[string]any{}},
	{"POST", "/resume", map[string]any{}}, {"POST", "/run", map[string]any{}}, {"POST", "/cancel", map[string]any{}},
	{"POST", "/check", map[string]any{}}, {"POST", "/prune", map[string]any{}}, {"POST", "/unlock", map[string]any{}}, {"POST", "/reindex", map[string]any{}},
}

func TestBackupsResellerOnlyReachesOwnAccounts(t *testing.T) {
	cli := &fakeBackups{answer: backupAnswers, download: []byte("hello")}
	p := newBackupsPanel(t, cli)
	for name, l := range map[string]*backupsLogin{"page": p.page("rita"), "api": p.api("rita")} {
		prefix := map[string]string{"page": "", "api": "/api"}[name] + "/backups/accounts/"
		cli.take()
		// bob is omar's, rita has a suspended account with the same plain name
		for _, other := range []string{"alice", "omar1", "bob", "ghost", "--all"} {
			for _, rt := range backupAccountRoutes {
				r := l.send(rt.method, prefix+other+rt.path, rt.body)
				if r.code != http.StatusNotFound && r.code != http.StatusForbidden {
					t.Errorf("%s %s %s%s: got %d %s", name, rt.method, other, rt.path, r.code, truncateBody(r.body))
				}
			}
		}
		for _, c := range cli.take() {
			t.Errorf("%s: opencli was asked for someone else's account: %v", name, c.args)
		}
		for asked, sent := range map[string]string{"rita1": "rita1", "SUSPENDED_20270101000000_rita2": "SUSPENDED_20270101000000_rita2", "SUSPENDED_20270101000000_bob": "SUSPENDED_20270101000000_bob"} {
			for _, rt := range backupAccountRoutes {
				r := l.send(rt.method, prefix+asked+rt.path, rt.body)
				want := http.StatusOK
				if rt.path == "/run" && strings.HasPrefix(asked, "SUSPENDED_") {
					want = http.StatusBadRequest
				}
				if r.code != want {
					t.Errorf("%s %s own %s%s: got %d %s", name, rt.method, asked, rt.path, r.code, truncateBody(r.body))
				}
				for _, c := range cli.take() {
					if c.args[0] != "backups-accounts" && (c.args[1] != "--account="+sent || !slices.Contains(c.args, "--reseller=rita")) || !strings.Contains(c.actor, "|rita|") {
						t.Errorf("%s %s%s ran %q as %q", name, asked, rt.path, c.args, c.actor)
					}
				}
			}
		}
	}
	// the plain name of a suspended account works as long as it means one account
	page := p.page("rita")
	cli.take()
	if r := page.get("/backups/accounts/rita2/snapshots"); r.code != 200 || cli.take()[0].args[1] != "--account=SUSPENDED_20270101000000_rita2" {
		t.Errorf("rita2: %d %s", r.code, r.body)
	}
}

func TestBackupsAccountListIsScoped(t *testing.T) {
	p := newBackupsPanel(t, &fakeBackups{answer: backupAnswers})
	names := func(r backupsReply) string {
		var rows []struct{ Username, State string }
		if err := json.Unmarshal([]byte(r.body), &rows); err != nil {
			t.Fatalf("%d %s", r.code, truncateBody(r.body))
		}
		var out []string
		for _, x := range rows {
			out = append(out, x.Username)
		}
		slices.Sort(out)
		return strings.Join(out, ",")
	}
	const mine = "SUSPENDED_20270101000000_bob,SUSPENDED_20270101000000_rita2,rita1"
	rita, admin := p.page("rita"), p.page("admin")
	if got := names(rita.get("/backups/accounts?output=json")); got != mine {
		t.Errorf("page: %s", got)
	}
	if got := names(p.api("rita").get("/api/backups/accounts")); got != mine {
		t.Errorf("api: %s", got)
	}
	if got := names(admin.get("/backups/accounts?output=json")); !strings.Contains(got, "alice") || strings.Contains(got, "ghost") {
		t.Errorf("admin: %s", got)
	}
	list := rita.get("/backups/accounts").body
	if !strings.Contains(list, "rita1") || strings.Contains(list, "omar1") || strings.Contains(list, "alice") {
		t.Error("the page of a reseller lists the wrong accounts")
	}
	if r := admin.get("/backups/accounts/alice"); r.code != 200 || !strings.Contains(r.body, "Encryption key") {
		t.Errorf("account page of the admin: %d", r.code)
	}
	if r := rita.get("/backups/accounts/rita1"); r.code != 200 || strings.Contains(r.body, "Encryption key") {
		t.Errorf("account page of a reseller: %d", r.code)
	}
	if r := rita.get("/backups/accounts/omar1"); r.code != 404 {
		t.Errorf("account page of someone else: %d", r.code)
	}
}

func TestBackupsBulkSkipsOtherAccounts(t *testing.T) {
	cli := &fakeBackups{answer: backupAnswers}
	p := newBackupsPanel(t, cli)
	page, api := p.page("rita"), p.api("rita")
	for _, action := range []string{"run", "enable", "disable", "pause", "resume", "cancel"} {
		cli.take()
		accounts := []string{"rita1", "omar1", "alice"}
		replies := map[string]backupsReply{
			"page": page.post("/backups/accounts/bulk", map[string]any{"action": action, "items": accounts}),
			"api":  api.post("/api/backups/accounts", map[string]any{"action": action, "accounts": accounts}),
		}
		for name, r := range replies {
			if r.code != 200 || strings.Count(r.body, "Account not found") != 2 {
				t.Errorf("%s %s: %d %s", name, action, r.code, r.body)
			}
		}
		calls := cli.take()
		if len(calls) != 2 {
			t.Errorf("%s: %v", action, calls)
		}
		for _, c := range calls {
			if !slices.Equal(c.args, []string{"backups-" + action, "--account=rita1", "--reseller=rita"}) {
				t.Errorf("%s ran %q", action, c.args)
			}
		}
	}
	if r := api.post("/api/backups/accounts", map[string]any{"action": "restore", "accounts": []string{"rita1"}}); r.code != 400 {
		t.Errorf("unknown action: %d", r.code)
	}
}

func TestBackupsResellerNeverSeesAdminSettingsOrKeys(t *testing.T) {
	cli := &fakeBackups{answer: backupAnswers}
	p := newBackupsPanel(t, cli)
	page, api := p.page("rita"), p.api("rita")
	for _, r := range []backupsReply{
		page.get("/backups/settings"), page.get("/backups/settings?output=json"), page.get("/backups/settings?output=json&reseller="), page.get("/backups/settings?output=json&reseller=omar"),
		api.get("/api/backups/settings"), api.get("/api/backups/settings?reseller=omar"),
	} {
		if r.code != 200 || !strings.Contains(r.body, "s3.example.com") || strings.Contains(r.body, "admin-bucket") || strings.Contains(r.body, "Download all keys") {
			t.Errorf("settings: %d %s", r.code, truncateBody(r.body))
		}
	}
	for _, l := range []*backupsLogin{page, api} {
		prefix := ""
		if l == api {
			prefix = "/api"
		}
		for _, path := range []string{"/backups/settings", "/backups/settings/test"} {
			if r := l.post(prefix+path, map[string]any{"schedule": "0 5 * * *"}); r.code != 200 {
				t.Errorf("%s: %d %s", path, r.code, r.body)
			}
		}
	}
	for _, c := range cli.take() {
		if !slices.Contains(c.args, "--reseller=rita") || !strings.Contains(c.actor, "|rita|") {
			t.Errorf("ran %q as %q", c.args, c.actor)
		}
	}
	for _, body := range []string{
		`{"reseller":"omar"}`, `{"destination":{"type":"local","values":{"LOCAL_PATH":"/srv"}}}`, `{"limits":{"cpu":"8"}}`, `{"limits":{"memory":"9g"}}`, `{"limits":{"parallel":9}}`,
	} {
		for _, r := range []backupsReply{page.post("/backups/settings", body), api.post("/api/backups/settings", body)} {
			if r.code != 400 {
				t.Errorf("%s: got %d %s", body, r.code, r.body)
			}
		}
	}
	for _, c := range cli.take() {
		if c.args[1] != "get" {
			t.Errorf("a refused save ran %q", c.args)
		}
	}
	for _, path := range []string{"/backups/keys/export"} {
		for _, body := range []any{map[string]string{}, map[string]string{"account": "rita1"}} {
			if r := page.post(path, body); r.code == 200 && r.path == path {
				t.Errorf("a reseller reached %s", path)
			}
			if r := api.post("/api"+path, body); r.code != 403 {
				t.Errorf("a reseller's token reached %s: %d", path, r.code)
			}
		}
	}
	if calls := cli.take(); len(calls) != 0 {
		t.Errorf("keys ran for a reseller: %v", calls)
	}
}

func TestBackupsNeedALogin(t *testing.T) {
	cli := &fakeBackups{answer: backupAnswers}
	p := newBackupsPanel(t, cli)
	l := &backupsLogin{p: p, client: &http.Client{}}
	l.csrf = "" // no session either
	for _, rt := range backupAccountRoutes {
		if r := l.send(rt.method, "/backups/accounts/alice"+rt.path, rt.body); r.code == 200 && r.path != "/login" {
			t.Errorf("%s %s is open", rt.method, rt.path)
		}
		if r := l.send(rt.method, "/api/backups/accounts/alice"+rt.path, rt.body); r.code == 200 {
			t.Errorf("%s /api %s is open", rt.method, rt.path)
		}
	}
	if calls := cli.take(); len(calls) != 0 {
		t.Errorf("ran without a login: %v", calls)
	}
}

func TestBackupsSettingsGoOverStdin(t *testing.T) {
	cli := &fakeBackups{answer: backupAnswers}
	p := newBackupsPanel(t, cli)
	page := p.page("admin")
	cli.take()
	save := func(path, body string) map[string]any {
		t.Helper()
		if r := page.post(path, body); r.code != 200 {
			t.Fatalf("%d %s", r.code, r.body)
		}
		calls := cli.take()
		c := calls[len(calls)-1]
		if strings.Contains(strings.Join(c.args, " "), "secret") || !slices.Equal(c.args[2:], []string{"--json"}) {
			t.Errorf("arguments: %q", c.args)
		}
		var sent map[string]any
		if err := json.Unmarshal([]byte(c.stdin), &sent); err != nil {
			t.Fatal(err)
		}
		return sent
	}
	values := func(s map[string]any) map[string]any {
		return s["destination"].(map[string]any)["values"].(map[string]any)
	}
	// a save that doesn't touch the password keeps the mask, the rest stays too
	sent := save("/backups/settings", `{"schedule":"0 5 * * *"}`)
	if values(sent)["AWS_SECRET_ACCESS_KEY"] != "********" || sent["schedule"] != "0 5 * * *" || sent["limits"].(map[string]any)["memory"] != "1g" {
		t.Errorf("sent %v", sent)
	}
	if u := sent["notify"].(map[string]any)["urls"].([]any); u[0] != "slack://********" {
		t.Errorf("urls %v", u)
	}
	sent = save("/backups/settings/test", `{"destination":{"type":"s3","values":{"AWS_SECRET_ACCESS_KEY":"new-secret"}}}`)
	if values(sent)["AWS_SECRET_ACCESS_KEY"] != "new-secret" || values(sent)["AWS_S3_BUCKET_NAME"] != "admin-bucket" {
		t.Errorf("sent %v", sent)
	}
	sent = save("/backups/settings", `{"destination":{"type":"s3","values":{"AWS_SECRET_ACCESS_KEY":""}}}`)
	if _, left := values(sent)["AWS_SECRET_ACCESS_KEY"]; left {
		t.Error("an emptied password was kept")
	}
	// only an empty key removes the saved one, leaving it out keeps it
	sent = save("/backups/settings", `{"destination":{"type":"ssh","values":{"SSH_HOST_NAME":"backup.example.com","SSH_PORT":"","SSH_IDENTITY":""}},"enabled":false}`)
	if k, ok := values(sent)["SSH_IDENTITY"]; !ok || k != "" || len(values(sent)) != 2 {
		t.Errorf("sent %v", values(sent))
	}
	// nothing of the old destination goes to the new one
	sent = save("/backups/settings", `{"destination":{"type":"b2","values":{"B2_BUCKET":"b","B2_ACCOUNT_KEY":"secret"}}}`)
	if len(values(sent)) != 2 {
		t.Errorf("sent %v", sent)
	}
}

func TestBackupsValuesNeverBecomeFlags(t *testing.T) {
	cli := &fakeBackups{answer: backupAnswers, download: []byte("x")}
	p := newBackupsPanel(t, cli)
	l := p.page("admin")
	cli.take()
	const base = "/backups/accounts/alice"
	for _, body := range []string{
		`{"snapshot":"--type=all","type":"files","items":["/html/a"]}`,
		`{"snapshot":"0123abcd --all","type":"files","items":["/html/a"]}`,
		`{"snapshot":"latest","type":"files","items":["/html/a"]}`,
		`{"snapshot":"0123abcd","type":"--all","items":["a"]}`,
		`{"snapshot":"0123abcd","type":"files","items":["--mode=exact"]}`,
		`{"snapshot":"0123abcd","type":"files","items":["/html/../../etc/shadow"]}`,
		`{"snapshot":"0123abcd","type":"files","items":["/html/a\n--mode=exact"]}`,
		`{"snapshot":"0123abcd","type":"files","items":["/"]}`,
		`{"snapshot":"0123abcd","type":"files","items":[]}`,
		`{"snapshot":"0123abcd","type":"database","items":["../x"]}`,
		`{"snapshot":"0123abcd","type":"files","items":["/html/a"],"mode":"exact --x"}`,
		`{"snapshot":"0123abcd","type":"files","items":["/html/a"],"mode":"exact"}`,
		`{"snapshot":"0123abcd","type":"all"}`,
		`{"snapshot":"0123abcd","type":"all","confirm":"bob"}`,
		`{"snapshot":"0123abcd","type":"crons","items":["x"]}`,
	} {
		if r := l.post(base+"/restore", body); r.code != 400 {
			t.Errorf("%s: %d %s", body, r.code, r.body)
		}
	}
	for _, path := range []string{"/files?snapshot=--x", "/files?snapshot=0123abcd&path=--x", "/files?snapshot=0123abcd&path=/../etc", "/log?lines=5%20--all", "/log?lines=-1", "/download?snapshot=0123abcd&type=files", "/download?snapshot=0123abcd&type=all"} {
		if r := l.get(base + path); r.code != 400 {
			t.Errorf("%s: %d %s", path, r.code, r.body)
		}
	}
	if r := l.post(base+"/key", map[string]any{}); r.code != 404 {
		t.Errorf("unknown action: %d", r.code)
	}
	if calls := cli.take(); len(calls) != 0 {
		t.Fatalf("ran %v", calls)
	}
	// a name that looks like a flag stays the value of --item
	if r := l.post(base+"/restore", `{"snapshot":"0123abcd","type":"database","items":["mysql:--all"],"mode":"exact","confirm":"alice"}`); r.code != 200 {
		t.Fatalf("%d %s", r.code, r.body)
	}
	want := []string{"backups-restore", "--account=alice", "--snapshot=0123abcd", "--type=database", "--item=mysql:--all", "--mode=exact"}
	if c := cli.take(); !slices.Equal(c[len(c)-1].args, want) {
		t.Errorf("ran %v", c)
	}
}

func TestBackupsDownload(t *testing.T) {
	cli := &fakeBackups{answer: backupAnswers}
	p := newBackupsPanel(t, cli)
	for _, l := range []*backupsLogin{p.page("rita"), p.api("rita")} {
		base := "/backups/accounts/rita1/download?snapshot=0123abcd&type="
		if l.bearer != "" {
			base = "/api" + base
		}
		cli.download, cli.cutOff = bytes.Repeat([]byte("<b>x</b>"), 9000), nil
		r := l.get(base + "files&item=" + url.QueryEscape("/html/a\"b.html"))
		if r.code != 200 || r.body != string(cli.download) || r.header.Get("Content-Type") != "application/octet-stream" || !strings.HasPrefix(r.header.Get("Content-Disposition"), "attachment") {
			t.Errorf("%d %v", r.code, r.header)
		}
		cli.download = []byte("CREATE TABLE x")
		if r := l.get(base + "database&item=mysql:shop"); !strings.Contains(r.header.Get("Content-Disposition"), "filename=shop.sql") {
			t.Errorf("%v", r.header)
		}
		// half a file breaks the connection, it must not look whole
		cli.download, cli.cutOff = bytes.Repeat([]byte("x"), 90000), errors.New("gone")
		if r := l.get(base + "files&item=/html/a"); r.err == nil {
			t.Error("a cut off download ended well")
		}
		cli.download = nil
		if r := l.get(base + "files&item=/html/a"); r.code != 500 || r.header.Get("Content-Disposition") != "" || strings.Contains(r.body, "gone") {
			t.Errorf("%d %s %v", r.code, r.body, r.header)
		}
	}
}

func TestBackupsKeyExport(t *testing.T) {
	cli := &fakeBackups{answer: backupAnswers}
	p := newBackupsPanel(t, cli)
	for path, l := range map[string]*backupsLogin{"": p.page("admin"), "/api": p.api("admin")} {
		cli.take()
		r := l.post(path+"/backups/keys/export", map[string]string{})
		if r.code != 200 || !strings.Contains(r.body, "the-key") || r.header.Get("Cache-Control") != "no-store" || !strings.HasPrefix(r.header.Get("Content-Disposition"), "attachment") {
			t.Errorf("%d %s %v", r.code, r.body, r.header)
		}
		l.post(path+"/backups/keys/export", map[string]string{"account": "alice"})
		if r := l.post(path+"/backups/keys/export", map[string]string{"account": "nobody"}); r.code != 404 {
			t.Errorf("unknown account: %d", r.code)
		}
		c := cli.take()
		if len(c) != 2 || !slices.Equal(c[0].args, []string{"backups-key", "--all"}) || !slices.Equal(c[1].args, []string{"backups-key", "--account=alice"}) {
			t.Errorf("ran %v", c)
		}
	}
}

// only the update script copies the old settings
func TestBackupsSettingsHaveNoImport(t *testing.T) {
	cli := &fakeBackups{answer: backupAnswers}
	p := newBackupsPanel(t, cli)
	p.page("admin").post("/backups/settings/import", map[string]string{})
	p.api("admin").post("/api/backups/settings/import", map[string]string{})
	for _, c := range cli.take() {
		if slices.Contains(c.args, "import") {
			t.Errorf("ran %v", c.args)
		}
	}
}

// a job in the background has nobody to tell, so what can't work is refused before
func TestBackupsRefuseWhatCannotStart(t *testing.T) {
	row := ""
	cli := &fakeBackups{answer: func(args []string) (string, error) {
		if args[0] == "backups-accounts" {
			return "[" + row + "]", nil
		}
		return adminSettings, nil
	}}
	l := newBackupsPanel(t, cli).page("admin")
	for _, c := range []struct {
		row, action string
		code        int
	}{
		{`{"username":"alice","source":"admin","enabled":true}`, "run", 200},
		{`{"username":"alice","source":"none","enabled":true}`, "run", 400},
		{`{"username":"alice","source":"none"}`, "check", 200},
		{`{"username":"alice","source":"admin","running":true,"progress":{"action":"backup","step":"files","percent":40}}`, "prune", 400},
	} {
		row = c.row
		if r := l.post("/backups/accounts/alice/"+c.action, map[string]any{}); r.code != c.code {
			t.Errorf("%s %s: %d %s", c.action, c.row, r.code, r.body)
		}
	}
}

const sshNeedsKey = `{"enabled":false,"destination":{"type":"ssh","values":{"SSH_HOST_NAME":"backup.example.com","SSH_USER":"u1"}},"schedule":"0 3 * * *","notify":{"urls":[],"level":"error"},"needs":["ssh_key"]}`

func TestBackupsSSHKey(t *testing.T) {
	cli := &fakeBackups{answer: func(args []string) (string, error) {
		switch args[1] {
		case "get":
			return sshNeedsKey, nil
		case "ssh-key":
			return `{"public_key":"ssh-ed25519 AAAA","private_key":"never-shown"}`, nil
		}
		return "{}", nil
	}}
	p := newBackupsPanel(t, cli)
	logins := map[string]*backupsLogin{"": p.page("rita"), "/api": p.api("rita")}
	for prefix, l := range logins {
		cli.take()
		if r := l.post(prefix+"/backups/settings/ssh-key", map[string]any{}); r.code != 200 || !strings.Contains(r.body, "ssh-ed25519 AAAA") || strings.Contains(r.body, "never-shown") {
			t.Errorf("%d %s", r.code, r.body)
		}
		if r := l.post(prefix+"/backups/settings/ssh-install", map[string]string{"password": "once-only", "reseller": "omar"}); r.code != 200 || strings.Contains(r.body, "once-only") {
			t.Errorf("%d %s", r.code, r.body)
		}
		c := cli.take()
		if len(c) != 2 || !slices.Equal(c[1].args, []string{"backups-config", "ssh-install", "--reseller=rita", "--json"}) || c[1].stdin != `{"password":"once-only"}` || !slices.Contains(c[0].args, "--reseller=rita") {
			t.Errorf("ran %v", c)
		}
		for body, code := range map[string]int{
			`{"enabled":true}`:            400, // the key comes first
			`{"schedule":"0 4 * * *"}`:    200,
			`{"enabled":true,"needs":[]}`: 400,
			`{"enabled":true,"destination":{"type":"ssh","values":{"SSH_IDENTITY":"********"}}}`: 400,
			`{"enabled":true,"destination":{"type":"ssh","values":{"SSH_IDENTITY":"own key"}}}`:  200,
			`{"destination":{"type":"ssh","values":{"SSH_PASSWORD":"x"}}}`:                       400,
			`{"enabled":true,"destination":{"type":"b2","values":{"B2_BUCKET":"x"}}}`:            200,
		} {
			if r := l.post(prefix+"/backups/settings", body); r.code != code {
				t.Errorf("%s: %d %s", body, r.code, r.body)
			}
			for _, c := range cli.take() {
				if strings.Contains(c.stdin, "needs") {
					t.Errorf("needs went to opencli: %s", c.stdin)
				}
			}
		}
		if r := l.post(prefix+"/backups/settings/ssh-install", map[string]string{}); r.code != 400 {
			t.Errorf("no password: %d", r.code)
		}
	}
}

var _ handlers.BackupsCLI = (*fakeBackups)(nil)

// makeMaster gives the panel two other servers, one is gone and has a saved kit
func makeMaster(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	origDir, origKits := cluster.Dir, cluster.KitsDir
	cluster.Dir, cluster.KitsDir = dir, filepath.Join(dir, "kits")
	t.Cleanup(func() { cluster.Dir, cluster.KitsDir = origDir, origKits })
	files := map[string]string{
		"cluster.json":     `{"role":"master","seed":"` + strings.Repeat("07", 32) + `","nodes":[{"id":"dead","name":"gone.example.com","url":"https://192.0.2.10:2087","spki":"x","paused":true}],"recoveries":[{"id":"abcdef12","account":"carl","context":"carl","from":"dead","from_name":"gone.example.com","to":"local","to_name":"here","status":"done","stop":"wanted"}]}`,
		"kits/dead.json":   `{"id":"dead","name":"gone.example.com","url":"https://192.0.2.10:2087","at":"2027-01-01T02:00:00Z","accounts":[{"username":"gina","context":"gina","last_ok":"2027-01-01T01:00:00Z","snapshots":4,"repo_bytes":1000}]}`,
		"kits/dead/g.json": "",
	}
	files["kits/dead/gina.json"] = `{"version":1,"account":{"username":"gina","context":"gina","owner":"rita","plan":"basic"},"key":{"folder":"gina-1","password":"kit-password"},"settings":{"destination":{"type":"s3","values":{"AWS_SECRET_ACCESS_KEY":"kit-login"}}}}`
	for name, text := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func TestBackupsOfAClusterStayWithTheAdmin(t *testing.T) {
	makeMaster(t)
	p := newBackupsPanel(t, &fakeBackups{answer: backupAnswers})
	admin, rita := p.page("admin"), p.page("rita")
	// the license decides who is a master, the test panel has none
	alone := admin.get("/backups/accounts").body
	if strings.Contains(alone, "All servers") || strings.Contains(alone, `value="cluster:`) {
		t.Fatal("a server without a cluster shows one")
	}
	if r := admin.get("/backups/recover"); r.code != http.StatusNotFound {
		t.Fatalf("recover page without a cluster: %d", r.code)
	}
	q := map[string]any{"server": "dead", "to": "local", "accounts": []string{"gina"}, "confirm": "gone.example.com"}
	for _, l := range []*backupsLogin{rita, p.api("rita")} {
		base := ""
		if l.bearer != "" {
			base = "/api"
		}
		for _, r := range []backupsReply{l.get(base + "/backups/recover"), l.get(base + "/backups/recover?output=json"), l.post(base+"/backups/recover", q), l.get(base + "/backups/servers")} {
			if strings.Contains(r.body, "gina") || strings.Contains(r.body, "Recovery started") || strings.Contains(r.body, "gone.example.com") {
				t.Errorf("a reseller got %d %s", r.code, r.body)
			}
		}
	}
	for _, c := range p.cli.take() {
		if slices.Contains(c.args, "backups-kit") || slices.Contains(c.args, "backups-recover") {
			t.Errorf("ran %v", c.args)
		}
	}
}

func TestBackupsListOfAllServers(t *testing.T) {
	makeMaster(t)
	p := newBackupsPanelWith(t, &fakeBackups{answer: backupAnswers}, testLicense(t))
	admin, rita := p.page("admin"), p.page("rita")
	list := admin.get("/backups/accounts").body
	for _, want := range []string{"All servers", "gone.example.com", "is paused", `value="cluster:local:alice"`, "Recovered accounts"} {
		if !strings.Contains(list, want) {
			t.Errorf("no %q in the list", want)
		}
	}
	lost := admin.get("/backups/recover?server=dead")
	if lost.code != http.StatusOK || !strings.Contains(lost.body, "gina") || !strings.Contains(lost.body, "carl") {
		t.Fatalf("got %d", lost.code)
	}
	js := p.api("admin").get("/api/backups/recover").body
	if !strings.Contains(js, `"gina"`) {
		t.Fatal(js)
	}
	for _, secret := range []string{"kit-password", "kit-login", "gina-1"} {
		if strings.Contains(lost.body+js+list, secret) {
			t.Errorf("%s is shown", secret)
		}
	}
	if r := admin.post("/backups/recover", map[string]any{"server": "dead", "to": "local", "accounts": []string{"gina"}, "confirm": "gone"}); r.code != http.StatusBadRequest {
		t.Errorf("started without the name: %d %s", r.code, r.body)
	}
	// a reseller sees the same as on a server of its own
	own := rita.get("/backups/accounts").body
	if strings.Contains(own, "All servers") || strings.Contains(own, "gone.example.com") || strings.Contains(own, "alice") || strings.Contains(own, `value="cluster:`) {
		t.Error("a reseller sees the cluster")
	}
	if r := rita.get("/backups/recover?output=json"); strings.Contains(r.body, "gina") {
		t.Error("a reseller sees what can be recovered")
	}
	if r := p.api("rita").get("/api/backups/servers"); r.code != http.StatusForbidden {
		t.Errorf("a reseller got %d %s", r.code, r.body)
	}
}
