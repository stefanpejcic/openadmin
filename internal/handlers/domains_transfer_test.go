package handlers

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

type transferFixture struct {
	mux     *http.ServeMux
	d       *Domains
	mu      sync.Mutex
	started []string
	added   []string
	running bool
}

func (f *transferFixture) do(method, path string, form url.Values) (int, string) {
	var body *strings.Reader = strings.NewReader(form.Encode())
	r := httptest.NewRequest(method, path, body)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	f.mux.ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func newTransferFixture(t *testing.T) *transferFixture {
	t.Helper()
	db, err := sql.Open("sqlite", t.TempDir()+"/panel.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	for _, q := range []string{
		"CREATE TABLE users (id INTEGER, username TEXT, email TEXT, owner TEXT, server TEXT, plan_id INTEGER)",
		"CREATE TABLE plans (id INTEGER, name TEXT, disk_limit TEXT, inodes_limit INTEGER, cpu TEXT, ram TEXT)",
		"CREATE TABLE domains (domain_id INTEGER, domain_url TEXT, user_id INTEGER)",
		"INSERT INTO plans VALUES (1, 'Standard plan', '10 GB', 0, '1', '1g')",
		"INSERT INTO users VALUES (1, 'ana', 'a@a.a', NULL, 'ana', 1), (2, 'bob', 'b@b.b', NULL, 'bob', 1), (3, 'SUSPENDED_20261201101010_eva', 'e@e.e', NULL, 'eva', 1)",
		"INSERT INTO domains VALUES (1, 'example.com', 1)",
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
	f := &transferFixture{mux: http.NewServeMux(), d: &Domains{MySQL: db}}
	f.mux.HandleFunc("GET /domains/transfer/{domain_name}", f.d.ServeTransfer)
	f.mux.HandleFunc("GET /domains/transfer/{domain_name}/check", f.d.ServeTransferCheck)
	f.mux.HandleFunc("POST /domains/transfer/{domain_name}", f.d.HandleTransfer)
	f.mux.HandleFunc("POST /domains/transfer/{domain_name}/delete-source", f.d.HandleTransferDeleteSource)
	f.mux.HandleFunc("POST /domains/transfer/{domain_name}/undo", f.d.HandleTransferUndo)
	f.mux.HandleFunc("POST /domains/transfer/{domain_name}/finish", f.d.HandleTransferFinish)

	check, start, add, running, state, logs := domainTransferCheckRun, domainTransferStart, domainTransferAddUser, domainTransferRunning, DomainTransferStateDir, DomainTransferLogDir
	t.Cleanup(func() {
		domainTransferCheckRun, domainTransferStart, domainTransferAddUser, domainTransferRunning, DomainTransferStateDir, DomainTransferLogDir = check, start, add, running, state, logs
		domainTransferNew.Lock()
		clear(domainTransferNew.creating)
		clear(domainTransferNew.failed)
		domainTransferNew.Unlock()
	})
	DomainTransferStateDir, DomainTransferLogDir = t.TempDir(), t.TempDir()
	domainTransferCheckRun = func(args ...string) ([]byte, error) {
		return []byte(`{"possible":true,"args":"` + strings.Join(args, " ") + `"}`), nil
	}
	domainTransferStart = func(logPath string, args ...string) error {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.started = append(f.started, strings.Join(args, " "))
		return os.WriteFile(logPath, []byte("Copying files ...\n"), 0o600)
	}
	domainTransferAddUser = func(args ...string) (bool, string) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.added = append(f.added, strings.Join(args, " "))
		return args[0] != "taken", "Username is taken"
	}
	domainTransferRunning = func(string) bool { return f.running }
	return f
}

func (f *transferFixture) runs() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.Join(f.started, "|")
}

func (f *transferFixture) waitStatus(t *testing.T, want string) {
	t.Helper()
	body := ""
	for range 100 {
		if _, body = f.do("GET", "/domains/transfer/example.com?output=json", nil); strings.Contains(body, want) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no %s in %s", want, body)
}

func TestTransferPageAndCheck(t *testing.T) {
	f := newTransferFixture(t)
	for path, want := range map[string]string{
		"?username=bob":           `"args":"example.com bob --check --json"`,
		"?plan=Standard+plan":     `"args":"example.com --new-plan=Standard plan --check --json"`,
		"?username=nobody":        "No such user",
		"?username=--undo":        "No such user",
		"":                        "Pick a user",
		"?plan=a%0Ab":             "Pick a user",
		"?username=bob&plan=none": `"args":"example.com bob --check --json"`,
	} {
		if _, body := f.do("GET", "/domains/transfer/example.com/check"+path, nil); !strings.Contains(body, want) {
			t.Errorf("%q: %s", path, body)
		}
	}
	if code, _ := f.do("GET", "/domains/transfer/nope.com/check?username=bob", nil); code != 404 {
		t.Errorf("unknown domain: %d", code)
	}
	domainTransferCheckRun = func(...string) ([]byte, error) { return []byte("Unknown command\nx"), nil }
	if code, body := f.do("GET", "/domains/transfer/example.com/check?username=bob", nil); code != 500 || !strings.Contains(body, "Unknown command") {
		t.Errorf("%d %s", code, body)
	}
}

func TestTransferStart(t *testing.T) {
	f := newTransferFixture(t)
	for _, bad := range []url.Values{{}, {"username": {"ana"}}, {"username": {"nobody"}}, {"username": {"-y"}},
		{"new": {"1"}, "username": {"new"}, "password": {"x"}}, {"new": {"1"}, "username": {"a b"}, "password": {"x"}, "plan": {"p"}}, {"new": {"1"}, "username": {"--x"}, "password": {"x"}, "plan": {"p"}}} {
		if code, body := f.do("POST", "/domains/transfer/example.com", bad); code != 400 {
			t.Errorf("%v: %d %s", bad, code, body)
		}
	}
	if f.runs() != "" || f.added != nil {
		t.Fatalf("started %q added %q", f.runs(), f.added)
	}
	if code, body := f.do("POST", "/domains/transfer/example.com", url.Values{"username": {"bob"}}); code != 200 || f.runs() != "example.com bob -y" {
		t.Fatalf("%d %s %q", code, body, f.runs())
	}
	f.waitStatus(t, "Copying files")
	f.running = true
	if code, _ := f.do("POST", "/domains/transfer/example.com", url.Values{"username": {"bob"}}); code != 409 {
		t.Errorf("second start: %d", code)
	}
}

func TestTransferToNewUser(t *testing.T) {
	f := newTransferFixture(t)
	form := url.Values{"new": {"1"}, "username": {"taken"}, "password": {"p w"}, "plan": {"Standard plan"}}
	f.do("POST", "/domains/transfer/example.com", form)
	f.waitStatus(t, "User taken was not created: Username is taken")
	if f.runs() != "" {
		t.Fatalf("started without the user: %q", f.runs())
	}
	form.Set("username", "fresh")
	f.do("POST", "/domains/transfer/example.com", form)
	f.waitStatus(t, "Copying files")
	if f.runs() != "example.com fresh -y" || !strings.HasPrefix(f.added[1], "fresh p w fresh Standard plan") {
		t.Errorf("%q %q", f.runs(), f.added)
	}
	f.waitStatus(t, `"error":""`)
}

func TestTransferUndoAndDeleteSource(t *testing.T) {
	f := newTransferFixture(t)
	for _, a := range []string{"undo", "finish", "delete-source"} {
		if code, _ := f.do("POST", "/domains/transfer/example.com/"+a, nil); code != 404 {
			t.Errorf("%s with nothing left: %d", a, code)
		}
	}
	state := `{"from":"bob","to":"ana","dirs":["/var/www/html/example.com"],"databases":{"wp":"u"}}`
	os.WriteFile(DomainTransferStateDir+"/example.com.json", []byte(state), 0o600)
	os.WriteFile(DomainTransferStateDir+"/example.com.json.running", []byte(state), 0o600)
	f.waitStatus(t, `"interrupted":"pause"`)
	for _, phase := range []string{"copy", "finish"} {
		os.WriteFile(DomainTransferStateDir+"/example.com.json.running", []byte(`{"phase":"`+phase+`","from":"bob","to":"ana"}`), 0o600)
		f.waitStatus(t, `"interrupted":"`+phase+`"`)
	}
	f.waitStatus(t, `"databases":["wp"]`)
	f.do("POST", "/domains/transfer/example.com/undo", nil)
	f.do("POST", "/domains/transfer/example.com/finish", nil)
	f.do("POST", "/domains/transfer/example.com/delete-source", nil)
	if f.runs() != "example.com --undo|example.com --finish|example.com --delete-source -y" {
		t.Errorf("%q", f.runs())
	}
	f.running = true
	f.waitStatus(t, `"interrupted":""`)
}

func TestIsDomainTransfer(t *testing.T) {
	for c, want := range map[string]bool{
		"/usr/local/bin/opencli domains-transfer example.com bob -y":             true,
		"/bin/bash -c exec _ /x.out opencli domains-transfer example.com --undo": true,
		"/usr/local/bin/opencli domains-transfer example.com bob --check --json": false,
		"/usr/local/bin/opencli domains-transfer www.example.com bob -y":         false,
		"/usr/local/bin/opencli domains-add example.com bob":                     false,
		"vim domains-transfer example.com":                                       false,
	} {
		if got := isDomainTransfer(c, "example.com"); got != want {
			t.Errorf("%q: %v", c, got)
		}
	}
}
