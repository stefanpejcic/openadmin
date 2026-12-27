package handlers

import (
	"errors"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func permsFixture(t *testing.T) *Emails {
	emailRoutingFixture(t)
	os.WriteFile(EmailsAccountsFile, []byte("info@x.com|h\nsales@x.com|h\n"), 0o644)
	check, fix := emailPermsCheckRun, emailPermsFixRun
	resetEmailPerms()
	t.Cleanup(func() {
		emailPermsCheckRun, emailPermsFixRun = check, fix
		resetEmailPerms()
	})
	return &Emails{}
}

func permsGet(t *testing.T, e *Emails, want string) string {
	t.Helper()
	body := ""
	for i := 0; i < 100; i++ {
		w := httptest.NewRecorder()
		e.ServeEmailPermissions(w, httptest.NewRequest("GET", "/emails/api/permissions", nil))
		if body = w.Body.String(); strings.Contains(body, want) {
			return body
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no %s in %s", want, body)
	return ""
}

func permsPost(e *Emails, body string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	e.ServeFixEmailPermissions(w, httptest.NewRequest("POST", "/emails/api/fix-permissions", strings.NewReader(body)))
	return w
}

func TestEmailPermissionsCheckAndFix(t *testing.T) {
	e := permsFixture(t)
	checks := 0
	emailPermsCheckRun = func() ([]byte, error) {
		checks++
		return []byte(`{"checked":2,"wrong":[{"email":"info@x.com","reason":"a"},{"email":"sales@x.com","reason":"b"}],"errors":[]}`), errors.New("exit status 1")
	}
	var ran []string
	emailPermsFixRun = func(emails []string) (string, error) {
		ran = append(ran, strings.Join(emails, " "))
		return "", nil
	}
	permsGet(t, e, `"reason":"b"`)

	if w := permsPost(e, `{"emails":["Info@x.com"]}`); w.Code != 200 || !strings.Contains(w.Body.String(), `"done":true`) {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	if got := permsGet(t, e, `"fixing":false`); strings.Contains(got, "info@x.com") || !strings.Contains(got, "sales@x.com") {
		t.Fatalf("only sales@x.com is left: %s", got)
	}
	if len(ran) != 1 || ran[0] != "info@x.com" || checks != 1 {
		t.Fatalf("ran %q, %d checks", ran, checks)
	}

	for body, code := range map[string]int{`{"emails":[]}`: 400, `{"emails":["--check"]}`: 400, `{"emails":["nobody@x.com"]}`: 400} {
		if w := permsPost(e, body); w.Code != code {
			t.Errorf("%s: %d %s", body, w.Code, w.Body)
		}
	}
	if len(ran) != 1 {
		t.Fatalf("a refused request ran opencli: %q", ran)
	}
}

func TestEmailPermissionsFixFails(t *testing.T) {
	e := permsFixture(t)
	emailPermsCheckRun = func() ([]byte, error) { return []byte(`{"wrong":[]}`), nil }
	emailPermsFixRun = func([]string) (string, error) {
		return "2026-12-27 10:00:00 : Error: read-only file system\n2026-12-27 10:00:00 : 1 errors, not everything was fixed.\n", errors.New("exit status 1")
	}
	if w := permsPost(e, `{"emails":["info@x.com"]}`); w.Code != 500 || !strings.Contains(w.Body.String(), "Failed: read-only file system") {
		t.Fatalf("%d %s", w.Code, w.Body)
	}
	permsGet(t, e, `"error":"read-only file system"`)
}

func TestEmailPermissionsBulkIsOneRun(t *testing.T) {
	permsFixture(t)
	ran := make(chan string, 5)
	emailPermsFixRun = func(emails []string) (string, error) {
		ran <- strings.Join(emails, " ")
		return "", nil
	}
	res, ok := emailAccountsBulkBatch("fix_permissions", "", []string{"info@x.com", "nobody@x.com", "sales@x.com"})
	if !ok || !res[0].OK || res[1].OK || !res[2].OK {
		t.Fatalf("%v %+v", ok, res)
	}
	if got := <-ran; got != "info@x.com sales@x.com" || len(ran) != 0 {
		t.Fatalf("ran %q and %d more", got, len(ran))
	}
	if _, ok := emailAccountsBulkBatch("password", "x", []string{"info@x.com"}); ok {
		t.Fatal("other actions go per account")
	}
}
