package handlers

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"
)

func TestSuspendedGuard(t *testing.T) {
	const form, js = "application/x-www-form-urlencoded", "application/json"
	for _, c := range []struct {
		method, path, key, val, ct, body string
		blocked                          bool
	}{
		{"POST", "/containers/ana/stop/nginx", "username", "ana", form, "x=1", true},
		{"POST", "/containers/bob/stop/nginx", "username", "bob", form, "x=1", false},
		{"POST", "/users/SUSPENDED_20260101000000_ana/tasks-max", "username", "SUSPENDED_20260101000000_ana", form, "", true},
		{"POST", "/api/users/ana/autologin", "username", "ana", js, "{}", true},
		{"GET", "/login/token/ana", "username", "ana", "", "", true},
		{"GET", "/users/ana", "username", "ana", "", "", false},
		{"POST", "/user/unsuspend/ana", "username", "ana", form, "", false},
		{"POST", "/user/edit/ana", "username", "ana", form, "password=x", false},
		{"POST", "/users/ana/account-setting/twofa", "username", "ana", form, "", false},
		{"POST", "/users/ana/account-setting/webserver", "username", "ana", form, "value=nginx", true},
		{"POST", "/settings/defaults/files/ana", "username", "ana", js, "{}", true},
		{"POST", "/domains/vhost/ana/a.com", "domain_name", "a.com", form, "", true},
		{"POST", "/domains/ssl/a.com", "domain_name", "a.com", form, "", true},
		{"POST", "/domains/ssl/b.com", "domain_name", "b.com", form, "", false},
		{"POST", "/domains/delete/a.com", "seg3", "a.com", form, "", false},
		{"POST", "/databases/import", "", "", form, "owner=ana&database=x", true},
		{"POST", "/databases/export", "", "", form, "owner=ana&database=x", false},
		{"POST", "/emails/api/filter", "", "", js, `{"email":"info@a.com","content":""}`, true},
		{"POST", "/emails/api/delete", "", "", js, `{"email":"info@a.com"}`, false},
		{"POST", "/websites/git/pull", "", "", form, "id=7", true},
	} {
		db, mock, err := sqlmock.New()
		if err != nil {
			t.Fatal(err)
		}
		mock.MatchExpectationsInOrder(false)
		mock.ExpectQuery("SELECT username FROM users WHERE username REGEXP").WillReturnRows(sqlmock.NewRows([]string{"u"}).AddRow("SUSPENDED_20260101000000_ana"))
		mock.ExpectQuery("SELECT COUNT").WithArgs("ana").WillReturnRows(sqlmock.NewRows([]string{"n"}).AddRow(0))
		mock.ExpectQuery("FROM domains d").WithArgs("a.com").WillReturnRows(sqlmock.NewRows([]string{"u"}).AddRow("SUSPENDED_20260101000000_ana"))
		mock.ExpectQuery("FROM domains d").WithArgs("b.com").WillReturnRows(sqlmock.NewRows([]string{"u"}).AddRow("bob"))
		mock.ExpectQuery("FROM sites s").WithArgs("7").WillReturnRows(sqlmock.NewRows([]string{"u"}).AddRow("SUSPENDED_20260101000000_ana"))
		r := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
		r.Header.Set("Content-Type", c.ct)
		r.Header.Set("Accept", "application/json")
		if c.key != "" {
			r.SetPathValue(c.key, c.val)
		}
		w := httptest.NewRecorder()
		if got := SuspendedGuard(db, nil)(w, r); got != c.blocked || got && w.Code != http.StatusConflict {
			t.Errorf("%s %s: blocked %v (%d), want %v", c.method, c.path, got, w.Code, c.blocked)
		}
		if b, _ := io.ReadAll(r.Body); string(b) != c.body {
			t.Errorf("%s: the handler gets %q", c.path, b)
		}
		db.Close()
	}
}
