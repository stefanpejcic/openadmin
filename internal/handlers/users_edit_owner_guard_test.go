package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/DATA-DOG/go-sqlmock"

	"openadmin/internal/admindb"
	"openadmin/internal/auth"
)

func TestResellerCannotChangeAccountOwner(t *testing.T) {
	mysqlDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer mysqlDB.Close()
	mock.ExpectQuery(`SELECT u.username, u.id, u.email`).
		WillReturnRows(sqlmock.NewRows([]string{"username", "id", "email", "owner", "twofa_enabled", "registered_date", "plan_id", "server"}).
			AddRow("alice", int64(3), "alice@example.com", "res", true, "2025-06-01 10:00:00", int64(1), "alice"))

	u := &Users{MySQL: mysqlDB, Sessions: auth.NewManager("test-secret", false)}
	form := url.Values{"reseller": {""}, "plan_id": {"99"}}
	r := httptest.NewRequest(http.MethodPost, "/user/edit/alice", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	u.handleEditUser(w, r, "alice", &admindb.User{Username: "res", Role: "reseller"})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("got %d", w.Code)
	}
	// sqlmock fails the UPDATE nobody expected, so the flash tells which check stopped it
	r2 := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, c := range w.Result().Cookies() {
		r2.AddCookie(c)
	}
	flashes := auth.PopFlashes(httptest.NewRecorder(), r2, u.Sessions)
	if len(flashes) != 1 || !strings.Contains(flashes[0].Message, "only an administrator") {
		t.Fatalf("got %v", flashes)
	}
}

func TestResellerCantChangeIP(t *testing.T) {
	mysqlDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer mysqlDB.Close()
	mock.ExpectQuery(`SELECT u.username, u.id, u.email`).
		WillReturnRows(sqlmock.NewRows([]string{"username", "id", "email", "owner", "twofa_enabled", "registered_date", "plan_id", "server"}).
			AddRow("alice", int64(3), "alice@example.com", "res", true, "2025-06-01 10:00:00", int64(1), "alice"))

	u := &Users{MySQL: mysqlDB, Sessions: auth.NewManager("test-secret", false)}
	form := url.Values{"new_ip": {"192.0.2.9"}}
	r := httptest.NewRequest(http.MethodPost, "/user/edit/alice", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	u.handleEditUser(w, r, "alice", &admindb.User{Username: "res", Role: "reseller"})
	if w.Code != http.StatusSeeOther {
		t.Fatalf("got %d", w.Code)
	}
	// sqlmock fails the UPDATE nobody expected, so the flash tells which check stopped it
	r2 := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, c := range w.Result().Cookies() {
		r2.AddCookie(c)
	}
	flashes := auth.PopFlashes(httptest.NewRecorder(), r2, u.Sessions)
	if len(flashes) != 1 || !strings.Contains(flashes[0].Message, "only an administrator") {
		t.Fatalf("got %v", flashes)
	}
}
