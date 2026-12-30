package handlers

import (
	"database/sql"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	sqlmock "github.com/DATA-DOG/go-sqlmock"

	"openadmin/internal/admindb"
)

func asReseller(r *http.Request) *http.Request {
	return withAPIUser(r, &admindb.User{Username: "res1", Role: "reseller"})
}

func expectScope(mock sqlmock.Sqlmock) {
	mock.ExpectQuery("SELECT username FROM users WHERE owner").WithArgs("res1").
		WillReturnRows(sqlmock.NewRows([]string{"username"}).AddRow("alice").AddRow("SUSPENDED_20260101_carl"))
	mock.ExpectQuery("SELECT d.domain_url, u.username FROM domains").WithArgs("res1").
		WillReturnRows(sqlmock.NewRows([]string{"domain_url", "username"}).AddRow("alice.com", "alice"))
}

func newResellerWebsites(t *testing.T) (*Websites, sqlmock.Sqlmock) {
	t.Helper()
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	withWebsiteReportDirs(t)
	return &Websites{MySQL: db}, mock
}

func TestWebsitesListShowsOnlyResellersSites(t *testing.T) {
	ws, mock := newResellerWebsites(t)
	mock.ExpectQuery("FROM sites s").WillReturnRows(sqlmock.NewRows(websitesCols).
		AddRow(1, "alice.com", "nodejs", "1", "", "", "alice.com", "/var/www/html/alice.com", "alice", "alice").
		AddRow(2, "bob.com", "nodejs", "1", "", "", "bob.com", "/var/www/html/bob.com", "bob", "bob").
		AddRow(3, "carl.com", "nodejs", "1", "", "", "carl.com", "/var/www/html/carl.com", "SUSPENDED_20260101_carl", "carl").
		AddRow(4, "orphan.com", "nodejs", "1", "", "", nil, nil, nil, nil))
	expectScope(mock)
	rec := httptest.NewRecorder()
	ws.ServeList(rec, asReseller(httptest.NewRequest(http.MethodGet, "/websites?output=json", nil)))
	body, _ := io.ReadAll(rec.Body)
	for name, want := range map[string]bool{"alice.com": true, "carl.com": true, "bob.com": false, "orphan.com": false} {
		if strings.Contains(string(body), name) != want {
			t.Errorf("%s in the list should be %v: %s", name, want, body)
		}
	}
}

// every action has to look at the owner, not only the list
func TestWebsitesSiteForRefusesOtherOwners(t *testing.T) {
	for owner, want := range map[string]bool{"alice": true, "SUSPENDED_20260101_carl": true, "bob": false, "": false} {
		ws, mock := newResellerWebsites(t)
		mock.ExpectQuery("SELECT id, site_name, type FROM sites").WillReturnRows(sqlmock.NewRows([]string{"id", "site_name", "type"}).AddRow(7, "x.com", "wordpress"))
		expectScope(mock)
		q := mock.ExpectQuery("SELECT u.username, u.server FROM sites")
		if owner == "" {
			q.WillReturnError(sql.ErrNoRows)
		} else {
			q.WillReturnRows(sqlmock.NewRows([]string{"username", "server"}).AddRow(owner, "ctx"))
		}
		if _, ok := ws.siteFor(asReseller(httptest.NewRequest(http.MethodPost, "/websites/detach", nil)), "7"); ok != want {
			t.Errorf("owner %q: got %v, want %v", owner, ok, want)
		}
	}
}

func TestWebsitesScanForReseller(t *testing.T) {
	for target, want := range map[string]string{"": "websites-scan alice", "bob": ""} {
		srv, client, mock := newResellerWebsitesServer(t)
		calls := stubWebsitesStart(t)
		expectScope(mock)
		resp, err := client.PostForm(srv.URL+"/websites/scan", url.Values{"username": {target}})
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		var got []string
		for _, c := range *calls {
			got = append(got, strings.Join(c, " "))
		}
		if strings.Join(got, ",") != want {
			t.Errorf("scan %q ran %v, want %q", target, got, want)
		}
	}
}

func TestWebsitesActionsRefuseOtherOwners(t *testing.T) {
	srv, client, mock := newResellerWebsitesServer(t)
	calls := stubWebsitesStart(t)
	for _, path := range []string{"/websites/detach", "/websites/update", "/websites/pagespeed", "/websites/vulnerability"} {
		mock.ExpectQuery("SELECT id, site_name, type FROM sites").WillReturnRows(sqlmock.NewRows([]string{"id", "site_name", "type"}).AddRow(7, "bob.com", "wordpress"))
		expectScope(mock)
		mock.ExpectQuery("SELECT u.username, u.server FROM sites").WillReturnRows(sqlmock.NewRows([]string{"username", "server"}).AddRow("bob", "bob"))
		resp, err := client.PostForm(srv.URL+path, url.Values{"id": {"7"}})
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	mock.ExpectQuery("SELECT s.id, s.site_name, d.docroot, u.server").WillReturnRows(sqlmock.NewRows([]string{"id", "site_name", "docroot", "server"}).AddRow(7, "bob.com", "/var/www/html/bob.com", "bob"))
	expectScope(mock)
	mock.ExpectQuery("SELECT u.username, u.server FROM sites").WillReturnRows(sqlmock.NewRows([]string{"username", "server"}).AddRow("bob", "bob"))
	resp, err := client.PostForm(srv.URL+"/websites/git/pull", url.Values{"id": {"7"}})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()

	mock.ExpectQuery("SELECT s.site_name, s.type, d.docroot, u.username, u.server").WillReturnRows(sqlmock.NewRows([]string{"site_name", "type", "docroot", "username", "server"}).AddRow("bob.com", "wordpress", "/var/www/html/bob.com", "bob", "bob"))
	expectScope(mock)
	resp, err = client.Get(srv.URL + "/websites/login/7")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if loc := resp.Header.Get("Location"); loc != "/websites" {
		t.Errorf("login to someone else's site went to %q", loc)
	}
	// a DELETE or anything past the owner check would be an unexpected query
	if err := mock.ExpectationsWereMet(); err != nil {
		t.Error(err)
	}
	if len(*calls) != 0 {
		t.Errorf("opencli ran for someone else's site: %v", *calls)
	}
	if wpUpdateOf(7).Running {
		t.Error("an update of someone else's site was started")
	}
}

func newResellerWebsitesServer(t *testing.T) (*httptest.Server, *http.Client, sqlmock.Sqlmock) {
	t.Helper()
	ws, mock := newResellerWebsites(t)
	srv, client := newWebsitesTestServer(t, ws)
	inner := srv.Config.Handler
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { inner.ServeHTTP(w, asReseller(r)) })
	return srv, client, mock
}
