package handlers

import (
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	sqlmock "github.com/DATA-DOG/go-sqlmock"
)

func stubWPUpdates(t *testing.T, run func(site string) (bool, string)) {
	t.Helper()
	orig := wpUpdateRun
	wpUpdateRun = run
	reset := func() {
		wpUpdatesMu.Lock()
		wpUpdates = map[int]wpUpdateJob{}
		wpUpdatesMu.Unlock()
	}
	reset()
	t.Cleanup(func() { wpUpdateRun = orig; reset() })
}

func waitWPUpdate(t *testing.T, id int) wpUpdateJob {
	t.Helper()
	for i := 0; i < 200; i++ {
		if job := wpUpdateOf(id); !job.Running {
			return job
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("update didn't finish")
	return wpUpdateJob{}
}

func TestWebsitesCanUpdate(t *testing.T) {
	for _, c := range []struct {
		name string
		row  websiteRow
		want bool
	}{
		{"behind", websiteRow{Owner: "alice", LatestVersion: "6.9"}, true},
		{"newest", websiteRow{Owner: "alice"}, false},
		{"no owner", websiteRow{LatestVersion: "6.9"}, false},
		{"suspended", websiteRow{Owner: "SUSPENDED_2026_alice", LatestVersion: "6.9"}, false},
		{"running", websiteRow{Owner: "alice", LatestVersion: "6.9", Update: wpUpdateJob{Running: true}}, false},
	} {
		if got := c.row.CanUpdate(); got != c.want || c.row.Menu()["update"] != c.want {
			t.Errorf("%s: CanUpdate = %v, menu = %v", c.name, got, c.row.Menu()["update"])
		}
		if skip := strings.Contains(","+c.row.BulkSkip()+",", ",update,"); skip == c.want {
			t.Errorf("%s: bulk skip = %v", c.name, skip)
		}
	}
}

func TestWebsitesUpdateShowsProgressAndErrors(t *testing.T) {
	stubLatestWordPress(t, "6.9")
	withWebsiteReportDirs(t)
	release := make(chan struct{})
	stubWPUpdates(t, func(site string) (bool, string) {
		<-release
		return false, "Error: disk quota exceeded on " + site
	})
	db, m, _ := sqlmock.New()
	defer db.Close()
	one := func() *sqlmock.Rows {
		return sqlmock.NewRows([]string{"id", "site_name", "type"}).AddRow(4, "a.com", "wordpress")
	}
	list := func() *sqlmock.Rows {
		return sqlmock.NewRows(websitesCols).AddRow(4, "a.com", "wordpress", "6.8", "", "2026-01-01T08:30:00Z", "a.com", "/var/www/html/a.com", "alice", "alice")
	}
	m.ExpectQuery("SELECT id, site_name, type FROM sites").WillReturnRows(one())
	m.ExpectQuery("SELECT id, site_name, type FROM sites").WillReturnRows(one())
	m.ExpectQuery("FROM sites s").WillReturnRows(list())
	m.ExpectQuery("FROM sites s").WillReturnRows(list())

	srv, client := newWebsitesTestServer(t, &Websites{MySQL: db})
	for i := 0; i < 2; i++ {
		resp, err := client.PostForm(srv.URL+"/websites/update", url.Values{"id": {"4"}})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	page := func() string {
		resp, err := client.Get(srv.URL + "/websites")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	if p := page(); !strings.Contains(p, "<span data-wp-updating") || !strings.Contains(p, "a.com is already being updated.") {
		t.Error("running update or the refused second one isn't on the page")
	}
	close(release)
	if job := waitWPUpdate(t, 4); job.OK {
		t.Errorf("job = %+v", job)
	}
	if p := page(); strings.Contains(p, "<span data-wp-updating") || !strings.Contains(p, "disk quota exceeded on a.com") || !strings.Contains(p, "6.9 available") {
		t.Error("failed update isn't explained on the row")
	}
}

func TestWebsitesBulkUpdate(t *testing.T) {
	ran := make(chan string, 4)
	stubWPUpdates(t, func(site string) (bool, string) { ran <- site; return true, "" })
	db, m, _ := sqlmock.New()
	defer db.Close()
	m.MatchExpectationsInOrder(false)
	for id, site := range map[int]string{1: "a.com", 2: "b.com"} {
		for i := 0; i < 2; i++ {
			m.ExpectQuery("SELECT id, site_name, type FROM sites").WithArgs(id).WillReturnRows(sqlmock.NewRows([]string{"id", "site_name", "type"}).AddRow(id, site, "wordpress"))
		}
	}
	m.ExpectQuery("SELECT id, site_name, type FROM sites").WithArgs(3).WillReturnRows(sqlmock.NewRows([]string{"id", "site_name", "type"}).AddRow(3, "c.com", "nodejs"))

	srv, client := newWebsitesTestServer(t, &Websites{MySQL: db})
	resp, err := client.Post(srv.URL+"/websites/bulk", "application/json", strings.NewReader(`{"action":"update","items":["1","2","3"]}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || strings.Count(string(b), `"ok":true`) != 2 || !strings.Contains(string(b), "Not a WordPress site.") {
		t.Fatalf("bulk = %d %s", resp.StatusCode, b)
	}
	waitWPUpdate(t, 1)
	waitWPUpdate(t, 2)
	got := map[string]bool{<-ran: true, <-ran: true}
	if !got["a.com"] || !got["b.com"] {
		t.Errorf("updated %v", got)
	}
}
