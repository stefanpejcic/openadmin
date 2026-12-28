package cluster

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"openadmin/internal/admindb"
)

func TestRspamdServerGoesToTheNamedServer(t *testing.T) {
	var got *http.Request
	member := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Clone(r.Context())
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"scanned":5}`)
	}))
	defer member.Close()
	master, _ := slavePair(t)
	n := Node{ID: "n1", Name: "second", URL: member.URL, SPKI: spkiPin(member.Certificate())}
	master.state.Nodes = []Node{n, {ID: "n2", Name: "paused", URL: member.URL, Paused: true}}
	u := &admindb.User{ID: 1, Username: "admin", Role: "admin", IsActive: true}

	call := func(path string, header ...string) *httptest.ResponseRecorder {
		got = nil
		r := httptest.NewRequest("GET", "https://panel:2087"+path, nil)
		r.RemoteAddr = "203.0.113.9:1234"
		for i := 0; i+1 < len(header); i += 2 {
			r.Header.Set(header[i], header[i+1])
		}
		master.sessions = map[string]*nodeSession{sessionKey(u.ID, "n1", clientIPOf(r), u.Username): {
			cookies: map[string]*http.Cookie{"OPENADMIN": {Name: "OPENADMIN", Value: "member"}}, created: time.Now(), lastUsed: time.Now(),
		}}
		rec := httptest.NewRecorder()
		master.handleRspamdServer(rec, r, u, http.NotFoundHandler())
		return rec
	}

	rec := call(rspamdServerPrefix+"n1/stat?x=1", "Sec-Fetch-Site", "same-origin", "Cookie", "OPENADMIN=master")
	if rec.Code != 200 || rec.Body.String() != `{"scanned":5}` || got == nil {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if got.URL.RequestURI() != "/emails/rspamd/gui/stat?x=1" {
		t.Errorf("asked for %s", got.URL.RequestURI())
	}
	if c := got.Header.Get("Cookie"); !strings.Contains(c, "OPENADMIN=member") || strings.Contains(c, "master") {
		t.Errorf("cookies: %s", c)
	}
	for _, path := range []string{"n2/stat", "nobody/stat", "n1"} {
		if rec := call(rspamdServerPrefix + path); rec.Code != http.StatusNotFound || got != nil {
			t.Errorf("%s: %d", path, rec.Code)
		}
	}
	if rec := call(rspamdServerPrefix+"n1/historyreset", "Sec-Fetch-Site", "cross-site"); rec.Code != http.StatusForbidden || got != nil {
		t.Errorf("request from another site: %d", rec.Code)
	}
}

func TestRspamdPageInACluster(t *testing.T) {
	r := func(path string) *http.Request { return httptest.NewRequest("GET", path, nil) }
	if !mergeable(r("/emails/rspamd")) || !pickerPage("/emails/rspamd") || tablesMerge("/emails/rspamd") {
		t.Error("the page needs a server picker and no merged table")
	}
	if !applyPage("/emails/rspamd") || !perServerDefault["/emails/rspamd"] {
		t.Error("turning it on everywhere has to be a choice")
	}
	if mergeable(r("/emails/rspamd/gui/")) || mergeable(r("/emails/rspamd/server/n1/")) || applyPath("/emails/rspamd/gui/savemap") {
		t.Error("the interface itself must stay as it is")
	}
}

func TestRspamdInterfaceGetsNoServerMenu(t *testing.T) {
	m, _ := slavePair(t)
	page := func(path string) string {
		resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/html"}}, Body: io.NopCloser(strings.NewReader("<html><head></head></html>"))}
		if err := m.finishProxiedPage(resp, httptest.NewRequest("GET", path, nil), Node{ID: "n1"}, &admindb.User{ID: 1}, http.NotFoundHandler()); err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	if p := page("/emails/rspamd/gui/"); strings.Contains(p, "switcher.js") {
		t.Errorf("a second server menu: %s", p)
	}
	if p := page("/emails/queue"); !strings.Contains(p, "switcher.js") {
		t.Errorf("the page around it lost its menu: %s", p)
	}
}
