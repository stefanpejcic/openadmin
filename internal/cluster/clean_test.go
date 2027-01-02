package cluster

import (
	"bytes"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	xhtml "golang.org/x/net/html"

	"openadmin/internal/admindb"
	"openadmin/internal/auth"
	"openadmin/internal/webtemplates"
)

func useOwnTemplates(t *testing.T) {
	old := ownScripts
	if err := UseTemplates(webtemplates.Files()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ownScripts = old })
}

func TestCleanRemoteTakesOutWhatCouldRun(t *testing.T) {
	useOwnTemplates(t)
	for _, bad := range []string{
		`<script>evil()</script>`, `<SCRIPT src=//evil.example></SCRIPT>`, `<img src=x onerror=evil()>`, `<b x-init="evil()">a</b>`, `<div x-data="{a: evil()}"></div>`,
		`<b :class="evil()">a</b>`, `<b @click="evil()">a</b>`, `<a href="javascript:evil()">a</a>`, `<a href=" java&#10;script:evil()">a</a>`, `<form action="//evil.example/x"></form>`,
		`<form action="https://evil.example/x"></form>`, `<button formaction="//evil.example">a</button>`, `<iframe srcdoc="<script>evil()</script>"></iframe>`, `<svg><title><img src=x onerror=evil()></title></svg>`,
		`<math><mtext><style><img src=x onerror=evil()></style></mtext></math>`, `<svg><foreignObject><script>evil()</script></foreignObject></svg>`, `<svg><animate onbegin=evil() /></svg>`,
		`<base href="//evil.example/">`, `<object data="//evil.example"></object>`, `<div style="background:url(//evil.example)">a</div>`, `<!-- evil --><b>a</b>`, `<textarea><img src=x onerror=evil()></textarea>`,
		`<a href="\/evil.example">a</a>`, `<div style="position:fixed;inset:0" class="evilbox">a</div>`, `<meta http-equiv="refresh" content="0;url=/evil">`,
	} {
		out := string(cleanRemote([]byte(bad)))
		z := xhtml.NewTokenizer(strings.NewReader(out))
		for tt := z.Next(); tt != xhtml.ErrorToken; tt = z.Next() {
			tok := z.Token()
			if tt == xhtml.CommentToken || tok.Data == "script" || tok.Data == "iframe" || tok.Data == "img" && attrOf(tok, "onerror") != "" {
				t.Errorf("%s left %s", bad, out)
			}
			for _, a := range tok.Attr {
				if strings.Contains(a.Val, "evil") && a.Key != "class" && a.Key != "content" || a.Key == "http-equiv" || strings.HasPrefix(a.Key, "on") {
					t.Errorf("%s left %s=%s", bad, a.Key, a.Val)
				}
			}
		}
		if strings.Contains(out, "<img src=x onerror") {
			t.Errorf("%s left markup the browser could read: %s", bad, out)
		}
	}
}

// a row that keeps its look but lost its buttons would go unnoticed, so everything our templates have must pass
func TestCleanRemoteKeepsOurOwnScripts(t *testing.T) {
	useOwnTemplates(t)
	files := webtemplates.Files()
	names, _ := fs.Glob(files, "*.html")
	checked := 0
	for _, name := range names {
		raw, _ := fs.ReadFile(files, name)
		filled := templateActionRe.ReplaceAllFunc(raw, func(a []byte) []byte {
			if templateControlRe.Match(a) {
				return nil
			}
			return []byte("stefan_1")
		})
		z := xhtml.NewTokenizer(bytes.NewReader(filled))
		for tt := z.Next(); tt != xhtml.ErrorToken; tt = z.Next() {
			tok := z.Token()
			for _, a := range tok.Attr {
				if !scriptAttr(a.Key) {
					continue
				}
				checked++
				if !keepAttr(tok, a) {
					t.Errorf("%s: lost %s=%q", name, a.Key, a.Val)
				}
			}
		}
	}
	if checked < 2000 {
		t.Fatalf("only %d script attributes checked", checked)
	}
}

func TestTemplateValuesCantCarryCode(t *testing.T) {
	l := &scriptList{exact: map[string]bool{}, patterns: map[string][]*regexp.Regexp{}, seen: map[string]bool{}}
	l.add([]byte(`<b @click="open('{{.Name}}', {{.ID}})"></b><b @click="del({{.Name}})"></b>`))
	for val, want := range map[string]bool{
		"open('stefan', 12)": true, `del("stefan pejcic")`: true, `open('o\u0027neil', 1)`: true,
		"open('a');evil('b', 1)": false, "open('a', evil())": false, `del("a"+evil()+"b")`: false, "open('a', x=1)": false, `open('"'+evil+'"', 1)`: false, "del(`${evil}`)": false,
	} {
		if got := l.has("@click", val); got != want {
			t.Errorf("%s: %v", val, got)
		}
	}
}

func TestCleanRemoteKeepsTheMailboxData(t *testing.T) {
	page := []byte(`<script>const EMAIL_DATA = [["a@example.com",1,2]];</script><p>x</p>`)
	if rows, ok := emailRows(cleanRemote(page)); !ok || len(rows) != 1 {
		t.Fatal("the mailboxes of another server are gone")
	}
	if out := string(cleanRemote([]byte(`<script>const EMAIL_DATA = ["</template><img src=x onerror=evil()>"];</script>`))); strings.Contains(out, "onerror") {
		t.Fatalf("got %s", out)
	}
}

func TestOnlyDataComesBackFromAnotherServer(t *testing.T) {
	answer := func(method, kind, body string, head map[string]string) (*http.Response, string) {
		resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {kind}, "Set-Cookie": {"OPENADMIN=x"}, "Clear-Site-Data": {"*"}}, Body: io.NopCloser(strings.NewReader(body))}
		r := httptest.NewRequest(method, "/_cluster/n/a/users", nil)
		r.Header.Set("Referer", "https://master.example.com:2087/users?page=2")
		for k, v := range head {
			if k == "Location" {
				resp.Header.Set(k, v)
				resp.StatusCode = http.StatusSeeOther
				continue
			}
			r.Header.Set(k, v)
		}
		if err := finishAnswer(resp, r); err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		if resp.Header.Get("Set-Cookie") != "" || resp.Header.Get("Clear-Site-Data") != "" || resp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("headers of another server came along: %v", resp.Header)
		}
		return resp, string(b)
	}
	if resp, body := answer("GET", "application/json; charset=utf-8", `{"a":1}`, nil); body != `{"a":1}` || resp.StatusCode != 200 {
		t.Errorf("json got lost: %d %s", resp.StatusCode, body)
	}
	if _, body := answer("GET", "text/html", "<script>evil()</script>", nil); body != "" {
		t.Errorf("a page came through: %s", body)
	}
	if _, body := answer("GET", "image/svg+xml", "<svg onload=evil()>", nil); body != "" {
		t.Errorf("a picture with a script came through: %s", body)
	}
	if resp, body := answer("POST", "text/html", "<p>saved</p>", nil); body != "" || resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/users?page=2" {
		t.Errorf("a form should go back to its list: %d %v %s", resp.StatusCode, resp.Header, body)
	}
	for loc, want := range map[string]string{"/users": "/users", "//evil.example": "/dashboard", "https://evil.example/": "/dashboard", "javascript:evil()": "/dashboard", `/\evil.example`: "/dashboard"} {
		if resp, _ := answer("POST", "text/html", "", map[string]string{"Location": loc}); resp.Header.Get("Location") != want {
			t.Errorf("%s led to %s", loc, resp.Header.Get("Location"))
		}
	}
}

func TestHandoffLogsInOnce(t *testing.T) {
	master, slave := slavePair(t)
	old := admindb.Path
	admindb.Path = filepath.Join(t.TempDir(), "users.db")
	t.Cleanup(func() { admindb.Path = old })
	db, err := admindb.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	slave.DB, slave.Sessions = db, auth.NewManager("test-secret", false)
	body, err := master.signFor(Claims{Aud: slave.State().NodeID, Action: "open", Sub: "stefan", Role: "admin", Data: []byte(`"/users/marko"`)}, handoffTTL)
	if err != nil {
		t.Fatal(err)
	}
	post := func(login string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodPost, "/_cluster/login", strings.NewReader(url.Values{"login": {login}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		slave.routes().ServeHTTP(w, r)
		return w
	}
	login := encodeLogin(body)
	w := post(login)
	if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/users/marko" || w.Header().Get("Set-Cookie") == "" {
		t.Fatalf("got %d %v %s", w.Code, w.Header(), w.Body)
	}
	if u, err := slave.DB.UserByUsername("cluster_stefan"); err != nil || u.Role != "admin" {
		t.Fatalf("no account for the admin: %v", err)
	}
	if w := post(login); w.Code != http.StatusForbidden {
		t.Fatalf("the same login worked twice: %d", w.Code)
	}
	for name, c := range map[string]Claims{
		"sso claim":    {Aud: slave.State().NodeID, Action: "sso", Sub: "stefan", Role: "admin"},
		"other server": {Aud: "somebody", Action: "open", Sub: "stefan", Role: "admin"},
	} {
		body, _ := master.sign(c)
		if w := post(encodeLogin(body)); w.Code != http.StatusForbidden {
			t.Errorf("%s: %d", name, w.Code)
		}
	}
	stale, _ := master.signFor(Claims{Aud: slave.State().NodeID, Action: "open", Sub: "stefan", Role: "admin"}, -time.Minute)
	if w := post(encodeLogin(stale)); w.Code != http.StatusForbidden {
		t.Errorf("an old login worked: %d", w.Code)
	}
	away, _ := master.signFor(Claims{Aud: slave.State().NodeID, Action: "open", Sub: "stefan", Role: "admin", Data: []byte(`"//evil.example"`)}, handoffTTL)
	if w := post(encodeLogin(away)); w.Header().Get("Location") != "/dashboard" {
		t.Errorf("sent away to %s", w.Header().Get("Location"))
	}
}
