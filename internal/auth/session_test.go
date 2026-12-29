package auth

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openadmin/internal/admindb"
)

func withScratchAdminDB(t *testing.T) *admindb.DB {
	t.Helper()
	dir := t.TempDir()
	orig := admindb.Path
	admindb.Path = filepath.Join(dir, "users.db")
	t.Cleanup(func() { admindb.Path = orig })

	db, err := admindb.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func newClient(t *testing.T) *http.Client {
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Jar: jar}
}

func TestLoginLogoutRoundTripOverHTTP(t *testing.T) {
	db := withScratchAdminDB(t)
	if err := db.CreateUser("admin", "hash", "admin"); err != nil {
		t.Fatal(err)
	}
	u, err := db.UserByUsername("admin")
	if err != nil {
		t.Fatal(err)
	}

	mgr := NewManager("test-secret", false)

	mux := http.NewServeMux()
	mux.HandleFunc("/login-as-admin", func(w http.ResponseWriter, r *http.Request) {
		LoginUser(w, r, mgr, u, "203.0.113.1")
	})
	mux.HandleFunc("/whoami", func(w http.ResponseWriter, r *http.Request) {
		if cu := CurrentUser(r); cu != nil {
			io.WriteString(w, cu.Username)
		} else {
			io.WriteString(w, "anonymous")
		}
	})
	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		LogoutUser(w, r, mgr)
	})

	srv := httptest.NewServer(WithUserLoader(mgr, db)(mux))
	defer srv.Close()

	client := newClient(t)

	resp, _ := client.Get(srv.URL + "/whoami")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "anonymous" {
		t.Fatalf("expected anonymous before login, got %q", body)
	}

	client.Get(srv.URL + "/login-as-admin")

	resp, _ = client.Get(srv.URL + "/whoami")
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "admin" {
		t.Fatalf("expected admin after login, got %q", body)
	}

	client.Get(srv.URL + "/logout")

	resp, _ = client.Get(srv.URL + "/whoami")
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "anonymous" {
		t.Fatalf("expected anonymous after logout, got %q", body)
	}
}

// a stale or tampered OPENADMIN cookie still gives a usable session plus a decode error, login must not 500 on it
func TestLoginUserSucceedsWithUndecodableExistingCookie(t *testing.T) {
	db := withScratchAdminDB(t)
	if err := db.CreateUser("admin", "hash", "admin"); err != nil {
		t.Fatal(err)
	}
	u, err := db.UserByUsername("admin")
	if err != nil {
		t.Fatal(err)
	}

	mgr := NewManager("test-secret", false)

	mux := http.NewServeMux()
	mux.HandleFunc("/login-as-admin", func(w http.ResponseWriter, r *http.Request) {
		if err := LoginUser(w, r, mgr, u, "203.0.113.1"); err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
	})
	mux.HandleFunc("/whoami", func(w http.ResponseWriter, r *http.Request) {
		if cu := CurrentUser(r); cu != nil {
			io.WriteString(w, cu.Username)
		} else {
			io.WriteString(w, "anonymous")
		}
	})

	srv := httptest.NewServer(WithUserLoader(mgr, db)(mux))
	defer srv.Close()

	client := newClient(t)
	srvURL, _ := url.Parse(srv.URL)
	client.Jar.SetCookies(srvURL, []*http.Cookie{{Name: SessionCookieName, Value: "not-a-valid-encoded-session"}})

	resp, err := client.Get(srv.URL + "/login-as-admin")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from login with a bad existing cookie, got %d", resp.StatusCode)
	}

	resp, _ = client.Get(srv.URL + "/whoami")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "admin" {
		t.Fatalf("expected admin after login despite bad prior cookie, got %q", body)
	}
}

func TestFlashRoundTripAcrossRequests(t *testing.T) {
	mgr := NewManager("test-secret", false)

	mux := http.NewServeMux()
	mux.HandleFunc("/set-flash", func(w http.ResponseWriter, r *http.Request) {
		AddFlash(w, r, mgr, "Login failed. Please check your credentials.", "danger")
	})
	mux.HandleFunc("/render", func(w http.ResponseWriter, r *http.Request) {
		flashes := PopFlashes(w, r, mgr)
		for _, f := range flashes {
			io.WriteString(w, f.Category+":"+f.Message+"\n")
		}
	})

	srv := httptest.NewServer(mux)
	defer srv.Close()
	client := newClient(t)

	client.Get(srv.URL + "/set-flash")

	resp, _ := client.Get(srv.URL + "/render")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "danger:Login failed. Please check your credentials.") {
		t.Fatalf("expected flash to render, got %q", body)
	}

	// flashes are consumed on read, a second render is empty
	resp, _ = client.Get(srv.URL + "/render")
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if strings.TrimSpace(string(body)) != "" {
		t.Fatalf("expected flash to be consumed after first read, got %q", body)
	}
}

func TestRequireLoginRedirectsAnonymousWithNext(t *testing.T) {
	mgr := NewManager("test-secret", false)
	handler := RequireLogin(mgr, Options{}, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "should not reach here")
	})

	req := httptest.NewRequest(http.MethodGet, "/dashboard/dismiss/usage_graphs", nil)
	rec := httptest.NewRecorder()
	handler(rec, req)

	if rec.Code != http.StatusSeeOther {
		t.Fatalf("expected redirect, got %d", rec.Code)
	}
	loc := rec.Header().Get("Location")
	if !strings.HasPrefix(loc, "/login?next=") {
		t.Fatalf("expected redirect to /login?next=..., got %q", loc)
	}
	if !strings.Contains(loc, url.QueryEscape("/dashboard/dismiss/usage_graphs")) {
		t.Fatalf("expected next to carry the original path, got %q", loc)
	}
}

func TestRequireAdminBlocksReseller(t *testing.T) {
	db := withScratchAdminDB(t)
	db.CreateUser("bob", "hash", "reseller")
	u, _ := db.UserByUsername("bob")

	mgr := NewManager("test-secret", false)
	admin := RequireAdmin(mgr, Options{}, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "admin content")
	})

	mux := http.NewServeMux()
	mux.HandleFunc("/login-as-reseller", func(w http.ResponseWriter, r *http.Request) {
		LoginUser(w, r, mgr, u, "203.0.113.1")
	})
	mux.HandleFunc("/admin-only", admin)

	srv := httptest.NewServer(WithUserLoader(mgr, db)(mux))
	defer srv.Close()
	client := newClient(t)

	client.Get(srv.URL + "/login-as-reseller")
	resp, _ := client.Get(srv.URL + "/admin-only")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for reseller on admin-only route, got %d", resp.StatusCode)
	}
}

func TestValidateSessionIPMiddlewareLogsOutOnMismatch(t *testing.T) {
	db := withScratchAdminDB(t)
	db.CreateUser("admin", "hash", "admin")
	u, _ := db.UserByUsername("admin")

	mgr := NewManager("test-secret", false)
	opts := Options{ValidateSessionIP: true}

	protected := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if cu := CurrentUser(r); cu != nil {
			io.WriteString(w, cu.Username)
		} else {
			io.WriteString(w, "anonymous")
		}
	})

	mux := http.NewServeMux()
	mux.HandleFunc("/login-as-admin", func(w http.ResponseWriter, r *http.Request) {
		// login from a different IP than the loopback client so the next request already mismatches, like a hijacked session
		LoginUser(w, r, mgr, u, "198.51.100.9")
	})
	mux.Handle("/protected", protected)

	handler := WithUserLoader(mgr, db)(ValidateSessionIPMiddleware(mgr, opts)(mux))
	srv := httptest.NewServer(handler)
	defer srv.Close()
	client := newClient(t)

	client.Get(srv.URL + "/login-as-admin")

	resp, _ := client.Get(srv.URL + "/protected")
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	// loopback never matches the pinned 198.51.100.9 so we should've been logged out before the protected handler
	if resp.Request.URL.Path != "/login" {
		t.Fatalf("expected redirect chain to end at /login, ended at %q (body %q)", resp.Request.URL.Path, body)
	}
}

func TestPerIPLimiter(t *testing.T) {
	lim := NewPerIPLimiter(5, 1) // 1 burst, refills slowly, so a second request right away must fail
	if !lim.Allow("1.2.3.4") {
		t.Fatal("expected first request to be allowed")
	}
	if lim.Allow("1.2.3.4") {
		t.Fatal("expected second immediate request from the same IP to be rate limited")
	}
	if !lim.Allow("5.6.7.8") {
		t.Fatal("expected a different IP to have its own independent bucket")
	}
}

func TestSessionEndsWithPasswordOrAccount(t *testing.T) {
	db := withScratchAdminDB(t)
	mk := func(name, hash, role string) *admindb.User {
		if err := db.CreateUser(name, hash, role); err != nil {
			t.Fatal(err)
		}
		u, _ := db.UserByUsername(name)
		return u
	}
	mk("admin", "h0", "admin")
	bob := mk("bob", "h1", "reseller")
	mgr := NewManager("test-secret", false)
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) { LoginUser(w, r, mgr, bob, "203.0.113.1") })
	mux.HandleFunc("/whoami", func(w http.ResponseWriter, r *http.Request) {
		if cu := CurrentUser(r); cu != nil {
			io.WriteString(w, cu.Username)
		}
	})
	mux.HandleFunc("/own-password", func(w http.ResponseWriter, r *http.Request) {
		db.UpdatePasswordHash("bob", "h2")
		u, _ := db.UserByUsername("bob")
		KeepLogin(r, mgr, u)
		AddFlash(w, r, mgr, "changed", "success")
	})
	srv := httptest.NewServer(WithUserLoader(mgr, db)(mux))
	defer srv.Close()
	client := newClient(t)
	get := func(p string) string {
		resp, err := client.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	get("/login")
	get("/own-password")
	if got := get("/whoami"); got != "bob" {
		t.Fatalf("changing your own password logged you out: %q", got)
	}
	db.UpdatePasswordHash("bob", "h3")
	if got := get("/whoami"); got != "" {
		t.Fatalf("still logged in after someone else changed the password: %q", got)
	}
	// the next account gets the id of the deleted one
	db.UpdatePasswordHash("bob", "h1")
	get("/login")
	if get("/whoami") != "bob" {
		t.Fatal("not logged in")
	}
	db.DeleteUser("bob")
	if u := mk("carol", "h9", "user"); u.ID != bob.ID {
		t.Skip("the id wasn't reused")
	}
	if got := get("/whoami"); got != "" {
		t.Fatalf("a deleted account's session became %q", got)
	}
}

func TestLoginsFromBeforeTheUpdateStay(t *testing.T) {
	db := withScratchAdminDB(t)
	orig := OldLoginsPath
	OldLoginsPath = filepath.Join(t.TempDir(), "old_logins.json")
	t.Cleanup(func() { OldLoginsPath, oldLogins = orig, oldLoginStamps{} })
	if err := db.CreateUser("admin", "h0", "admin"); err != nil {
		t.Fatal(err)
	}
	if err := db.CreateUser("bob", "h1", "reseller"); err != nil {
		t.Fatal(err)
	}
	bob, _ := db.UserByUsername("bob")
	mgr := NewManager("test-secret", false)
	mux := http.NewServeMux()
	mux.HandleFunc("/old-login", func(w http.ResponseWriter, r *http.Request) {
		s, _ := mgr.Get(r)
		s.Values["user_id"] = bob.ID
		s.Save(r, w)
	})
	mux.HandleFunc("/whoami", func(w http.ResponseWriter, r *http.Request) {
		if cu := CurrentUser(r); cu != nil {
			io.WriteString(w, cu.Username)
		}
	})
	srv := httptest.NewServer(WithUserLoader(mgr, db)(mux))
	defer srv.Close()
	client := newClient(t)
	get := func(p string) string {
		resp, err := client.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	origOut := LoggedOutPath
	LoggedOutPath = filepath.Join(t.TempDir(), "logged_out.json")
	t.Cleanup(func() { LoggedOutPath = origOut; loggedOut.until = map[string]int64{} })
	start := func() {
		if err := LoadLoggedOut(); err != nil {
			t.Fatal(err)
		}
		if err := LoadOldLogins(db); err != nil {
			t.Fatal(err)
		}
	}
	get("/old-login")
	if get("/whoami") != "" {
		t.Fatal("a login without a stamp works without the file")
	}
	start()
	if got := get("/whoami"); got != "bob" {
		t.Fatalf("the update logged bob out: %q", got)
	}
	start()
	if get("/whoami") != "bob" {
		t.Fatal("a restart logged bob out")
	}
	db.UpdatePasswordHash("bob", "h2")
	start()
	if got := get("/whoami"); got != "" {
		t.Fatalf("an old login outlived the password and a restart: %q", got)
	}
	db.DeleteUser("bob")
	if err := db.CreateUser("carol", "h9", "admin"); err != nil {
		t.Fatal(err)
	}
	if got := get("/whoami"); got != "" {
		t.Fatalf("a deleted account's old login became %q", got)
	}
}

// a copied cookie is as good as the original until it expires, a logout has to end both
func TestLogoutEndsCopiedCookies(t *testing.T) {
	db := withScratchAdminDB(t)
	dir := t.TempDir()
	a, b := OldLoginsPath, LoggedOutPath
	OldLoginsPath, LoggedOutPath = filepath.Join(dir, "old.json"), filepath.Join(dir, "out.json")
	t.Cleanup(func() {
		OldLoginsPath, LoggedOutPath = a, b
		oldLogins, loggedOut.until = oldLoginStamps{}, map[string]int64{}
	})
	if err := db.CreateUser("bob", "h1", "admin"); err != nil {
		t.Fatal(err)
	}
	bob, _ := db.UserByUsername("bob")
	start := func() {
		if err := LoadLoggedOut(); err != nil {
			t.Fatal(err)
		}
		if err := LoadOldLogins(db); err != nil {
			t.Fatal(err)
		}
	}
	start()
	mgr := NewManager("test-secret", false)
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) { LoginUser(w, r, mgr, bob, "203.0.113.1") })
	mux.HandleFunc("/old-login", func(w http.ResponseWriter, r *http.Request) {
		s, _ := mgr.Get(r)
		s.Values["user_id"] = bob.ID
		s.Save(r, w)
	})
	mux.HandleFunc("/whoami", func(w http.ResponseWriter, r *http.Request) {
		if cu := CurrentUser(r); cu != nil {
			io.WriteString(w, cu.Username)
		}
	})
	mux.HandleFunc("/logout", func(w http.ResponseWriter, r *http.Request) {
		s, _ := mgr.Get(r)
		EndLogin(s, CurrentUser(r))
		LogoutUser(w, r, mgr)
	})
	mux.HandleFunc("/flash", func(w http.ResponseWriter, r *http.Request) { AddFlash(w, r, mgr, "x", "info") })
	srv := httptest.NewServer(WithUserLoader(mgr, db)(mux))
	defer srv.Close()
	get := func(c *http.Client, p string) string {
		t.Helper()
		resp, err := c.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return string(raw)
	}
	u, _ := url.Parse(srv.URL)
	steal := func(from *http.Client) *http.Client {
		c := newClient(t)
		c.Jar.SetCookies(u, from.Jar.Cookies(u))
		return c
	}
	for _, login := range []string{"/login", "/old-login"} {
		victim, other := newClient(t), newClient(t)
		get(victim, login)
		get(other, "/login")
		before := steal(victim)
		if get(victim, "/whoami") != "bob" {
			t.Fatalf("%s: not logged in", login)
		}
		after := steal(victim)
		if get(after, "/whoami") != "bob" {
			t.Fatalf("%s: the copy doesn't work, the test proves nothing", login)
		}
		get(victim, "/logout")
		for i := 0; i < 2; i++ {
			for name, c := range map[string]*http.Client{"before": before, "after": after, "own": victim} {
				if got := get(c, "/whoami"); got != "" {
					t.Fatalf("%s: the cookie copied %s is still %q", login, name, got)
				}
				get(c, "/flash")
				if got := get(c, "/whoami"); got != "" {
					t.Fatalf("%s: a flash brought the cookie back", login)
				}
			}
			start()
		}
		if get(other, "/whoami") != "bob" {
			t.Fatalf("%s: the other device was logged out too", login)
		}
	}
}

func TestShortLoginRunsOut(t *testing.T) {
	db := withScratchAdminDB(t)
	if err := db.CreateUser("ana", "hash", "admin"); err != nil {
		t.Fatal(err)
	}
	u, err := db.UserByUsername("ana")
	if err != nil {
		t.Fatal(err)
	}
	mgr := NewManager("test-secret", false)
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		LoginUserFor(w, r, mgr, u, "203.0.113.1", r.URL.Query().Get("keep") == "1")
	})
	mux.HandleFunc("/flash", func(w http.ResponseWriter, r *http.Request) { AddFlash(w, r, mgr, "saved", "success") })
	mux.HandleFunc("/age", func(w http.ResponseWriter, r *http.Request) {
		sess, _ := mgr.Get(r)
		if sess.Values["until"] != nil {
			sess.Values["until"] = time.Now().Add(-time.Second).Unix()
		}
		sess.Save(r, w)
	})
	mux.HandleFunc("/whoami", func(w http.ResponseWriter, r *http.Request) {
		if cu := CurrentUser(r); cu != nil {
			io.WriteString(w, cu.Username)
		}
	})
	srv := httptest.NewServer(WithUserLoader(mgr, db)(mux))
	defer srv.Close()

	for _, c := range []struct {
		query, after string
		age          int
	}{{"", "", 0}, {"?keep=1", "ana", 31 * 24 * 3600}} {
		client := newClient(t)
		get := func(path string) (*http.Response, string) {
			resp, err := client.Get(srv.URL + path)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			return resp, string(body)
		}
		get("/login" + c.query)
		if _, who := get("/whoami"); who != "ana" {
			t.Fatalf("%q: not logged in", c.query)
		}
		// a page that saves the session must not make it longer
		resp, _ := get("/flash")
		if len(resp.Cookies()) == 0 || resp.Cookies()[0].MaxAge != c.age {
			t.Errorf("%q: cookies after a save %v, want age %d", c.query, resp.Cookies(), c.age)
		}
		get("/age")
		if _, who := get("/whoami"); who != c.after {
			t.Errorf("%q: after 12 hours logged in as %q, want %q", c.query, who, c.after)
		}
	}
}
