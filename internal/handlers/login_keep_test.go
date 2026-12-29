package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"openadmin/internal/auth"
)

func TestLastLoginOnTheLoginPage(t *testing.T) {
	l := NewLogin(nil, auth.NewManager("test-secret", false), auth.NewPerIPLimiter(5, 5), 0)
	page := func(path string, cookies []*http.Cookie) (string, []*http.Cookie) {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		for _, c := range cookies {
			r.AddCookie(c)
		}
		w := httptest.NewRecorder()
		l.renderLoginPage(w, r, http.StatusOK)
		return w.Body.String(), w.Result().Cookies()
	}

	if body, _ := page("/login", nil); strings.Contains(body, "Not you?") || strings.Contains(body, `type="checkbox" checked`) {
		t.Error("a new browser should get the empty form")
	}

	w := httptest.NewRecorder()
	saveLastLogin(w, httptest.NewRequest(http.MethodPost, "/login", nil), `ana&"b`, true)
	saved := w.Result().Cookies()
	body, _ := page("/login?next=/users", saved)
	for _, want := range []string{"Not you?", `value="ana&amp;&#34;b"`, `type="checkbox" checked`, `href="/login?next=%2Fusers&amp;other=1"`} {
		if !strings.Contains(body, want) {
			t.Errorf("page is missing %s", want)
		}
	}

	body, cookies := page("/login?other=1", saved)
	if strings.Contains(body, "Not you?") || strings.Contains(body, `type="checkbox" checked`) {
		t.Error("Not you? should give the empty form")
	}
	forgotten := false
	for _, c := range cookies {
		forgotten = forgotten || (c.Name == lastLoginCookie && c.MaxAge < 0)
	}
	if !forgotten {
		t.Error("the name should be forgotten")
	}
}

// without the tick the cookie ends with the browser, also after the 2FA step
func TestKeepMeSignedIn(t *testing.T) {
	login, db := newTestLogin(t)
	hash, _ := auth.GeneratePasswordHash("pw123456")
	const secret = "JBSWY3DPEHPK3PXP"
	db.CreateUser("plain", hash, "admin")
	// a code works once per account, so each try has its own
	for _, name := range []string{"coded", "coded1"} {
		db.CreateUser(name, hash, "admin")
		if err := db.SetTOTP(name, secret, true); err != nil {
			t.Fatal(err)
		}
	}

	for _, user := range []string{"plain", "coded"} {
		for _, keep := range []string{"", "1"} {
			if user == "coded" {
				user += keep
			}
			srv, client := newTestServer(t, login)
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			resp, err := client.PostForm(srv.URL+"/login", url.Values{"username": {user}, "password": {"pw123456"}, "keep": {keep}})
			if err != nil {
				t.Fatal(err)
			}
			if strings.HasPrefix(user, "coded") {
				code, _ := totp.GenerateCode(secret, time.Now())
				if resp, err = client.PostForm(srv.URL+"/login/2fa", url.Values{"code": {code}}); err != nil {
					t.Fatal(err)
				}
			}
			age, last := -99, ""
			for _, c := range resp.Cookies() {
				switch c.Name {
				case auth.SessionCookieName:
					age = c.MaxAge
				case lastLoginCookie:
					last = c.Value
				}
			}
			want, wantLast := 0, "user="+user
			if keep == "1" {
				want, wantLast = 31*24*3600, "keep=1&user="+user
			}
			if age != want || last != wantLast {
				t.Errorf("%s keep=%q: cookie age %d and %q, want %d and %q", user, keep, age, last, want, wantLast)
			}
		}
	}
}
