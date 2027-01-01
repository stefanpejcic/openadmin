package handlers

import (
	"net/http/httptest"
	"regexp"
	"testing"

	"openadmin/internal/webtemplates"
)

// the login page is public, the version would tell which known bugs to try
func TestLoginPageHidesVersion(t *testing.T) {
	w := httptest.NewRecorder()
	webtemplates.Render(w, "login.html", loginPageData{LicenseType: "Enterprise", OpenpanelURL: "https://panel.example.com:2083"})
	body := w.Body.String()
	if !regexp.MustCompile(`<h1 aria-label="Sign in to OpenAdmin">`).MatchString(body) {
		t.Fatalf("page did not render: %.200s", body)
	}
	if !regexp.MustCompile(`href="https://panel\.example\.com:2083"`).MatchString(body) {
		t.Error("OpenPanel link is missing")
	}
	if v := regexp.MustCompile(`\b2\.\d+\.\d+\b`).FindString(body); v != "" {
		t.Errorf("shows version %s", v)
	}
}

func TestOnlyEnterpriseGetsItsCube(t *testing.T) {
	for license, want := range map[string]bool{"Enterprise": true, "Community": false} {
		for page, data := range map[string]any{"login.html": loginPageData{LicenseType: license}, "login_2fa.html": twoFAPageData{LicenseType: license}} {
			w := httptest.NewRecorder()
			webtemplates.Render(w, page, data)
			if got := regexp.MustCompile(`class="login-art" data-enterprise`).MatchString(w.Body.String()); got != want {
				t.Errorf("%s on %s: cube %v, want %v", page, license, got, want)
			}
		}
	}
}
