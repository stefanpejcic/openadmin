package handlers

import (
	"net/http/httptest"
	"strings"
	"testing"

	"openadmin/internal/webtemplates"
)

func TestAPISettingsIntro(t *testing.T) {
	for _, c := range []struct {
		api, basic string
		want       bool
	}{{"off", "off", true}, {"on", "off", false}, {"off", "on", false}} {
		rec := httptest.NewRecorder()
		webtemplates.Render(rec, "settings_api.html", apiSettingsPageData{
			Chrome: buildChrome(httptest.NewRequest("GET", "/settings/api", nil), "API"), CSRFToken: "tok", APIStatus: c.api, BasicAuthEnabled: c.basic,
		})
		body := rec.Body.String()
		if got := strings.Contains(body, "API access is off") && strings.Contains(body, `name="csrf_token" value="tok"><input type="hidden" name="action" value="on">`); got != c.want {
			t.Errorf("api %s, basic auth %s: section %v", c.api, c.basic, got)
		}
		if !strings.Contains(body, "</html>") {
			t.Errorf("api %s, basic auth %s: page is cut", c.api, c.basic)
		}
	}
}
