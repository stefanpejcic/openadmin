package handlers

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"openadmin/internal/auth"
)

func TestMergeNotifServices(t *testing.T) {
	cases := []struct{ posted, current, want string }{
		// the default config, phpmyadmin has a switch now and is posted with the rest
		{"panel,admin,caddy,mysql,phpmyadmin,podman,csf", "panel,admin,caddy,podman,mysql,csf,phpmyadmin", "panel,admin,caddy,mysql,phpmyadmin,podman,csf"},
		// a service the page doesn't know survives the save
		{"panel,admin", "panel,admin,clamav", "panel,admin,clamav"},
		// turning a listed one off still works
		{"panel", "panel,admin,phpmyadmin", "panel"},
		// docker is the old name for podman and goes away once the form is saved
		{"panel,podman", "panel,docker", "panel,podman"},
		{"panel", "panel,docker", "panel"},
		// everything off
		{"", "panel,admin", ""},
		{"", "panel,clamav", "clamav"},
		// duplicates and spaces
		{"panel, panel ,admin", " clamav , clamav", "panel,admin,clamav"},
	}
	for _, c := range cases {
		if got := mergeNotifServices(c.posted, c.current); got != c.want {
			t.Errorf("merge(%q, %q) = %q, want %q", c.posted, c.current, got, c.want)
		}
	}
}

func servicesPage(t *testing.T, ini, modules string) string {
	t.Helper()
	_, notifPath, _ := withScratchNotificationConfig(t)
	os.WriteFile(notifPath, []byte(ini), 0644)
	orig := ModulesConfigFilePath
	ModulesConfigFilePath = notifPath + ".modules"
	t.Cleanup(func() { ModulesConfigFilePath = orig })
	os.WriteFile(ModulesConfigFilePath, []byte("enabled_modules=\""+modules+"\"\n"), 0644)

	ns := &NotificationSettings{Sessions: auth.NewManager("test-secret", false)}
	srv := httptest.NewServer(newNotificationSettingsMux(ns))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/settings/notifications")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "</html>") {
		t.Fatalf("page cut short: %s", truncate(string(body)))
	}
	return string(body)
}

func TestNotificationSettingsPhpMyAdminRow(t *testing.T) {
	page := servicesPage(t, "[DEFAULT]\nservices=panel,phpmyadmin\n", "phpmyadmin")
	for _, want := range []string{`id="service_phpmyadmin"`, `'phpmyadmin': true`, "the phpMyAdmin module is enabled"} {
		if !strings.Contains(page, want) {
			t.Errorf("missing %q", want)
		}
	}
	page = servicesPage(t, "[DEFAULT]\nservices=panel\n", "dns")
	if !strings.Contains(page, `'phpmyadmin': false`) || !strings.Contains(page, "The phpMyAdmin module is disabled") {
		t.Error("phpmyadmin off with the module disabled not shown")
	}
}

func TestNotificationSettingsDockerShowsAsPodman(t *testing.T) {
	page := servicesPage(t, "[DEFAULT]\nservices=panel,docker\n", "")
	if !strings.Contains(page, `'podman': true`) {
		t.Error("services=docker should show the Podman switch on")
	}
}

func TestNotificationSettingsSaveKeepsUnlistedServices(t *testing.T) {
	cases := []struct{ current, posted, want string }{
		{"panel,admin,caddy,podman,mysql,csf,phpmyadmin", "panel,admin,caddy,mysql,podman,csf", "update services panel,admin,caddy,mysql,podman,csf"},
		{"panel,clamav", "panel,admin", "update services panel,admin,clamav"},
		{"panel,admin,clamav", "panel,admin", ""},
	}
	for _, c := range cases {
		_, notifPath, _ := withScratchNotificationConfig(t)
		os.WriteFile(notifPath, []byte("[DEFAULT]\nservices="+c.current+"\n"), 0644)
		calls := fakeOpenCLI(t)
		ns := &NotificationSettings{Sessions: auth.NewManager("test-secret", false)}
		srv := httptest.NewServer(newNotificationSettingsMux(ns))
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := client.PostForm(srv.URL+"/settings/notifications", url.Values{"services": {c.posted}})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		srv.Close()
		var got []string
		for _, l := range calls() {
			if strings.Contains(l, "update services ") {
				got = append(got, l)
			}
		}
		if c.want == "" && len(got) != 0 {
			t.Errorf("current %q posted %q: unexpected %v", c.current, c.posted, got)
		}
		if c.want != "" && (len(got) != 1 || !strings.HasSuffix(got[0], c.want)) {
			t.Errorf("current %q posted %q: got %v, want %q", c.current, c.posted, got, c.want)
		}
	}
}

// line breaks, sed and shell characters must never reach opencli, it writes the value into notifications.ini as is
var badServiceValues = []string{
	"panel\nwebhook_url=https://attacker.example",
	"panel\r\nmail=no",
	"panel|e id",
	"panel&",
	`panel\`,
	"panel;id",
	"Panel",
	"panel admin",
	"panel,$(id)",
}

func TestValidNotifServices(t *testing.T) {
	for _, ok := range []string{"", "panel", "panel,admin,caddy", " panel , admin ", "panel,,admin", "clamav,openpanel_dns,php8_3"} {
		if !validNotifServices(ok) {
			t.Errorf("%q should be accepted", ok)
		}
	}
	for _, bad := range badServiceValues {
		if validNotifServices(bad) {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func TestNotificationSettingsRejectsBadServices(t *testing.T) {
	for _, bad := range badServiceValues {
		_, notifPath, _ := withScratchNotificationConfig(t)
		os.WriteFile(notifPath, []byte("[DEFAULT]\nservices=panel\n"), 0644)
		calls := fakeOpenCLI(t)
		ns := &NotificationSettings{Sessions: auth.NewManager("test-secret", false)}
		srv := httptest.NewServer(newNotificationSettingsMux(ns))
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := client.PostForm(srv.URL+"/settings/notifications", url.Values{"services": {bad}})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		srv.Close()
		for _, l := range calls() {
			if strings.Contains(l, "update services") {
				t.Errorf("%q reached opencli: %q", bad, l)
			}
		}
	}
}

func TestAPISettingsNotificationsRejectsBadServices(t *testing.T) {
	for _, bad := range badServiceValues {
		_, notifPath, _ := withScratchNotificationConfig(t)
		os.WriteFile(notifPath, []byte("[DEFAULT]\nservices=panel\ncpu=90\n"), 0644)
		calls := fakeOpenCLI(t)
		srv, client := newAPISettingsNotificationsTestServer(t)
		body, _ := json.Marshal(map[string]interface{}{"services": bad, "cpu": 91})
		resp := postJSON(t, client, srv.URL+"/api/settings/notifications", string(body))
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%q: status %d, want 400", bad, resp.StatusCode)
		}
		// rejected before anything is applied, like a bad webhook URL
		if got := calls(); len(got) != 0 {
			t.Errorf("%q: opencli was called: %v", bad, got)
		}
	}
}

func TestMergeNotifServicesDropsBrokenFileEntries(t *testing.T) {
	if got := mergeNotifServices("panel", "panel,clamav,bad|e id,x\ny"); got != "panel,clamav" {
		t.Fatalf("got %q", got)
	}
}

func TestSetNotificationServiceMonitoredDropsBrokenEntries(t *testing.T) {
	_, notifPath, _ := withScratchNotificationConfig(t)
	os.WriteFile(notifPath, []byte("[DEFAULT]\nservices=panel,bad|e id,named\n"), 0644)
	calls := fakeOpenCLI(t)
	setNotificationServiceMonitored("phpmyadmin", true)
	got := calls()
	if len(got) != 1 || got[0] != "admin notifications update services panel,named,phpmyadmin" {
		t.Fatalf("got %v", got)
	}
}

func TestRunOpenCLINotificationUpdateRefusesLineBreaks(t *testing.T) {
	calls := fakeOpenCLI(t)
	runOpenCLINotificationUpdate("webhook_url", "https://a.example\nemail=x@example.com")
	runOpenCLINotificationUpdate("services", "panel\r")
	runOpenCLINotificationUpdate("services", "panel,admin")
	got := calls()
	if len(got) != 1 || got[0] != "admin notifications update services panel,admin" {
		t.Fatalf("got %v", got)
	}
}
