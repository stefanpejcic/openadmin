package handlers

import (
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
