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

func notifSettingsPage(t *testing.T, ini string) string {
	t.Helper()
	_, notifPath, _ := withScratchNotificationConfig(t)
	os.WriteFile(notifPath, []byte(ini), 0644)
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

func TestNotificationSettingsMailQueueDefaults(t *testing.T) {
	page := notifSettingsPage(t, "[DEFAULT]\nlogin=no\n")
	for _, want := range []string{
		`name="mail_queue" min="0" max="1000000"`,
		`value="500" aria-describedby="mail_queue_help"`,
		`name="mail_hold" id="mail_hold" checked`,
		`name="smtp_block" id="smtp_block" checked`,
		"Blocked outgoing mail on port 25",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestNotificationSettingsMailQueueReflectsConfig(t *testing.T) {
	page := notifSettingsPage(t, "[DEFAULT]\nmail_queue=50\nmail_hold=no\nsmtp_block=no\n")
	if !strings.Contains(page, `value="50" aria-describedby="mail_queue_help"`) {
		t.Error("mail_queue=50 not shown")
	}
	for _, key := range []string{"mail_hold", "smtp_block"} {
		if strings.Contains(page, `name="`+key+`" id="`+key+`" checked`) {
			t.Errorf("%s=no still shows as checked", key)
		}
	}
	if page := notifSettingsPage(t, "[DEFAULT]\nmail_queue=0\n"); !strings.Contains(page, `value="0" aria-describedby="mail_queue_help"`) {
		t.Error("mail_queue=0 (check off) not shown as 0")
	}
}

// a default toggle without a checkbox on the page would be saved as "no" on every form save
func TestNotificationDefaultTogglesAllHaveCheckbox(t *testing.T) {
	page := notifSettingsPage(t, "[DEFAULT]\n")
	for _, k := range defaultToggles {
		if !strings.Contains(page, `type="checkbox" name="`+k+`"`) {
			t.Errorf("%s is saved from the form but has no checkbox on the page", k)
		}
	}
}

func TestNotificationSettingsSavesMailQueue(t *testing.T) {
	cases := []struct {
		ini, posted, want string
	}{
		{"[DEFAULT]\n", "50", "admin notifications update mail_queue 50"},
		{"[DEFAULT]\nmail_queue=50\n", "0", "admin notifications update mail_queue 0"},
		{"[DEFAULT]\nmail_queue=50\n", " 200 ", "admin notifications update mail_queue 200"},
		{"[DEFAULT]\nmail_queue=50\n", "50", ""},
		{"[DEFAULT]\nmail_queue=50\n", "-5", ""},
		{"[DEFAULT]\nmail_queue=50\n", "2000000", ""},
		{"[DEFAULT]\nmail_queue=50\n", "abc", ""},
		{"[DEFAULT]\nmail_queue=50\n", "", ""},
	}
	for _, c := range cases {
		_, notifPath, _ := withScratchNotificationConfig(t)
		os.WriteFile(notifPath, []byte(c.ini), 0644)
		calls := fakeOpenCLI(t)
		ns := &NotificationSettings{Sessions: auth.NewManager("test-secret", false)}
		srv := httptest.NewServer(newNotificationSettingsMux(ns))
		client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, err := client.PostForm(srv.URL+"/settings/notifications", url.Values{"mail_queue": {c.posted}, "mail_hold": {"on"}})
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		srv.Close()
		got := strings.Join(calls(), "\n")
		var queueCalls []string
		for _, l := range strings.Split(got, "\n") {
			if strings.Contains(l, " mail_queue ") {
				queueCalls = append(queueCalls, l)
			}
		}
		if c.want == "" && len(queueCalls) != 0 {
			t.Errorf("posted %q over %q: unexpected %v", c.posted, c.ini, queueCalls)
		}
		if c.want != "" && (len(queueCalls) != 1 || queueCalls[0] != c.want) {
			t.Errorf("posted %q over %q: got %v, want %q", c.posted, c.ini, queueCalls, c.want)
		}
		if !strings.Contains(got, "admin notifications update mail_hold yes") {
			t.Errorf("mail_hold=on not saved, calls:\n%s", got)
		}
		if !strings.Contains(got, "admin notifications update smtp_block no") {
			t.Errorf("an unchecked smtp_block should be saved as no, calls:\n%s", got)
		}
	}
}

func TestAPISettingsNotificationsMailAlerts(t *testing.T) {
	cases := []struct {
		body string
		want []string
		not  []string
	}{
		{`{"mail_queue": 200, "mail_hold": "no", "smtp_block": false}`,
			[]string{"update mail_queue 200", "update mail_hold no", "update smtp_block no"}, nil},
		{`{"mail_queue": "0"}`, []string{"update mail_queue 0"}, []string{"mail_hold", "smtp_block"}},
		{`{"mail_queue": 50}`, nil, []string{"mail_queue"}},
		{`{"mail_queue": -1}`, nil, []string{"mail_queue"}},
		{`{"mail_queue": 1000001}`, nil, []string{"mail_queue"}},
		{`{"mail_queue": false}`, nil, []string{"mail_queue"}},
		{`{"mail_queue": "abc"}`, nil, []string{"mail_queue"}},
		{`{"cpu": 91}`, []string{"update cpu 91"}, []string{"mail_queue", "mail_hold", "smtp_block"}},
	}
	for _, c := range cases {
		_, notifPath, _ := withScratchNotificationConfig(t)
		os.WriteFile(notifPath, []byte("[DEFAULT]\ncpu=90\nmail_queue=50\nmail_hold=yes\nsmtp_block=yes\n"), 0644)
		calls := fakeOpenCLI(t)
		srv, client := newAPISettingsNotificationsTestServer(t)
		resp := postJSON(t, client, srv.URL+"/api/settings/notifications", c.body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: status %d", c.body, resp.StatusCode)
		}
		got := strings.Join(calls(), "\n")
		for _, w := range c.want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: missing %q in:\n%s", c.body, w, got)
			}
		}
		for _, n := range c.not {
			if strings.Contains(got, n) {
				t.Errorf("%s: unexpected %q in:\n%s", c.body, n, got)
			}
		}
	}
}
