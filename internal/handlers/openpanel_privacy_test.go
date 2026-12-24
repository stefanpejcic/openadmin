package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"openadmin/internal/config"
	"openadmin/internal/iplookup"
)

func TestSavePrivacyForm(t *testing.T) {
	oldIP, oldNotif := chromeSite.PublicIP, NotificationsConfigPath
	defer func() { chromeSite.PublicIP, NotificationsConfigPath = oldIP, oldNotif }()
	NotificationsConfigPath = t.TempDir() + "/none.ini"

	for _, c := range []struct{ name, ip, key, before, typed, send, want string }{
		{"off", "198.51.100.2", "favicons", "", "", "no", "off"},
		{"off keeps no own service", "198.51.100.2", "country_url", "https://geo.example.com/", "https://geo.example.com/", "no", "off"},
		{"on again uses the default", "198.51.100.2", "country_url", "off", "", "yes", "https://ip.openpanel.com/countrycode/"},
		{"on with an own service", "198.51.100.2", "country_url", "off", "https://geo.example.com/", "yes", "https://geo.example.com/"},
		{"still on", "198.51.100.2", "screenshots", "https://shots.example.com/", "https://shots.example.com/", "yes", "https://shots.example.com/"},
		{"a switch without a service", "198.51.100.2", "image_versions", "no", "no", "yes", "yes"},
		{"ip off saves the address", "198.51.100.2", "public_ip_url", "", "", "no", "198.51.100.2"},
		{"ip typed by hand", "198.51.100.2", "public_ip_url", "", "198.51.100.9", "no", "198.51.100.9"},
		{"ip typed with the switch on", "198.51.100.2", "public_ip_url", "", "198.51.100.9", "yes", "198.51.100.9"},
		{"ip on again", "198.51.100.2", "public_ip_url", "198.51.100.2", "198.51.100.2", "yes", iplookup.DefaultIPURL},
		{"ip not known", "Unknown", "public_ip_url", "https://ip.example.com/", "", "no", "https://ip.example.com/"},
	} {
		chromeSite.PublicIP = c.ip
		r := httptest.NewRequest(http.MethodPost, "/settings/open-panel", strings.NewReader(url.Values{"privacy_" + c.key: {c.send}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		before, cfg := config.Data{}, config.Data{}
		before.Set("PANEL", c.key, c.before)
		cfg.Set("PANEL", c.key, c.typed)
		errs := savePrivacyForm(r, before, cfg)
		if got := cfg.Get("PANEL", c.key, ""); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
		if (len(errs) > 0) != (c.ip == "Unknown") {
			t.Errorf("%s: errors %v", c.name, errs)
		}
	}
}

func TestPrivacyFormUsageStats(t *testing.T) {
	old := UsageReportDir
	t.Cleanup(func() { UsageReportDir = old })
	UsageReportDir = t.TempDir()
	for _, c := range []struct{ stats, share, wantStats, wantShare string }{
		{"on", "on", "on", "on"},
		{"on", "off", "on", "off"},
		{"off", "on", "off", "off"},
		{"", "", "kept", "kept"},
	} {
		r := httptest.NewRequest(http.MethodPost, "/settings/open-panel", strings.NewReader(url.Values{"usage_stats": {c.stats}, "usage_stats_share": {c.share}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if err := r.ParseForm(); err != nil {
			t.Fatal(err)
		}
		cfg := config.Data{}
		cfg.Set("PANEL", "usage_stats", "kept")
		cfg.Set("PANEL", "usage_stats_share", "kept")
		savePrivacyForm(r, config.Data{}, cfg)
		if a, b := cfg.Get("PANEL", "usage_stats", ""), cfg.Get("PANEL", "usage_stats_share", ""); a != c.wantStats || b != c.wantShare {
			t.Errorf("%+v: got %q %q", c, a, b)
		}
	}
}
