package handlers

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestNotificationCountriesAreCachedAndFollowPrivacy(t *testing.T) {
	dir := t.TempDir()
	origPath, origLookup, origConf := IPCountriesCachePath, ipCountryLookup, OpenpanelSettingsConfigPath
	t.Cleanup(func() {
		IPCountriesCachePath, ipCountryLookup, OpenpanelSettingsConfigPath = origPath, origLookup, origConf
	})
	IPCountriesCachePath = filepath.Join(dir, "cache", "ip.json")
	OpenpanelSettingsConfigPath = filepath.Join(dir, "on.config")
	_ = os.WriteFile(OpenpanelSettingsConfigPath, []byte("[PANEL]\ncountry_url=https://ip.example.com/\n"), 0o600)
	var asked atomic.Int32
	ipCountryLookup = func(_ context.Context, _, ip string) string {
		asked.Add(1)
		if ip == "8.8.8.8" {
			return "US"
		}
		return ""
	}
	rows := []notificationRow{newNotificationRow(Notification{Title: "Suspicious SSH login detected", Message: "Logins from 8.8.8.8 and 192.168.1.5 and 1.1.1.1"}, 1)}

	if got := notificationCountries(rows); len(got) != 2 || got["8.8.8.8"] != "" {
		t.Fatalf("before the lookup got %v, want both public IPs without a country", got)
	}
	if asked.Load() != 0 {
		t.Error("opening the page must not wait for a lookup")
	}
	get := func() string {
		rec := httptest.NewRecorder()
		(&Notifications{}).ServeCountries(rec, httptest.NewRequest("GET", "/notifications/countries?ip=8.8.8.8&ip=1.1.1.1&ip=8.8.8.8&ip=192.168.1.5&ip=x", nil))
		return rec.Body.String()
	}
	if got := get(); !strings.Contains(got, `"8.8.8.8":"US"`) || strings.Contains(got, "192.168") {
		t.Errorf("got %s", got)
	}
	get()
	// like after a restart
	ipCountries.path = ""
	get()
	if asked.Load() != 2 {
		t.Errorf("asked %d times, want each public IP once", asked.Load())
	}
	if got := notificationCountries(rows); len(got) != 1 || got["8.8.8.8"] != "US" {
		t.Errorf("after the lookup got %v", got)
	}

	OpenpanelSettingsConfigPath = filepath.Join(dir, "off.config")
	_ = os.WriteFile(OpenpanelSettingsConfigPath, []byte("[PANEL]\ncountry_url=off\n"), 0o600)
	if got := notificationCountries(rows); got != nil {
		t.Errorf("turned off but got %v", got)
	}
	if got := get(); strings.TrimSpace(got) != "{}" || asked.Load() != 2 {
		t.Errorf("turned off but got %s, asked %d times", got, asked.Load())
	}
}
