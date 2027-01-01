package handlers

import (
	"testing"
	"time"
)

func TestPHPSupportOf(t *testing.T) {
	all := map[string]phpVersionStatus{
		"8.6": {StatusLabel: "Supported (Latest)", IsLatestVersion: true, IsSecureVersion: true, ActiveSupportEndDate: "2028-12-31", EOLDate: "2030-12-31"},
		"8.5": {StatusLabel: "Supported", IsSecureVersion: true, ActiveSupportEndDate: "2027-12-31", EOLDate: "2029-12-31"},
		"8.4": {StatusLabel: "Supported", IsSecureVersion: true, ActiveSupportEndDate: "2026-12-31", EOLDate: "2028-12-31"},
		"8.3": {StatusLabel: "Security-Fixes Only", IsSecureVersion: true, ActiveSupportEndDate: "2025-12-31", EOLDate: "2027-12-31"},
		"8.2": {StatusLabel: "Security-Fixes Only", IsSecureVersion: true, EOLDate: "2026-12-31"},
		"8.1": {StatusLabel: "Unsupported", IsEOLVersion: true, EOLDate: "2025-12-31"},
	}
	day := func(s string) time.Time { d, _ := time.Parse("2006-01-02", s); return d.Add(12 * time.Hour) }
	for _, c := range []struct {
		v, day string
		ours   bool
		level  string
	}{
		{"8.6", "2026-12-31", true, "good"},
		{"8.5", "2026-12-31", true, "good"},
		{"8.4", "2026-12-31", true, "good"}, // the last day still counts
		{"8.4", "2027-01-01", true, "secure"},
		{"8.3", "2026-12-31", false, "secure"},
		{"8.2", "2026-12-31", true, "secure"},
		{"8.2", "2027-01-01", true, "patched"},
		{"8.2", "2027-01-01", false, "unsupported"},
		{"8.1", "2026-12-31", true, "patched"},
		{"8.1", "2026-12-31", false, "unsupported"},
		{"5.6", "2026-12-31", true, "patched"}, // older than the whole list
		{"5.6", "2026-12-31", false, "unsupported"},
		{"8.3", "2028-01-01", true, "unsupported"}, // ours, but nothing is backported to it
		{"9.9", "2026-12-31", true, ""},
		{"", "2026-12-31", true, ""},
	} {
		if got := phpSupportOf(c.v, all, c.ours, day(c.day)); got.Level != c.level {
			t.Errorf("PHP %s on %s, ours %v = %+v, want %q", c.v, c.day, c.ours, got, c.level)
		}
	}
	if got := phpSupportOf("8.1", nil, true, time.Now()); got.Level != "" {
		t.Errorf("without the list nothing is known, got %+v", got)
	}
}

func TestOurPHPImages(t *testing.T) {
	got := ourPHPImages(`services:
  php-fpm-8.1:
    image: openpanel/php-fpm:8.1
  php-fpm-8.0:
    container_name: php-fpm-8.0
    image: "docker.io/openpanel/php-fpm:8.0" # pinned
  php-fpm-7.4:
    image: shinsenter/php:7.4-fpm
  php-fpm-7.3:
    image: example/openpanel/php-fpm:7.3
  php-fpm-7.2:
    image: openpanel/php-fpm:7.2
    build:
      context: .
  php-fpm-7.1:
    image: openpanel/php-fpm:7.0
  nginx:
    image: openpanel/php-fpm:8.2
`)
	if len(got) != 2 || !got["8.1"] || !got["8.0"] {
		t.Errorf("ourPHPImages = %v, want 8.1 and 8.0", got)
	}
}

func TestSSLTimeLeft(t *testing.T) {
	now := time.Date(2027, 1, 1, 23, 0, 0, 0, time.UTC)
	for days, want := range map[int]string{0: "today", 1: "1 day", 53: "53 days", 3650: "10 years"} {
		if got := sslTimeLeft(now.AddDate(0, 0, days), now); got != want {
			t.Errorf("%d days = %q, want %q", days, got, want)
		}
	}
}

func TestBackupWhen(t *testing.T) {
	copied := time.Date(2027, 1, 1, 9, 30, 0, 0, time.UTC)
	if got := backupWhen("system-backup_2026-12-27_02-00-11.tar.gz", copied); got != "27 Dec 2026, 02:00" {
		t.Errorf("by name = %q", got)
	}
	if got := backupWhen("system-backup_old.tar.gz", copied); got != "1 Jan 2027, 09:30" {
		t.Errorf("without a date in the name = %q", got)
	}
}
