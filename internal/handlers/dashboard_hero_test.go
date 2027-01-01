package handlers

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"openadmin/internal/webtemplates"
)

func TestPickHero(t *testing.T) {
	now := time.Date(2027, 1, 1, 14, 0, 0, 0, time.UTC)
	in := func(days int) time.Time { return now.AddDate(0, 0, days) }
	warning, critical := &urgentProblem{Title: "High load"}, &urgentProblem{Title: "MySQL is down", Critical: true}
	// from the least to the most urgent, every row keeps what the rows before it had
	f := heroFacts{DiskName: "Disk", Disk: 40, OS: "Ubuntu 22.04"}
	for _, c := range []struct {
		set         func()
		title, tone string
	}{
		{func() {}, "Everything is running", "ok"},
		{func() { f.Uptime = 367 * heroDay }, "1 year without a restart", "ok"},
		{func() { f.PHP, f.PHPDomains, f.PHPEnd = "8.2", 14, in(61) }, "PHP 8.2 support ends in 61 days", "warn"},
		{func() { f.OSEnd = in(84) }, "Ubuntu 22.04 support ends in 84 days", "warn"},
		{func() { f.Failed = 1 }, "1 check failed", "warn"},
		{func() { f.Certs, f.CertsEnd = 3, in(7) }, "3 certificates expire soon", "warn"},
		{func() { f.LicenseStart, f.LicenseEnd = in(-27), in(3) }, "3 days of Enterprise left", "warn"},
		{func() { f.KernelNew, f.KernelRunning, f.KernelAt = "6.8.0-91", "6.8.0-90", in(-9) }, "Restart to finish the kernel update", "warn"},
		{func() { f.OSEnd = in(12) }, "Security updates stop in 12 days", "bad"},
		{func() { f.OSEnd = in(-31) }, "31 days without security updates", "bad"},
		{func() { f.Urgent = warning }, "High load", "warn"},
		{func() { f.Disk = 82 }, "Disk is 82% full", "warn"},
		{func() { f.CertsEnd = in(1) }, "3 certificates expire soon", "bad"},
		{func() { f.BackupLast = in(-4) }, "No backup for 4 days", "bad"},
		{func() { f.Disk = 96 }, "Disk is 96% full", "bad"},
		{func() { f.Urgent = critical }, "MySQL is down", "bad"},
	} {
		c.set()
		h := pickHero(f, now)
		if h.Title != c.title || h.Tone != c.tone {
			t.Errorf("got %q %s, want %q %s", h.Title, h.Tone, c.title, c.tone)
		}
		if l := h.Line; l != nil && (l.Now < 0 || l.Now > 100 || l.A > l.B || l.FromDate == "" || l.ToDate == "") {
			t.Errorf("%s: wrong line %+v", h.Title, l)
		}
		if len(h.Also) > 3 {
			t.Errorf("%s: %d more", h.Title, len(h.Also))
		}
	}
	if h := pickHero(heroFacts{Failed: -1, Uptime: 400 * heroDay}, now); h.Title != "Server is up" {
		t.Errorf("without a health check and weeks after the year: %q", h.Title)
	}
	// a yearly license renews on its own
	if h := pickHero(heroFacts{heroDates: heroDates{LicenseStart: in(-362), LicenseEnd: in(3)}}, now); h.Tone != "ok" {
		t.Errorf("a yearly license gave %q", h.Title)
	}
}

func TestHeroDates(t *testing.T) {
	now := time.Date(2027, 1, 5, 14, 0, 0, 0, time.UTC)
	days := map[string]*summaryBackup{
		"2027-01-05": {Ran: true, Tone: "ok"},
		"2027-01-04": {Tone: "bad", Status: "The scheduled backup didn't run."},
		"2027-01-02": {Ran: true, Finished: true, Done: 4, Tone: "ok"},
	}
	run := func(d string) *summaryBackup { return days[d] }
	if last, why := lastGoodBackup(now, run); last.Day() != 2 || !strings.Contains(why, "didn't run") {
		t.Errorf("last good backup %v %q", last, why)
	}
	days["2027-01-05"] = &summaryBackup{Ran: true, Finished: true, Done: 4, Tone: "ok"}
	if last, _ := lastGoodBackup(now, run); !last.IsZero() {
		t.Errorf("a good run today still gave %v", last)
	}
	v, n, end := nextPHPEnd(map[string]int{"8.1": 9, "8.3": 2, "8.4": 5}, map[string]phpVersionStatus{"8.1": {EOLDate: "2025-12-31"}, "8.3": {EOLDate: "2027-12-31"}, "8.4": {EOLDate: "2028-12-31"}}, now)
	if v != "8.3" || n != 2 || end.Year() != 2027 {
		t.Errorf("next PHP %s %d %v", v, n, end)
	}
	if s, e := licenseDates(`{"Registration Date":"2026-12-21","Next Due Date":"0000-00-00"}`, time.UTC); s.IsZero() || !e.IsZero() {
		t.Errorf("a license without an end gave %v %v", s, e)
	}
	if got := osShortNameRe.FindString("Ubuntu 22.04.5 LTS"); got != "Ubuntu 22.04" {
		t.Errorf("short name %q", got)
	}
}

func TestUptimeText(t *testing.T) {
	for d, want := range map[time.Duration]string{
		5 * time.Minute: "5 minutes", 61 * time.Minute: "1 hour 1 minute", 24 * time.Hour: "1 day", 50 * time.Hour: "2 days 2 hours",
	} {
		if got := uptimeText(d); got != want {
			t.Errorf("%v: %q, want %q", d, got, want)
		}
	}
}

func TestHeroOnDashboard(t *testing.T) {
	now := time.Date(2027, 1, 1, 14, 0, 0, 0, time.UTC)
	h := pickHero(heroFacts{OS: "Ubuntu 22.04", OSEnd: now.AddDate(0, 0, 84), Urgent: &urgentProblem{Title: "High load", Text: "Load is 18.4", LinkText: "See", LinkHref: "/server/processes", More: 2}, KernelNew: "6.8.0-91", KernelRunning: "6.8.0-90", KernelAt: now.AddDate(0, 0, -9)}, now)
	if len(h.Also) != 2 {
		t.Fatalf("also waiting: %+v", h.Also)
	}
	r := httptest.NewRequest("GET", "/dashboard", nil)
	for name, hero := range map[string]heroState{"first": h, "support": h.Also[1], "kernel": h.Also[0]} {
		w := httptest.NewRecorder()
		urgent := &urgentProblem{Title: "High load", More: 2}
		if err := webtemplates.Render(w, "dashboard.html", dashboardPageData{Chrome: buildChrome(r, "Dashboard"), Layout: (&Dashboard{}).layout(r), Urgent: urgent, Hero: &hero}); err != nil {
			t.Fatal(err)
		}
		out := w.Body.String()
		if !strings.Contains(out, hero.Text) || !strings.Contains(out, "2 more in notifications") || (hero.Line != nil) != strings.Contains(out, `class="tm-bar"`) || !strings.Contains(out, "</html>") {
			t.Errorf("%s: the top of the dashboard is missing something", name)
		}
	}
}
