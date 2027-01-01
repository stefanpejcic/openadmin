package handlers

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"openadmin/internal/webtemplates"
)

func TestCompareToUsual(t *testing.T) {
	for _, c := range []struct {
		kind, v, lo, hi, mid int
		word, tone           string
	}{
		{numRequests, 148920, 95000, 112000, 103400, "44% above the usual", "ok"},
		{numErrors, 1204, 7, 25, 13, "93 times the usual", "bad"},
		{numErrors, 30, 0, 0, 0, "Usually none", "bad"},
		{numErrors, 4, 0, 1, 0, "As usual", ""},
		{numErrors, 0, 20, 90, 50, "As usual", ""},
		{numBlocked, 3180, 800, 1400, 1100, "3 times the usual", "warn"},
		{numCPU, 96, 44, 58, 51, "Usually about 51%", "bad"},
		{numCPU, 70, 44, 58, 51, "Usually about 51%", "ok"},
		{numRequests, 40000, 95000, 112000, 100000, "60% below the usual", ""},
		{numMail, 1180, 1150, 1300, 1230, "As usual", ""},
	} {
		if word, tone, _ := compareToUsual(c.kind, c.v, c.lo, c.hi, c.mid); word != c.word || tone != c.tone {
			t.Errorf("%+v: got %q %q", c, word, tone)
		}
	}
}

func TestSummaryMetersAndHeadline(t *testing.T) {
	history := map[string]summaryNumbers{}
	end := time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 30; i++ {
		// no CPU on the older half and never any mail
		cpu := 50
		if i > 15 {
			cpu = -1
		}
		history[end.AddDate(0, 0, -i).Format("2006-01-02")] = summaryNumbers{1000 + i, 100, 5, 200, cpu, -1}
	}
	busy := summaryNumbers{2100, 100, 400, 200, 50, -1}
	history["2026-12-31"] = busy
	m := summaryMeters("2026-12-31", "2026-12-31", busy, history, [6]string{})
	if len(m) != 5 || m[0].Value != "2,100" || m[0].Word != "2 times the usual" || len(m[0].Bars) != 30 || !m[0].Bars[29].Current || m[0].Usual == "" {
		t.Fatalf("meters: %+v", m)
	}
	if m[4].Name != "Peak CPU" || !m[4].Bars[0].Empty || m[4].Bars[29].Empty {
		t.Fatalf("days without CPU are gaps: %+v", m[4].Bars)
	}
	if m[0].Bars[29].Link != "/dashboard/summary" || m[0].Bars[28].Link != "/dashboard/summary?date=2026-12-30" {
		t.Fatalf("links: %q %q", m[0].Bars[29].Link, m[0].Bars[28].Link)
	}
	title, text := summaryHeadline("2026-12-31", m)
	if title != "Not a usual Thursday" || !strings.HasPrefix(text, "80 times the usual server errors and 2 times the usual requests. Everything else was as usual.") {
		t.Fatalf("headline: %q %q", title, text)
	}
	calm := summaryMeters("2026-12-20", "2026-12-31", history["2026-12-20"], history, [6]string{})
	if title, _ := summaryHeadline("2026-12-20", calm); title != "A usual Sunday" || !calm[0].Bars[18].Current || !calm[0].Bars[19].After {
		t.Fatalf("a calm day in the middle: %q %+v", title, calm[0].Bars[18])
	}
	// older than the chart
	old := summaryMeters("2026-11-20", "2026-12-31", summaryNumbers{5, 1, 0, 0, 1, -1}, history, [6]string{})
	if !old[0].Bars[0].Current || old[0].Bars[0].Value != "5" {
		t.Fatalf("an older day starts the chart: %+v", old[0].Bars[0])
	}
	few := summaryMeters("2026-12-31", "2026-12-31", busy, map[string]summaryNumbers{"2026-12-31": busy}, [6]string{"1.2 GB sent"})
	title, text = summaryHeadline("2026-12-31", few)
	if title != "Thursday in numbers" || !strings.Contains(text, "first saved day") || few[0].Usual != "" || few[0].Word != "1.2 GB sent" {
		t.Fatalf("one saved day: %q %q %+v", title, text, few[0])
	}
}

func TestSummaryJobsGroupByCause(t *testing.T) {
	plugin := "They're in the plugin Example Forms. Updating that plugin usually fixes them."
	s := &serverSummary{Attention: []summaryFinding{
		{Username: "alice", Title: "ImunifyAV found 2 malicious files", Detail: "/var/www/html/a.php"},
		{Username: "alice", Title: "Malware was found on your account"},
		{Username: "alice", Title: "1 known security hole", Detail: plugin, Domain: "a.example.com"},
		{Username: "bob", Title: "2 known security holes", Detail: plugin, Domain: "b.example.com"},
		{Username: "bob", Title: "5 known security holes", Detail: "They're in WordPress 6.1.2. Updating WordPress core to the latest version fixes them.", Domain: "c.example.com"},
		{Username: "carol", Title: "Visitors saw an error page on shop.example.com (1,112 times)", Detail: "The server returned 502 Bad Gateway instead of the page.", Domain: "shop.example.com"},
		{Username: "carol", Title: `Your scheduled task "wp-cron" failed every time it ran (24 times)`, Detail: "Last error: not found."},
		{Username: "carol", Title: "Your disk is 96% full", Detail: "You're using 9.6 GB of 10.0 GB."},
		{Username: "bob", Title: "The security certificate for b.example.com expires in 3 days", Domain: "b.example.com"},
	}}
	days := []summaryServerDay{{Name: "s1.example.com", Day: &summaryDay{
		Health: &summaryHealth{Disk: 91},
		Backup: &summaryBackup{Ran: true, Finished: true, Accounts: 3, Done: 2, Tone: "bad", Failed: []summaryBackupAccount{{Username: "dave", Error: "no space left"}}},
		Problems: []summaryProblem{
			{Title: "Running out of Disk Space!", Severity: "critical", First: "16:40", Count: 2},
			{Title: "Backup failed", Severity: "critical"},
			{Title: "High CPU Usage!", Severity: "warning", Resolved: true},
			{Title: "Admin ana accessed from new IPs", Severity: "warning", Count: 2, IPs: []string{"203.0.113.1", "203.0.113.2"}},
		}, MoreProblems: 4}}}
	now := time.Date(2026, 12, 25, 8, 0, 0, 0, time.Local)
	jobs, more := summaryJobs(s, days, newSummaryLinks(1, false, "2026-12-24", days, now))
	var got []string
	for _, j := range jobs {
		got = append(got, j.Tone+" "+j.Title+" > "+j.Link)
	}
	want := []string{
		"bad Malware in alice > /security/imunify/alice",
		"bad Disk is 91% full > /server/resource-usage",
		"bad shop.example.com showed error pages > /domains/log/shop.example.com?day=previous&status=5",
		"bad Backup of dave failed > /backups/user#runs",
		"bad Disk of carol is 96% full > /users/carol",
		"warn Certificate of b.example.com expires in 3 days > /domains/ssl/b.example.com",
		"warn Security holes in Example Forms > /websites",
		"warn c.example.com has 5 security holes > /websites?q=c.example.com",
		"warn A scheduled task of carol keeps failing > /users/carol",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("got\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if more != 5 {
		t.Errorf("one alert that ended and four that were cut: %d", more)
	}
	if n := summaryJobCount(s, days); n != len(want) {
		t.Errorf("the menu counts %d", n)
	}
	if f := adminLogins(days[0].Day.Problems, newSummaryLinks(1, false, "", days, now), ""); f == nil || f.Value != "From 2 new addresses" || f.Link != "/administrators/activity/ana" {
		t.Errorf("logins: %+v", f)
	}
	// a reseller only gets pages they can open
	reseller, _ := summaryJobs(s, nil, newSummaryLinks(1, true, "2026-12-24", nil, now))
	for _, j := range reseller {
		if strings.HasPrefix(j.Link, "/domains") || strings.HasPrefix(j.Link, "/server") || j.Link == "" {
			t.Errorf("reseller link of %q: %q", j.Title, j.Link)
		}
	}
}

func TestAccountTitle(t *testing.T) {
	for title, want := range map[string]string{
		"Your disk is 96% full":                          "Disk of alice is 96% full",
		"You're close to your file limit (96%)":          "alice is close to the file limit (96%)",
		"MariaDB logged 2 errors":                        "MariaDB of alice logged 2 errors",
		"Visitors saw error pages on 6 websites":         "Visitors saw error pages on 6 websites of alice",
		"Snuffleupagus blocked 2 dangerous PHP calls":    "Snuffleupagus blocked 2 dangerous PHP calls on alice",
		"3 database queries took longer than 10 seconds": "3 database queries took longer than 10 seconds",
	} {
		if got := accountTitle(title, "alice"); got != want {
			t.Errorf("%q: got %q", title, got)
		}
	}
}

func TestSummaryJobsManyAccounts(t *testing.T) {
	var list []summaryFinding
	for i := 0; i < 6; i++ {
		u := fmt.Sprintf("user%d", i)
		list = append(list, summaryFinding{Username: u, Title: fmt.Sprintf(`Your scheduled task "job%d" failed every time it ran (%d times)`, i, i+2)},
			summaryFinding{Username: u, Title: fmt.Sprintf("MariaDB logged %d errors", i+2)},
			summaryFinding{Username: u, Title: fmt.Sprintf("%d known security holes", i+2), Detail: fmt.Sprintf("They're in Plugin %d. An update usually fixes them.", i), Domain: u + ".example.com"})
	}
	jobs, _ := summaryJobs(&serverSummary{Attention: list}, nil, newSummaryLinks(1, false, "", nil, time.Now()))
	var got []string
	for _, j := range jobs {
		got = append(got, j.Title)
	}
	if strings.Join(got, "|") != "6 websites have security holes|6 scheduled tasks keep failing|MariaDB logged errors on 6 accounts" {
		t.Errorf("got %q", got)
	}
}

func TestStoredSummaryNumbersAndMenuMark(t *testing.T) {
	orig, origCM := DailySummaryDir, ClusterManager
	t.Cleanup(func() { DailySummaryDir, ClusterManager = orig, origCM })
	DailySummaryDir, ClusterManager = t.TempDir(), nil
	os.WriteFile(storedSummaryPath("2026-12-23"), []byte(`{"date":"2026-12-23","summary":{"Date":"2026-12-23","Requests":"5,375","Visitors":"12","Errors":"0","Blocked":"3"},"days":[{"Name":"a","Day":{"Health":{"PeakCPU":40},"Mail":{"Delivered":7}}},{"Name":"b","Day":{"Health":{"PeakCPU":80},"Mail":{"Delivered":5}}}]}`), 0o640)
	os.WriteFile(storedSummaryPath("2026-12-24"), []byte(`broken`), 0o640)
	got := storedSummaryNumbers([]string{"2026-10-01", "2026-12-23", "2026-12-24"}, "2026-12-24")
	if len(got) != 2 || got["2026-12-23"] != (summaryNumbers{5375, 12, 0, 3, 80, 12}) || got["2026-12-24"] != noSummaryNumbers {
		t.Fatalf("numbers: %+v", got)
	}
	if j := newestStoredJobs(); j.count != 0 {
		t.Errorf("a broken file has nothing: %+v", j)
	}
	os.WriteFile(storedSummaryPath("2026-12-25"), []byte(`{"date":"2026-12-25","summary":{"Date":"2026-12-25"},"days":[{"Name":"a","Day":{"Problems":[{"Title":"caddy is down","Severity":"critical"}]}}]}`), 0o640)
	if j := newestStoredJobs(); j.count != 1 || j.date != "2026-12-25" {
		t.Errorf("mark: %+v", j)
	}
}

func TestSummaryPageFewDaysAndReseller(t *testing.T) {
	data := dashboardPageData{Summary: &serverSummary{Date: "2026-12-24", DayLabel: "Thursday, 24 December", Accounts: 1, Requests: "10", Visitors: "2", Errors: "0", Blocked: "0", Sent: "1.0 MB",
		Sites: []summarySite{{Name: "example.com", Username: "alice", Requests: "10"}}}}
	data.IsReseller = true
	data.loadSummaryView("2026-12-24", []string{"2026-12-24"}, 2, true, "res-view-test", nil)
	out, err := webtemplates.RenderToString("dashboard_summary.html", data)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"All quiet", "Thursday in numbers", "The usual range comes after a week", "1.0 MB sent", "example.com", `href="/users/alice"`} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	for _, no := range []string{"Peak CPU", "Mail delivered", "to fix", "/domains/log", "The rest of the day"} {
		if strings.Contains(out, no) {
			t.Errorf("should not have %q", no)
		}
	}
}
