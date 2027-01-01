package handlers

import (
	"os"
	"strings"
	"testing"
	"time"
)

const userCronsLine = "* * * * * root /usr/local/bin/opencli docker-crons >> /var/log/openpanel/admin/cron.log 2>&1"

func TestUserCronsWarning(t *testing.T) {
	job, ok := splitCronLine(userCronsLine)
	if !ok || !isUserCronsJob(job.Command) || isUserCronsJob("opencli docker-collect_stats --all") {
		t.Fatalf("line not recognized: %+v", job)
	}
	if got := cronWarnings([]CronJob{job}, time.Now()); len(got) != 0 {
		t.Errorf("warned about the right schedule: %+v", got)
	}
	job.Schedule = "*/5 * * * *"
	if got := cronWarnings([]CronJob{job}, time.Now()); len(got) != 1 || !strings.Contains(got[0].Problem, "every minute") {
		t.Errorf("no warning: %+v", got)
	}
}

func TestBulkLeavesUserCronsOn(t *testing.T) {
	job, _ := splitCronLine(userCronsLine)
	job.LineNumber = 7
	route := cronsBulkRoute(func() []CronJob { return []CronJob{job} })
	for _, action := range []string{"disable", "schedule"} {
		if call, _ := route(action, "0 3 * * *", "7"); call != nil {
			t.Errorf("%s went through", action)
		}
	}
	if call, _ := route("log_on", "", "7"); call == nil {
		t.Error("logging can't be changed")
	}
}

// Save on the page rewrites every line, this one has a redirect and no &&
func TestUserCronsSurvivesSave(t *testing.T) {
	path := withScratchCronFile(t, userCronsLine+"\n")
	for range 2 {
		if err := addOrUpdateCron(1, "* * * * *", false); err != nil {
			t.Fatal(err)
		}
	}
	raw, _ := os.ReadFile(path)
	if want := userCronsLine + " #&& echo cron executed >> /var/log/openpanel-cron.log\n"; string(raw) != want {
		t.Errorf("got %q", raw)
	}
}
