package handlers

import (
	"strings"
	"time"

	"github.com/robfig/cron/v3"
)

type cronWarning struct {
	Command, Schedule, Problem string
}

// isUserCronsJob is the line that starts the cron jobs of all users
func isUserCronsJob(command string) bool {
	f := strings.Fields(command)
	return len(f) > 1 && f[0] == "opencli" && f[1] == "docker-crons"
}

// cronWarnings flags jobs whose schedule is invalid or can never fire, docker-backup on its "Disabled" schedule is the intended default
func cronWarnings(jobs []CronJob, now time.Time) []cronWarning {
	var out []cronWarning
	for _, j := range jobs {
		if strings.HasPrefix(j.Command, "opencli docker-backup") && j.Schedule == backupScheduleChoices["disabled"] {
			continue
		}
		sched, err := cron.ParseStandard(j.Schedule)
		switch {
		case err != nil:
			out = append(out, cronWarning{j.Command, j.Schedule, "invalid schedule"})
		case sched.Next(now).IsZero():
			out = append(out, cronWarning{j.Command, j.Schedule, "never runs, so it's effectively disabled"})
		}
		if isUserCronsJob(j.Command) && j.Schedule != "* * * * *" {
			out = append(out, cronWarning{j.Command, j.Schedule, "has to run every minute (* * * * *), cron jobs of users are skipped in all other minutes"})
		}
	}
	return out
}
