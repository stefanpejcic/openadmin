package handlers

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"openadmin/internal/webtemplates"
)

// notifUsage is the circle of a RAM, CPU or disk notification
type notifUsage struct {
	Name, Note, Color string
	Percent           int
	More              string // what the message says besides the usage
}

var (
	usageThreshold = regexp.MustCompile(`threshold (\d{1,3})%`)
	usageSentence  = regexp.MustCompile(`^(RAM|CPU|Disk) usage is \d+%( \([^)]*\))?\.\s*`)
)

func newNotifUsage(d *NotificationDetails, message string) *notifUsage {
	u := &notifUsage{
		Name:    map[string]string{"ram": "RAM", "cpu": "CPU", "disk": "Disk"}[d.Kind],
		Percent: max(0, min(100, int(d.Percent+0.5))),
		Color:   "stroke-gray-900 dark:stroke-gray-50",
		More:    strings.TrimSpace(usageSentence.ReplaceAllString(message, "")),
	}
	var note []string
	if d.TotalMB > 0 {
		gb := func(mb int) string { return strings.TrimSuffix(fmt.Sprintf("%.1f", float64(mb)/1024), ".0") }
		note = append(note, gb(d.UsedMB)+" of "+gb(d.TotalMB)+" GB")
	}
	if disks := d.Disks(); len(disks) > 0 && disks[0].Percent == u.Percent {
		note = append(note, disks[0].Used+" of "+disks[0].Size)
	}
	limit := 70
	if m := usageThreshold.FindStringSubmatch(message); m != nil {
		limit, _ = strconv.Atoi(m[1])
		note = append(note, "alert at "+m[1]+"%")
	}
	u.Note = strings.Join(note, " · ")
	if u.Note != "" {
		u.Note = strings.ToUpper(u.Note[:1]) + u.Note[1:]
	}
	if u.Percent >= webtemplates.UseBad {
		u.Color = "stroke-red-500"
	} else if u.Percent >= limit {
		u.Color = "stroke-yellow-500"
	}
	return u
}

type usageDisk struct {
	Device, Mount, Size, Used string
	Percent                   int
}

// Disks are the real disks from the df output, without the overlay every container has
func (d *NotificationDetails) Disks() []usageDisk {
	var out []usageDisk
	seen := map[string]bool{}
	for _, line := range strings.Split(d.Partitions, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || !strings.HasPrefix(f[0], "/") && !strings.Contains(f[0], ":") || seen[f[0]] {
			continue
		}
		pct, err := strconv.Atoi(strings.TrimSuffix(f[4], "%"))
		if err != nil {
			continue
		}
		seen[f[0]] = true
		out = append(out, usageDisk{Device: f[0], Size: f[1], Used: f[2], Percent: pct, Mount: strings.Join(f[5:], " ")})
	}
	return out
}
