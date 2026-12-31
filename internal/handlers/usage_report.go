// The monthly usage report adds up the daily summaries OpenPanel saves for every account, nothing extra is collected.

package handlers

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"openadmin/internal/auth"
	"openadmin/internal/paneldb"
	"openadmin/internal/webtemplates"
)

// accountUsageDay is what the report needs from one saved day
type accountUsageDay struct {
	Traffic  int64
	Requests int
	Disk     int64
	Sites    []string
}

var accountUsageCache fileCache[*accountUsageDay]

// loadUsageDay is nil when that day wasn't saved
func loadUsageDay(username, date string) *accountUsageDay {
	d, _ := accountUsageCache.get(filepath.Join(userSummariesDir, username, "summaries", date+".json"), parseUsageDay)
	return d
}

func parseUsageDay(path string) *accountUsageDay {
	var s struct {
		DiskUsed int64 `json:"disk_used"`
		Websites []struct {
			Name     string `json:"name"`
			Requests int    `json:"requests"`
			Bytes    int64  `json:"bytes"`
		} `json:"websites"`
		Usage []struct {
			Title string `json:"title"`
			Used  string `json:"used"`
		} `json:"usage"`
	}
	raw, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &s) != nil {
		return nil
	}
	d := &accountUsageDay{Disk: s.DiskUsed}
	for _, w := range s.Websites {
		d.Traffic += w.Bytes
		d.Requests += w.Requests
		d.Sites = append(d.Sites, w.Name)
	}
	// days saved before disk_used have only the text of the usage bar
	for _, u := range s.Usage {
		if d.Disk == 0 && u.Title == "Disk space" {
			d.Disk = parseHumanSize(u.Used)
		}
	}
	return d
}

func parseHumanSize(s string) int64 {
	num, unit, _ := strings.Cut(strings.TrimSpace(s), " ")
	n, err := strconv.ParseFloat(num, 64)
	if err != nil {
		return 0
	}
	return int64(n * map[string]float64{"B": 1, "KB": 1 << 10, "MB": 1 << 20, "GB": 1 << 30, "TB": 1 << 40}[unit])
}

type usageReportRow struct {
	Account, Owner string
	// -1 when it isn't known
	Disk     int64
	Traffic  int64
	Requests int
	Websites int
	Days     int
}

func (r usageReportRow) DiskLabel() string {
	if r.Disk < 0 {
		return "-"
	}
	return humanSize(r.Disk)
}
func (r usageReportRow) TrafficLabel() string  { return humanSize(r.Traffic) }
func (r usageReportRow) RequestsLabel() string { return commaNum(r.Requests) }

var usageMonthRe = regexp.MustCompile(`^\d{4}-(0[1-9]|1[0-2])$`)

// monthlyUsage is one row per account for a month like 2026-12, diskNow is the current usage in bytes for the month still running
func monthlyUsage(accounts []usageReportRow, month string, diskNow map[string]int64) (rows []usageReportRow, total usageReportRow) {
	first, err := time.Parse("2006-01", month)
	if err != nil {
		return nil, total
	}
	for _, row := range accounts {
		row.Disk = -1
		sites := map[string]bool{}
		for day := first; day.Month() == first.Month(); day = day.AddDate(0, 0, 1) {
			d := loadUsageDay(row.Account, day.Format("2006-01-02"))
			if d == nil {
				continue
			}
			row.Days++
			row.Traffic += d.Traffic
			row.Requests += d.Requests
			if d.Disk > 0 {
				row.Disk = d.Disk
			}
			for _, s := range d.Sites {
				sites[s] = true
			}
		}
		if now, ok := diskNow[row.Account]; ok {
			row.Disk = now
		}
		row.Websites = len(sites)
		rows = append(rows, row)
		total.Disk += max(row.Disk, 0)
		total.Traffic += row.Traffic
		total.Requests += row.Requests
		total.Websites += row.Websites
	}
	return rows, total
}

// csvCell keeps a spreadsheet from running a name as a formula
func csvCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

func writeUsageCSV(w http.ResponseWriter, month string, rows []usageReportRow, withOwner bool) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="usage-`+month+`.csv"`)
	out := csv.NewWriter(w)
	head := []string{"month", "account", "disk_bytes", "traffic_bytes", "requests", "websites", "days_with_data"}
	if withOwner {
		head = slices.Insert(head, 2, "owner")
	}
	_ = out.Write(head)
	for _, r := range rows {
		disk := ""
		if r.Disk >= 0 {
			disk = strconv.FormatInt(r.Disk, 10)
		}
		rec := []string{month, csvCell(r.Account), disk, strconv.FormatInt(r.Traffic, 10), strconv.Itoa(r.Requests), strconv.Itoa(r.Websites), strconv.Itoa(r.Days)}
		if withOwner {
			rec = slices.Insert(rec, 2, csvCell(r.Owner))
		}
		_ = out.Write(rec)
	}
	out.Flush()
}

type usageReportPage struct {
	webtemplates.Chrome
	Month          string
	Months         []usageMonth
	Rows           []usageReportRow
	Total          usageReportRow
	MonthDays      int
	Current        bool
	SummaryEnabled bool
	OldestDay      string
	Failed         bool
	Flashes        []auth.Flash
}

type usageMonth struct{ Value, Label string }

// usageMonths are the months with saved days, newest first, the current one is always there
func usageMonths(dates []string, now time.Time) []usageMonth {
	keys := []string{now.Format("2006-01")}
	for _, d := range dates {
		if len(d) >= 7 && !slices.Contains(keys, d[:7]) {
			keys = append(keys, d[:7])
		}
	}
	slices.Sort(keys)
	slices.Reverse(keys)
	out := make([]usageMonth, 0, len(keys))
	for _, k := range keys {
		if t, err := time.Parse("2006-01", k); err == nil {
			out = append(out, usageMonth{k, t.Format("January 2006")})
		}
	}
	return out
}

// ServeUsageReport handles GET /reports/usage, ?month=2026-12 and ?output=csv
func (u *Users) ServeUsageReport(w http.ResponseWriter, r *http.Request) {
	reseller := u.resellerScope(r)
	users, err := paneldb.GetAllUsers(u.MySQL, reseller)
	now := time.Now()
	month := r.URL.Query().Get("month")
	if !usageMonthRe.MatchString(month) {
		month = now.Format("2006-01")
	}
	current := month == now.Format("2006-01")

	var accounts []usageReportRow
	var names []string
	diskNow := map[string]int64{}
	report := readDiskUsageAll()
	for _, row := range users {
		name, _ := row["username"].(string)
		name = stripSuspendedPrefix(name)
		owner, _ := row["owner"].(string)
		accounts = append(accounts, usageReportRow{Account: name, Owner: owner})
		names = append(names, name)
		context, _ := row["server"].(string)
		if context == "" {
			context = name
		}
		if d, ok := report[context]; ok && current {
			diskNow[name] = int64(toFloat(d.DiskUsed)) * 1024
		}
	}
	slices.SortFunc(accounts, func(a, b usageReportRow) int { return strings.Compare(a.Account, b.Account) })
	rows, total := monthlyUsage(accounts, month, diskNow)

	if r.URL.Query().Get("output") == "csv" {
		if err != nil {
			http.Error(w, "The accounts could not be read, try again.", http.StatusInternalServerError)
			return
		}
		writeUsageCSV(w, month, rows, reseller == "")
		return
	}

	first, _ := time.Parse("2006-01", month)
	dates := summaryDates(names)
	oldest := ""
	if len(dates) > 0 {
		oldest = slices.Min(dates)
	}
	_ = webtemplates.Render(w, "usage_report.html", usageReportPage{
		Chrome: buildChrome(r, "Usage report"), Month: month, Months: usageMonths(dates, now), Rows: rows, Total: total,
		MonthDays: first.AddDate(0, 1, -1).Day(), Current: current, SummaryEnabled: summaryEnabled(), OldestDay: oldest,
		Failed: err != nil, Flashes: auth.PopFlashes(w, r, u.Sessions),
	})
}
