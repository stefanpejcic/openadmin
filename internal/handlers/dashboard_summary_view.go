package handlers

import (
	"cmp"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
)

// summaryView is what the page shows under its header
type summaryView struct {
	Title, Text string
	Meters      []summaryMeter
	Jobs        []summaryJob
	// alerts that ended by themselves or are only news, they aren't in Jobs
	OtherAlerts     int
	OtherAlertsLink string
	Servers         []summaryServerRow
	Facts           []summaryFact
	Sites           []summarySiteRow
}

// Bad is the header's color, one broken thing is enough
func (v *summaryView) Bad() bool { return len(v.Jobs) > 0 && v.Jobs[0].Tone == "bad" }

// JobsTitle is the heading over the list
func (v *summaryView) JobsTitle() string {
	words := []string{"", "One thing", "Two things", "Three things", "Four things", "Five things", "Six things", "Seven things", "Eight things", "Nine things"}
	if n := len(v.Jobs); n < len(words) {
		return words[n] + " to fix"
	}
	return fmt.Sprintf("%d things to fix", len(v.Jobs))
}

// summaryFact is a short answer about the rest of the day, linked to where there is more
type summaryFact struct {
	Name, Value, Text, Link, Tone string
}

// summaryServerRow is one server of a cluster
type summaryServerRow struct {
	Name, Color, Link string
	Facts             []summaryFact
}

// summarySiteRow is one of the busiest websites with its 24 hours
type summarySiteRow struct {
	Name, Link, Username, UserLink, Server, Color string
	Requests, Errors, ErrorsLink                  string
	ManyErrors                                    bool
	Hours                                         []summaryHour
}

type summaryHour struct {
	// of the busiest hour, and how much of that bar is errors, in percent
	Height, Bad float64
	Tip         string
}

// buildSummaryView works the page out from one saved day and the numbers of the others
func buildSummaryView(date, last string, s *serverSummary, days []summaryServerDay, slowest []summarySpeed, traffic *summaryTrafficView, history map[string]summaryNumbers, l *summaryLinks) *summaryView {
	now := summaryNumbersOf(s, days)
	v := &summaryView{Meters: summaryMeters(date, last, now, history, earlyWords(s, days))}
	v.Title, v.Text = summaryHeadline(date, v.Meters)
	for i := range v.Meters {
		v.Meters[i].Note = meterNote(v.Meters[i].index, s, days, traffic)
	}
	v.Jobs, v.OtherAlerts = summaryJobs(s, days, l)
	v.OtherAlertsLink = l.to("", "/notifications")
	if len(days) > 1 {
		for _, sd := range days {
			v.Servers = append(v.Servers, summaryServerRow{Name: sd.Name, Color: sd.Color, Link: l.to(sd.Name, "/server/resource-usage"), Facts: serverFacts(sd, l)})
		}
	} else if len(days) == 1 {
		v.Facts = serverFacts(days[0], l)
	}
	v.Facts = append(v.Facts, accountFacts(s, days, slowest, l)...)
	v.Sites = siteRows(s, days, l)
	return v
}

// earlyWords stand next to the numbers until there is a usual to compare them with
func earlyWords(s *serverSummary, days []summaryServerDay) (w [6]string) {
	if s != nil {
		w[numRequests] = s.Sent + " sent"
		w[numVisitors] = "On " + countWord(s.Accounts, "account", "accounts")
		w[numBlocked] = "By the web firewall"
		w[numErrors] = "Error 500 and up"
	}
	w[numCPU], w[numMail] = "At the busiest moment", "To other servers"
	for _, sd := range days {
		if h := sd.Day.Health; h != nil && len(days) == 1 && h.PeakCPUAt != "" {
			w[numCPU] = "At " + h.PeakCPUAt
		}
	}
	return w
}

// meterNote is the line under a number's chart, the details of that day
func meterNote(kind int, s *serverSummary, days []summaryServerDay, traffic *summaryTrafficView) string {
	var parts []string
	switch kind {
	case numRequests:
		if traffic != nil {
			parts = append(parts, "Busiest at "+traffic.PeakHour+" with "+traffic.PeakCount+" in an hour")
		}
		if s != nil {
			parts = append(parts, s.Sent+" sent to visitors")
		}
	case numVisitors:
		if s != nil && s.Accounts > 0 {
			parts = append(parts, "On the websites of "+countWord(s.Accounts, "account", "accounts"))
		}
	case numErrors:
		if sites := failingSites(days); len(sites) > 0 {
			parts = append(parts, fmt.Sprintf("Most on %s, %s of its %s requests", sites[0].Domain, commaNum(sites[0].Errors), commaNum(sites[0].Requests)))
		}
	case numBlocked:
		w := combinedWAF(days)
		if w == nil {
			break
		}
		if len(w.Rules) > 0 {
			parts = append(parts, "Most often for "+w.Rules[0].Msg)
		}
		if len(w.Domains) > 0 {
			parts = append(parts, "most on "+w.Domains[0].Name)
		}
		if len(w.IPs) > 0 {
			parts = append(parts, "most from "+w.IPs[0].IP)
		}
	case numCPU:
		var top *summaryHealth
		name := ""
		for _, sd := range days {
			if h := sd.Day.Health; h != nil && (top == nil || h.PeakCPU > top.PeakCPU) {
				top, name = h, sd.Name
			}
		}
		if top == nil {
			break
		}
		at := "At " + top.PeakCPUAt
		if len(days) > 1 {
			at += " on " + name
		}
		parts = append(parts, at)
		if top.PeakLoad != "" && top.PeakLoad != "-" {
			parts = append(parts, fmt.Sprintf("the highest load was %s on %s at %s", top.PeakLoad, countWord(top.Cores, "core", "cores"), top.PeakLoadAt))
		}
	case numMail:
		var m summaryMail
		for _, sd := range days {
			if d := sd.Day.Mail; d != nil {
				m.Received, m.Deferred = m.Received+d.Received, m.Deferred+d.Deferred
			}
		}
		if m.Received > 0 {
			parts = append(parts, commaNum(m.Received)+" received")
		}
		if m.Deferred > 0 {
			parts = append(parts, countWord(m.Deferred, "delivery", "deliveries")+" tried again later")
		}
	}
	text := strings.Join(parts, ", ")
	if text == "" {
		return ""
	}
	return strings.ToUpper(text[:1]) + text[1:] + "."
}

func failingSites(days []summaryServerDay) []summaryTrafficSite {
	var all []summaryTrafficSite
	for _, sd := range days {
		if sd.Day.Traffic != nil {
			all = append(all, sd.Day.Traffic.Sites...)
		}
	}
	return topTrafficSites(all, 1, func(s summaryTrafficSite) int { return s.Errors })
}

// serverFacts is memory, disk, backup, mail and blocklists of one server
func serverFacts(sd summaryServerDay, l *summaryLinks) []summaryFact {
	d := sd.Day
	server := sd.Name
	if l.local[server] {
		server = ""
	}
	var out []summaryFact
	if h := d.Health; h != nil {
		usage := l.to(server, "/server/resource-usage")
		out = append(out, summaryFact{Name: "Memory", Value: fmt.Sprintf("%d%% at most", h.PeakRAM), Text: "At " + h.PeakRAMAt, Link: usage, Tone: toneOver(h.PeakRAM, 90, 97)})
		disk := summaryFact{Name: "Disk", Value: fmt.Sprintf("%d%% full", h.Disk), Text: fmt.Sprintf("All %d server checks passed", h.Runs), Link: usage, Tone: toneOver(h.Disk, 85, 95)}
		if h.FailedRuns > 0 {
			disk.Text = fmt.Sprintf("%d of %d server checks passed", h.Runs-h.FailedRuns, h.Runs)
		}
		out = append(out, disk)
	}
	if b := d.Backup; b != nil {
		f := summaryFact{Name: "Backups", Value: fmt.Sprintf("%d of %d saved", b.Done, b.Accounts), Text: strings.Trim(b.Duration+", "+b.Size, ", "), Link: l.to(server, "/backups/user#runs")}
		if b.Tone == "bad" || b.Tone == "warn" {
			f.Tone = b.Tone
		}
		if !b.Ran {
			f.Value, f.Text = "Didn't run", "It was scheduled for that day"
		}
		out = append(out, f)
	}
	if m := d.Mail; m != nil {
		f := summaryFact{Name: "Bounced mail", Value: countWord(m.Bounced, "message", "messages"), Text: commaNum(m.Rejected) + " more were rejected", Link: sd.MailLink}
		if m.Bounced == 0 {
			f.Value = "None"
		}
		if m.Rejected == 0 {
			f.Text = "And none rejected"
		}
		if m.BouncePct >= 10 && m.Bounced >= 20 {
			f.Tone = "warn"
			f.Text = fmt.Sprintf("%d%% of the sent mail", m.BouncePct)
		}
		out = append(out, f)
	}
	if r := d.RBL; r != nil && r.Answered() > 0 {
		f := summaryFact{Name: "Mail blocklists", Value: fmt.Sprintf("On none of %d", r.Answered()), Text: "Checked for " + r.IP, Link: l.to(server, "/emails/deliverability")}
		if len(r.Listed) > 0 {
			f.Value, f.Tone = fmt.Sprintf("On %d of %d", len(r.Listed), r.Answered()), "bad"
		}
		out = append(out, f)
	}
	if u := d.Usage; u != nil || d.PanelErrors != nil {
		f := summaryFact{Name: "OpenPanel", Value: "Nobody logged in", Text: "No failed pages", Link: l.to(server, "/reports/usage")}
		if u != nil && u.Active > 0 {
			f.Value = countWord(u.Active, "active user", "active users")
			if len(u.Features) > 0 {
				f.Text = "Most in " + u.Features[0].Title
			}
		}
		if e := d.PanelErrors; e != nil {
			f.Text, f.Link, f.Tone = e.failedText(), e.Link, "warn"
			if u == nil {
				f.Value = countWord(e.Accounts, "user", "users")
			}
		}
		out = append(out, f)
	}
	if f := adminLogins(d.Problems, l, server); f != nil {
		out = append(out, *f)
	}
	return out
}

func (e summaryPanelErrors) failedText() string {
	return countWord(e.Total, "request", "requests") + " failed"
}

func toneOver(v, warn, bad int) string {
	switch {
	case v >= bad:
		return "bad"
	case v >= warn:
		return "warn"
	}
	return ""
}

// adminLogins is how many new addresses admins logged in from, nil when there were none
func adminLogins(problems []summaryProblem, l *summaryLinks, server string) *summaryFact {
	ips := map[string]bool{}
	var admins []string
	for _, p := range problems {
		who, rest, ok := strings.Cut(p.Title, newAdminIPTitle)
		if !ok {
			continue
		}
		if _, ip, ok := strings.Cut(rest, ": "); ok {
			ips[ip] = true
		}
		for _, ip := range p.IPs {
			ips[ip] = true
		}
		who = strings.TrimPrefix(strings.TrimPrefix(who, "Admins "), "Admin ")
		for _, name := range strings.FieldsFunc(strings.ReplaceAll(who, " and ", ","), func(r rune) bool { return r == ',' }) {
			if name = strings.TrimSpace(name); !slices.Contains(admins, name) {
				admins = append(admins, name)
			}
		}
	}
	if len(ips) == 0 || len(admins) == 0 {
		return nil
	}
	path := "/notifications"
	if len(admins) == 1 {
		path = "/administrators/activity/" + url.PathEscape(admins[0])
	}
	return &summaryFact{Name: "New admin logins", Value: "From " + countWord(len(ips), "new address", "new addresses"), Text: "By " + joinFirst(admins, 2), Link: l.to(server, path)}
}

// accountFacts are about accounts and websites of all servers together
func accountFacts(s *serverSummary, days []summaryServerDay, slowest []summarySpeed, l *summaryLinks) []summaryFact {
	var out []summaryFact
	if s != nil && len(s.Databases) > 0 {
		d := s.Databases[0]
		f := summaryFact{Name: "Busiest database", Value: d.Queries + " queries", Text: d.Engine + " of " + stripSuspendedPrefix(d.Username), Link: l.user(d.Server, d.Username)}
		if d.Queries == "" || d.Queries == "0" {
			f.Name, f.Value = "Largest database", d.Size
		}
		out = append(out, f)
	}
	if len(slowest) > 0 {
		p := slowest[0]
		out = append(out, summaryFact{Name: "Slowest website", Value: fmt.Sprintf("%d of 100", p.Mobile), Text: p.Name + " on a phone", Link: l.to(p.Server, "/websites?q="+url.QueryEscape(p.Name)), Tone: map[bool]string{true: "warn"}[p.Mobile < 50]})
	}
	if s != nil && s.LookCount > 0 {
		out = append(out, summaryFact{Name: "Worth a look", Value: countWord(s.LookCount, "small thing", "small things"), Text: "On " + countWord(s.LookAccounts, "account", "accounts") + ", users see them", Link: l.to("", "/users")})
	}
	return out
}

func siteRows(s *serverSummary, days []summaryServerDay, l *summaryLinks) []summarySiteRow {
	if s == nil {
		return nil
	}
	type key struct{ server, domain string }
	traffic := map[key]summaryTrafficSite{}
	for _, sd := range days {
		if sd.Day.Traffic == nil {
			continue
		}
		for _, t := range sd.Day.Traffic.Sites {
			traffic[key{cmp.Or(t.Server, sd.Name), t.Domain}] = t
		}
	}
	var out []summarySiteRow
	for _, site := range s.Sites {
		domain, _, _ := strings.Cut(site.Name, "/")
		r := summarySiteRow{Name: site.Name, Username: stripSuspendedPrefix(site.Username), UserLink: l.user(site.Server, site.Username), Link: l.accessLog(site.Server, site.Name, ""),
			Server: site.Server, Color: l.colors[site.Server], Requests: site.Requests}
		server := site.Server
		if server == "" && len(days) > 0 {
			server = days[0].Name
		}
		// a website in a folder shares the domain's counts
		if t, ok := traffic[key{server, domain}]; ok && domain == site.Name {
			r.Errors = "No errors"
			if t.Errors > 0 {
				r.Errors, r.ErrorsLink = countWord(t.Errors, "error", "errors"), l.accessLog(site.Server, domain, "5")
				r.ManyErrors = t.Errors >= 10 && t.Errors*100 >= t.Requests
			}
			r.Hours = summaryHours(t.Hours)
		}
		out = append(out, r)
	}
	return out
}

func summaryHours(hours [][2]int) []summaryHour {
	top := 1
	for _, h := range hours {
		top = max(top, h[0])
	}
	out := make([]summaryHour, 0, len(hours))
	for i, h := range hours {
		b := summaryHour{Tip: fmt.Sprintf("%02d:00 to %02d:00|%s", i, (i+1)%24, countWord(h[0], "request", "requests"))}
		if h[0] > 0 {
			b.Height = max(3, round1(float64(h[0])*100/float64(top)))
		}
		if h[1] > 0 && h[0] > 0 {
			b.Tip += "|" + countWord(h[1], "server error", "server errors")
			b.Bad = min(100, max(8, round1(float64(h[1])*100/float64(h[0]))))
		}
		out = append(out, b)
	}
	return out
}

type storedJobs struct {
	date  string
	count int
}

var storedJobsCache fileCache[storedJobs]

// newestStoredJobs is the newest saved day and how many things it lists, every page asks for the mark in the menu so it's kept until the file changes
func newestStoredJobs() storedJobs {
	dates := storedDailySummaryDates()
	if len(dates) == 0 {
		return storedJobs{}
	}
	day := dates[len(dates)-1]
	j, _ := storedJobsCache.get(storedSummaryPath(day), func(string) storedJobs {
		st := loadStoredDailySummary(day, 0)
		if st == nil || st.Summary == nil {
			return storedJobs{}
		}
		return storedJobs{date: st.Summary.Date, count: summaryJobCount(st.Summary, st.Days)}
	})
	return j
}

// loadSummaryView fills the page's view, users are the reseller's accounts and nil for an admin
func (d *dashboardPageData) loadSummaryView(date string, dates []string, userID int64, reseller bool, owner string, users []string) {
	if date == "" {
		return
	}
	last := date
	if len(dates) > 0 {
		last = max(last, dates[len(dates)-1])
	}
	var history map[string]summaryNumbers
	if reseller {
		history = resellerSummaryNumbers(owner, users, dates, last)
	} else {
		history = storedSummaryNumbers(dates, last)
	}
	l := newSummaryLinks(userID, reseller, date, d.SummaryDays, time.Now())
	d.View = buildSummaryView(date, last, d.Summary, d.SummaryDays, d.Slowest, d.Traffic, history, l)
}
