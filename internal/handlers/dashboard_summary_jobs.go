package handlers

import (
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// summaryJob is one thing to fix, whatever it came from: an account, an alert or the backup
type summaryJob struct {
	// bad or warn
	Tone, Title, Text string
	Link, LinkText    string
	// only with several servers
	Server, Color string

	score int
}

// summaryLinks makes links that also work for the other servers of a cluster
type summaryLinks struct {
	userID   int64
	reseller bool
	// yesterday's requests are in the log rotated last night
	yesterday bool
	nodes     map[string]string
	local     map[string]bool
	colors    map[string]string
}

func newSummaryLinks(userID int64, reseller bool, date string, days []summaryServerDay, now time.Time) *summaryLinks {
	l := &summaryLinks{userID: userID, reseller: reseller, yesterday: date == now.AddDate(0, 0, -1).Format("2006-01-02"),
		nodes: map[string]string{}, local: map[string]bool{"": true}, colors: map[string]string{}}
	if ClusterManager != nil && !reseller {
		l.local[ClusterManager.Hostname] = true
		for _, n := range ClusterManager.LiveNodes() {
			l.nodes[n.Name] = n.ID
		}
	}
	if len(days) == 1 && days[0].Color == "" {
		l.local[days[0].Name] = true
	}
	if len(days) > 1 {
		for _, sd := range days {
			l.colors[sd.Name] = sd.Color
		}
	}
	return l
}

// to is path on a server, "" when that server is gone or a reseller can't open the page
func (l *summaryLinks) to(server, path string) string {
	if l.reseller && !strings.HasPrefix(path, "/users") && !strings.HasPrefix(path, "/websites") && !strings.HasPrefix(path, "/security/imunify/") {
		return ""
	}
	if l.local[server] {
		return path
	}
	if id, ok := l.nodes[server]; ok {
		return ClusterManager.OpenLink(l.userID, id, path)
	}
	return ""
}

func (l *summaryLinks) user(server, name string) string {
	return l.to(server, "/users/"+url.PathEscape(name))
}

// accessLog is the website's log of that day, status 5 keeps only the server errors
func (l *summaryLinks) accessLog(server, domain, status string) string {
	domain, _, _ = strings.Cut(domain, "/")
	q := url.Values{}
	if status != "" {
		q.Set("status", status)
	}
	if l.yesterday {
		q.Set("day", "previous")
	}
	path := "/domains/log/" + url.PathEscape(domain)
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	return l.to(server, path)
}

const (
	holesTitlePart  = "known security hole"
	errorPageTitle  = "Visitors saw an error page on "
	certTitle       = "The security certificate for "
	accountMalware  = "Malware was found on your account"
	imunifyTitle    = "ImunifyAV found "
	blocklistTitle  = "Server IP is on a mail blocklist"
	newAdminIPTitle = " accessed from new IP"
)

// summaryJobs puts accounts' findings, server alerts and the backup into one list grouped by what fixes them, worst first.
// more is how many other alerts there were that day, ones that ended by themselves or are only news
func summaryJobs(s *serverSummary, days []summaryServerDay, l *summaryLinks) (jobs []summaryJob, more int) {
	if s != nil {
		jobs = findingJobs(s.Attention, l)
	}
	for _, sd := range days {
		if sd.Day == nil {
			continue
		}
		server := ""
		if len(days) > 1 || !l.local[sd.Name] {
			server = sd.Name
		}
		var own []summaryJob
		backup := backupJob(sd.Day.Backup, l, server)
		if backup != nil {
			own = append(own, *backup)
		}
		rbl := blocklistJob(sd.Day.RBL, l, server)
		if rbl != nil {
			own = append(own, *rbl)
		}
		more += sd.Day.MoreProblems
		for _, p := range sd.Day.Problems {
			switch {
			case strings.Contains(p.Title, newAdminIPTitle):
				// shown with the facts of the day
			case strings.HasPrefix(p.Title, imunifyTitle) && len(sd.Day.Malware) > 0,
				backup != nil && strings.Contains(strings.ToLower(p.Title), "backup"),
				rbl != nil && p.Title == blocklistTitle:
				// already in the list
			case p.Resolved || p.Title == "SYSTEM REBOOT!" || p.Title == "Rate limit reached":
				more++
			default:
				own = append(own, alertJob(p, sd.Day.Health, l, server))
			}
		}
		for i := range own {
			own[i].Server = server
		}
		jobs = append(jobs, own...)
	}
	for i := range jobs {
		jobs[i].Color = l.colors[jobs[i].Server]
		jobs[i].Text = cutText(jobs[i].Text, 220)
	}
	slices.SortStableFunc(jobs, func(a, b summaryJob) int {
		if a.Tone != b.Tone {
			return strings.Compare(a.Tone, b.Tone)
		}
		return b.score - a.score
	})
	return jobs, more
}

// summaryJobCount is how many things the page lists for a day
func summaryJobCount(s *serverSummary, days []summaryServerDay) int {
	jobs, _ := summaryJobs(s, days, &summaryLinks{local: map[string]bool{}})
	return len(jobs)
}

func cutText(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return strings.TrimRight(string(r[:n]), " ,.;:") + "..."
}

func backupJob(b *summaryBackup, l *summaryLinks, server string) *summaryJob {
	if b == nil || b.Tone != "bad" && b.Tone != "warn" {
		return nil
	}
	j := summaryJob{Tone: b.Tone, Title: "The backup needs a look", Text: b.Status, Link: l.to(server, "/backups/user#runs"), LinkText: "See the backup", score: 85}
	switch {
	case !b.Ran:
		j.Title, j.Text = "The backup didn't run", "It was scheduled for that day, but it never started."
	case b.Error != "" || !b.Finished:
		j.Title = "The backup didn't finish"
	case len(b.Failed) == 1:
		j.Title, j.Text = "Backup of "+stripSuspendedPrefix(b.Failed[0].Username)+" failed", sentence(b.Failed[0].Error)
		if b.Done > 0 {
			j.Text = strings.TrimSpace(j.Text + " " + countWord(b.Done, "other account is saved.", "other accounts are saved."))
		}
	case len(b.Failed) > 1:
		var names []string
		for _, f := range b.Failed {
			names = append(names, stripSuspendedPrefix(f.Username))
		}
		j.Title, j.Text = fmt.Sprintf("Backup failed for %d accounts", len(names)), "For "+joinFirst(names, 3)+". "+sentence(b.Failed[0].Error)
	}
	return &j
}

func sentence(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasSuffix(s, ".") {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:] + "."
}

func blocklistJob(r *summaryRBL, l *summaryLinks, server string) *summaryJob {
	if r == nil || len(r.Listed) == 0 {
		return nil
	}
	var zones []string
	for _, z := range r.Listed {
		zones = append(zones, z.Zone)
	}
	return &summaryJob{Tone: "bad", Title: "The server is on " + countWord(len(zones), "mail blocklist", "mail blocklists"),
		Text: r.IP + " is on " + joinFirst(zones, 3) + ", so some mail may not arrive.", Link: l.to(server, "/emails/deliverability"), LinkText: "Check deliverability", score: 75}
}

func alertJob(p summaryProblem, h *summaryHealth, l *summaryLinks, server string) summaryJob {
	j := summaryJob{Tone: "warn", Title: strings.TrimRight(p.Title, "! "), score: 65}
	if p.Severity == "critical" {
		j.Tone, j.score = "bad", 95
	}
	path := p.Link
	j.LinkText = p.LinkText
	if path == "" {
		// days saved before the link was kept with the alert
		j.LinkText, path = notificationPageLink(Notification{Title: p.Title, Severity: p.Severity})
	}
	if path == "" {
		j.LinkText, path = "See the alert", "/notifications"
	}
	j.Link = l.to(server, path)
	if h != nil {
		switch p.Title {
		case "Running out of Disk Space!":
			j.Title = fmt.Sprintf("Disk is %d%% full", h.Disk)
		case "High CPU Usage!":
			j.Title = fmt.Sprintf("CPU went up to %d%%", h.PeakCPU)
		case "High Memory Usage!":
			j.Title = fmt.Sprintf("Memory went up to %d%%", h.PeakRAM)
		}
	}
	if p.First != "" {
		j.Text = "It started at " + p.First
	} else {
		j.Text = "It was still going on from a day before"
	}
	if p.Count > 1 {
		j.Text += fmt.Sprintf(" and came up %s times", commaNum(p.Count))
	}
	j.Text += "."
	if len(p.IPs) > 0 {
		j.Text += " From " + joinFirst(p.IPs, 2) + "."
	}
	return j
}

// findingJobs groups the findings of all accounts by what fixes them: the same plugin, the same website, the same account
func findingJobs(list []summaryFinding, l *summaryLinks) []summaryJob {
	var jobs []summaryJob
	holes := map[string][]summaryFinding{}
	rest := map[string][]summaryFinding{}
	var holeKeys, restKeys []string
	scanned := map[string]bool{}
	for _, f := range list {
		if strings.HasPrefix(f.Title, imunifyTitle) {
			scanned[f.Server+"|"+f.Username] = true
		}
	}
	for _, f := range list {
		user := stripSuspendedPrefix(f.Username)
		switch {
		case f.Title == accountMalware && scanned[f.Server+"|"+f.Username]:
		case strings.HasPrefix(f.Title, imunifyTitle), f.Title == accountMalware:
			text := sentence(f.Detail)
			if f.Title != accountMalware {
				text = f.Title + ". " + text
			}
			jobs = append(jobs, summaryJob{Tone: "bad", Title: "Malware in " + user, Text: text, Link: l.to(f.Server, "/security/imunify/"+url.PathEscape(f.Username)), LinkText: "See the files", Server: f.Server, score: 100})
		case strings.Contains(f.Title, holesTitlePart):
			if _, ok := holes[f.Server]; !ok {
				holeKeys = append(holeKeys, f.Server)
			}
			holes[f.Server] = append(holes[f.Server], f)
		case strings.HasPrefix(f.Title, errorPageTitle):
			site, times, _ := strings.Cut(strings.TrimPrefix(f.Title, errorPageTitle), " (")
			j := summaryJob{Tone: "bad", Title: site + " showed error pages", Text: strings.TrimSpace("Visitors got one " + strings.TrimSuffix(times, ")") + ". " + f.Detail),
				Link: l.accessLog(f.Server, site, "5"), LinkText: "Open the log", Server: f.Server, score: 90}
			if j.Link == "" {
				j.Link, j.LinkText = l.user(f.Server, f.Username), "Open account"
			}
			jobs = append(jobs, j)
		case strings.HasPrefix(f.Title, certTitle):
			site, when := strings.TrimPrefix(f.Title, certTitle), ""
			if i := strings.LastIndex(site, " has expired"); i > 0 {
				site, when = site[:i], "has expired"
			} else if i := strings.LastIndex(site, " expires in "); i > 0 {
				site, when = site[:i], site[i+1:]
			}
			j := summaryJob{Tone: "warn", Title: "Certificate of " + site + " " + when, Text: "It renews by itself, so something blocks it. Usually the domain points to another server.",
				Link: l.to(f.Server, "/domains/ssl/"+url.PathEscape(site)), LinkText: "Open SSL", Server: f.Server, score: 70}
			if when == "has expired" {
				j.Tone = "bad"
			}
			if j.Link == "" {
				j.Link, j.LinkText = l.user(f.Server, f.Username), "Open account"
			}
			jobs = append(jobs, j)
		default:
			key := f.Server + "|" + attentionDigitsRe.ReplaceAllString(f.Title, "#")
			if strings.HasPrefix(f.Title, "Your scheduled task ") {
				key = f.Server + "|cron"
			}
			if _, ok := rest[key]; !ok {
				restKeys = append(restKeys, key)
			}
			rest[key] = append(rest[key], f)
		}
	}
	for _, server := range holeKeys {
		jobs = append(jobs, holeJobs(server, holes[server], l)...)
	}
	for _, key := range restKeys {
		jobs = append(jobs, sameFindingJobs(rest[key], l)...)
	}
	return jobs
}

// holesIn is what has the security holes of a website, without "the plugin" in front
func holesIn(f summaryFinding) string {
	m := attentionPluginRe.FindStringSubmatch(f.Detail + " ")
	if m == nil {
		return ""
	}
	label := m[1]
	for _, p := range []string{"the plugins ", "the plugin ", "the themes ", "the theme "} {
		label = strings.TrimPrefix(label, p)
	}
	return label
}

// holeJobs is one job per plugin that several websites share and one for the other websites with holes
func holeJobs(server string, list []summaryFinding, l *summaryLinks) []summaryJob {
	type group struct {
		label  string
		sites  []string
		owners map[string]bool
	}
	groups := map[string]*group{}
	var order []string
	for _, f := range list {
		label := holesIn(f)
		if groups[label] == nil {
			groups[label] = &group{label: label, owners: map[string]bool{}}
			order = append(order, label)
		}
		g := groups[label]
		g.sites, g.owners[f.Username] = append(g.sites, siteOf(f)), true
	}
	var jobs []summaryJob
	var single []summaryFinding
	for _, label := range order {
		g := groups[label]
		if label == "" || len(g.sites) < 2 {
			continue
		}
		text := "On " + joinFirst(g.sites, 3) + "."
		if len(g.owners) > 1 {
			text = fmt.Sprintf("On %d websites of %d accounts: %s.", len(g.sites), len(g.owners), joinFirst(g.sites, 2))
		}
		jobs = append(jobs, summaryJob{Tone: "warn", Title: "Security holes in " + label, Text: text + " An update usually fixes it.",
			Link: l.to(server, "/websites"), LinkText: "Open websites", Server: server, score: 60 + len(g.sites)})
	}
	for _, f := range list {
		if label := holesIn(f); label == "" || len(groups[label].sites) < 2 {
			single = append(single, f)
		}
	}
	count := func(f summaryFinding) int {
		n := 0
		if m := attentionHolesRe.FindStringSubmatch(f.Title); m != nil {
			n, _ = strconv.Atoi(m[1])
		}
		return n
	}
	slices.SortStableFunc(single, func(a, b summaryFinding) int { return count(b) - count(a) })
	switch {
	case len(single) == 1:
		f := single[0]
		text := f.Detail
		if label := holesIn(f); label != "" && !strings.Contains(text, "no fix yet") {
			text = "In " + label + ". An update usually fixes " + map[bool]string{true: "it.", false: "them."}[count(f) == 1]
		}
		jobs = append(jobs, summaryJob{Tone: "warn", Title: siteOf(f) + " has " + countWord(max(1, count(f)), "security hole", "security holes"), Text: text,
			Link: l.to(server, "/websites?q="+url.QueryEscape(siteOf(f))), LinkText: "Open website", Server: server, score: 60})
	case len(single) > 1:
		var names []string
		for _, f := range single {
			names = append(names, fmt.Sprintf("%s (%d)", siteOf(f), max(1, count(f))))
		}
		jobs = append(jobs, summaryJob{Tone: "warn", Title: fmt.Sprintf("%d websites have security holes", len(single)), Text: "Most are on " + joinFirst(names, 3) + ". Updates usually fix them.",
			Link: l.to(server, "/websites"), LinkText: "Open websites", Server: server, score: 60 + len(single)})
	}
	return jobs
}

func siteOf(f summaryFinding) string {
	if f.Domain != "" {
		return f.Domain
	}
	return stripSuspendedPrefix(f.Username)
}

// accounts with the same problem get a job each up to this many, more are one job
const ownJobAccounts = 3

var (
	taskNameRe   = regexp.MustCompile(`^Your scheduled task "(.*)" failed`)
	inTitleNumRe = regexp.MustCompile(`(^|\s)[\d,]+ `)
	bracketNumRe = regexp.MustCompile(`\s*\([^)]*\d[^)]*\)`)
)

// sameFindingJobs are findings with the same title, per account or all together when many accounts have it
func sameFindingJobs(list []summaryFinding, l *summaryLinks) []summaryJob {
	byUser := map[string][]summaryFinding{}
	var users []string
	for _, f := range list {
		if _, ok := byUser[f.Username]; !ok {
			users = append(users, f.Username)
		}
		byUser[f.Username] = append(byUser[f.Username], f)
	}
	first := list[0]
	task := strings.HasPrefix(first.Title, "Your scheduled task ")
	tone, score := "warn", 40
	switch {
	case strings.Contains(first.Title, "turned away"), strings.Contains(first.Title, "% full"):
		tone, score = "bad", 80
	case strings.HasPrefix(first.Title, "Visitors saw error pages"):
		tone, score = "bad", 90
	case task:
		score = 50
	}
	var jobs []summaryJob
	if len(users) > ownJobAccounts {
		var names []string
		for _, u := range users {
			names = append(names, stripSuspendedPrefix(u))
		}
		title := fmt.Sprintf("%d scheduled tasks keep failing", len(list))
		if !task {
			title = strings.TrimSpace(inTitleNumRe.ReplaceAllString(bracketNumRe.ReplaceAllString(strings.TrimPrefix(first.Title, "Your "), ""), "$1"))
			if strings.Contains(first.Title, "% full") {
				title = "Disk is almost full"
			}
			title = strings.ToUpper(title[:1]) + title[1:] + fmt.Sprintf(" on %d accounts", len(users))
		}
		return []summaryJob{{Tone: tone, Title: title, Text: "On " + joinFirst(names, 4) + ".", Link: l.to(first.Server, "/users"), LinkText: "Open users", Server: first.Server, score: score + len(users)}}
	}
	for _, u := range users {
		own := byUser[u]
		user := stripSuspendedPrefix(u)
		f := own[0]
		j := summaryJob{Tone: tone, Link: l.user(f.Server, u), LinkText: "Open account", Server: f.Server, score: score}
		switch {
		case task && len(own) > 1:
			var names []string
			for _, t := range own {
				names = append(names, taskName(t.Title))
			}
			j.Title, j.Text = fmt.Sprintf("%d scheduled tasks of %s keep failing", len(own), user), sentence(joinFirst(names, 3))
		case task:
			times := "every time"
			if m := attentionTimesRe.FindStringSubmatch(f.Title); m != nil {
				times = "all " + m[1] + " times"
			}
			j.Title, j.Text = "A scheduled task of "+user+" keeps failing", taskName(f.Title)+" failed "+times+". "+f.Detail
		default:
			j.Title, j.Text = accountTitle(f.Title, user), f.Detail
			if !strings.Contains(j.Title, user) {
				j.Text = strings.TrimSpace("On " + user + ". " + f.Detail)
			}
		}
		jobs = append(jobs, j)
	}
	return jobs
}

func taskName(title string) string {
	if m := taskNameRe.FindStringSubmatch(title); m != nil {
		return m[1]
	}
	return "It"
}

// accountTitle is a finding written for the user said for the admin, "Your disk is 96% full" is "Disk of alice is 96% full"
func accountTitle(title, user string) string {
	if rest, ok := strings.CutPrefix(title, "Your disk "); ok {
		return "Disk of " + user + " " + rest
	}
	if rest, ok := strings.CutPrefix(title, "You're close to your "); ok {
		return user + " is close to the " + rest
	}
	if strings.HasPrefix(title, "Visitors saw error pages on ") {
		return title + " of " + user
	}
	if strings.HasPrefix(title, "Snuffleupagus blocked ") {
		return title + " on " + user
	}
	for _, e := range []string{"MySQL", "MariaDB", "PostgreSQL", "MongoDB", "Percona"} {
		if rest, ok := strings.CutPrefix(title, e+" "); ok {
			return e + " of " + user + " " + rest
		}
	}
	if rest, ok := strings.CutPrefix(title, "Your "); ok && rest != "" {
		return strings.ToUpper(rest[:1]) + rest[1:]
	}
	return title
}
