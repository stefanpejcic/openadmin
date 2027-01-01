package handlers

import (
	"fmt"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"openadmin/internal/config"
	"openadmin/internal/webtemplates"
)

// notifView is how a notification looks on the page: a circle with an icon, the main fact, what happened and what to do about it
type notifView struct {
	Icon              string // key in notifIcons
	Ring              bool   // the circle shows Percent
	Percent           int
	Color             string
	Value, Label      string
	ValueHref         string
	Note              string
	Text              string
	Stats             []notifItem // a few numbers next to each other
	Items             []notifItem
	Groups            []notifGroup // lists with a small title over each
	BlockIP, BlockID  string       // the address the Block button is for
	Commands          []string
	PreLabel, Pre     string
	Actions, Settings []notifLink
	Art               *notifArt // drawing next to an alert
	Small             bool      // an action someone did, only a short row
	Email             string    // only when the message has it
	Who               string    // who did it, where and from which address
	Facts             []notifItem
	Help              notifHelp
}

type notifItem struct {
	Name, Href, Text string
	Sub              string
	Links            []notifLink
}

type notifGroup struct {
	Title string
	Items []notifItem
}

type notifLink struct {
	Text, Href string
	External   bool
}

func (v notifView) IconPath() string { return notifIcons[v.Icon] }

// Object is the drawing of the notification in the new look
func (v notifView) Object() string {
	if o := notifObjects[v.Icon]; o != "" {
		return o
	}
	return "lamp"
}

// Brief is the second line in the list
func (v notifView) Brief() string {
	if v.Value == "" {
		return v.Text
	}
	s := strings.TrimSpace(v.Value + " " + v.Label)
	if v.Note != "" {
		s += " · " + v.Note
	}
	return s
}

// OneLine is an action that fits in its title, who it was about and a note
func (v notifView) OneLine() bool {
	return v.Small && v.Email == "" && !v.Ring && v.Text == "" && len(v.Stats)+len(v.Items)+len(v.Commands)+len(v.Actions)+len(v.Settings) == 0 && v.Pre == ""
}

// FirstItems and MoreItems keep long lists short until they are opened
func (v notifView) FirstItems() []notifItem {
	if len(v.Items) > 5 {
		return v.Items[:4]
	}
	return v.Items
}

func (v notifView) MoreItems() []notifItem {
	if len(v.Items) > 5 {
		return v.Items[4:]
	}
	return nil
}

var (
	notifCommandRe  = regexp.MustCompile(`(?:When it suits you, run|Check with): (.+?)(?:\.( [A-Z])|\.?(?:\n|$))`)
	notifCountRe    = regexp.MustCompile(`\b(\d+) ([A-Za-z][A-Za-z ]*?)\(s\)`)
	notifTopUserRe  = regexp.MustCompile(`(\S+) \((\d+)% CPU, (\S+) RAM, (\d+)% IO wait\)`)
	notifSwapSizeRe = regexp.MustCompile(`(\d+)MB/(\d+)MB`)
	notifPercentRe  = regexp.MustCompile(`(\d+)%`)
	notifThreshRe   = regexp.MustCompile(`threshold (\d+)`)
	notifOOMRe      = regexp.MustCompile(`^- (user (\S+)|system): (.+?) \(pid .*, (\d+) MB\) at (\S+ \S+), (.*)$`)
	notifConnsRe    = regexp.MustCompile(`^(\S+) \(port (\S+): (\d+) conns(.*)\)$`)
	notifQuotaRe    = regexp.MustCompile(`(disk|inodes) (\d+)% \((\S+) of ([^)]+)\)`)
	notifMailRe     = regexp.MustCompile(`Mail log for (.+?): (\d+) received, (\d+) delivered, (\d+) rejected(?: \((\d+)%\))?`)
	notifMailBadRe  = regexp.MustCompile(`^- (\d+) (bounced|deferred) \((\d+)%.*threshold (\d+)%\): (.*)$`)
	notifNSRe       = regexp.MustCompile(`^NS\d+ \((\S+)\) → (.*) \(expected: (.*)\)$`)
	notifHomeRe     = regexp.MustCompile(`/home/([^/\s,]+)/\S*?_html_data/_data/([^\s,]+)`)
	notifVersionRe  = regexp.MustCompile(`\bversion (\d+\.\d+\.\d+)|OpenPanel (\d+\.\d+\.\d+)`)
	notifIPRe       = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b|\b[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{0,4}){2,7}`)
)

// oneOrMany turns "3 container(s)" into "3 containers"
func oneOrMany(s string) string {
	return notifCountRe.ReplaceAllStringFunc(s, func(m string) string {
		p := notifCountRe.FindStringSubmatch(m)
		if p[1] == "1" {
			return p[1] + " " + p[2]
		}
		return p[1] + " " + p[2] + "s"
	})
}

func upperFirst(s string) string {
	if s == "" {
		return ""
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func userLink(name string) string { return "/users/" + url.PathEscape(name) }

// afterFirstSentence is what a message says besides the change itself, e.g. how many sessions were ended
func afterFirstSentence(s string) string {
	_, rest, _ := strings.Cut(s, ". ")
	return strings.TrimSpace(rest)
}

// newNotifView starts from what every message has and fills in the rest by what the notification is about
func newNotifView(n Notification, key string) notifView {
	v := notifView{Color: "stroke-gray-900 dark:stroke-gray-50"}
	msg := strings.TrimSpace(strings.ReplaceAll(n.Message, "\r", ""))

	if text, logs, ok := strings.Cut(msg, "\n\nLast log lines:\n"); ok {
		msg, v.PreLabel, v.Pre = text, "log", cleanNotifLog(logs)
	}
	msg = strings.TrimSpace(strings.TrimSuffix(msg, "\n\nNo log output."))
	full := msg
	if m := notifCommandRe.FindStringSubmatchIndex(msg); m != nil {
		v.Commands = []string{strings.Trim(msg[m[2]:m[3]], "'")}
		if strings.Contains(msg[m[0]:m[1]], "Check with") {
			v.Commands = strings.Split(msg[m[2]:m[3]], " and ")
		}
		rest := ""
		if m[4] >= 0 {
			rest = msg[m[4]:]
		} else {
			rest = " " + msg[m[1]:]
		}
		msg = strings.TrimSpace(msg[:m[0]] + strings.TrimSpace(rest))
	}

	var text []string
	for _, line := range strings.Split(msg, "\n") {
		line = strings.TrimSpace(line)
		if item, ok := strings.CutPrefix(line, "- "); ok {
			name, rest, _ := strings.Cut(item, ": ")
			v.Items = append(v.Items, notifItem{Name: name, Text: rest})
		} else if line != "" {
			text = append(text, line)
		}
	}
	v.Text = oneOrMany(strings.Join(text, " "))

	v.fill(n, full)
	if v.Icon == "" {
		v.Icon = map[string]string{"service": "server", "resources": "cpu", "email": "mail", "traffic": "traffic", "dns": "dns", "security": "shield", "update": "update", "bandwidth": "traffic"}[n.Category]
	}
	if v.Icon == "" {
		v.Icon = "warning"
	}
	v.Text = strings.TrimSpace(v.Text)
	v.addLinks(n, key, full)
	v.setArt(n)
	if n.Details != nil && n.Source != resellerNotificationSource {
		v.Who = n.Details.Actor.Text()
	}
	v.Facts, v.Help = notifServiceFacts(n), notifHelpFor(n)
	switch {
	case len(v.Commands) > 0 && v.Pre != "":
		v.PreLabel += " and commands"
	case len(v.Commands) == 1:
		v.PreLabel = "command"
	case len(v.Commands) > 1:
		v.PreLabel = "commands"
	}
	return v
}

// dropRepeated removes commands and buttons that the steps already have
func (v *notifView) dropRepeated(msg string) {
	if !v.Help.Open {
		return
	}
	inSteps, hasCmd := map[string]bool{}, false
	for _, s := range v.Help.Steps {
		hasCmd = hasCmd || s.Cmd != ""
		if s.Link != nil {
			inSteps[s.Link.Href] = true
		}
	}
	if hasCmd && strings.Contains(msg, "Check with: ") {
		v.Commands, v.PreLabel = nil, strings.TrimSuffix(v.PreLabel, " and commands")
	}
	v.Actions = slices.DeleteFunc(v.Actions, func(l notifLink) bool { return inSteps[l.Href] })
}

func (v *notifView) ring(pct, limit int) {
	v.Ring, v.Percent = true, max(0, min(100, pct))
	if v.Percent >= webtemplates.UseBad {
		v.Color = "stroke-red-500"
	} else if v.Percent >= limit {
		v.Color = "stroke-yellow-500"
	}
}

// topUsers moves "Top users: ..." out of the text into rows
func (v *notifView) topUsers() {
	before, list, ok := strings.Cut(v.Text, "Top users: ")
	if !ok {
		return
	}
	v.Text = strings.TrimSpace(before)
	for _, m := range notifTopUserRe.FindAllStringSubmatch(list, -1) {
		ram := m[3]
		for _, unit := range []string{"KB", "MB", "GB"} {
			ram = strings.Replace(ram, unit, " "+unit, 1)
		}
		v.Items = append(v.Items, notifItem{Name: m[1], Href: userLink(m[1]), Text: m[2] + "% CPU · " + ram + " RAM · " + m[4] + "% IO"})
	}
}

func (v *notifView) fill(n Notification, msg string) {
	t := strings.TrimSpace(n.Title)
	if n.Source == resellerNotificationSource {
		v.Icon = map[string]string{"disk": "disk", "malware": "bug", "ssl": "ssl", "limits": "user"}[n.Category]
		return
	}
	if n.Source != "" && n.Source != "sentinel" && n.Source != "collect_stats" && n.Category != "update" {
		v.fillAction(n, msg)
		return
	}
	kind := ""
	if n.Details != nil {
		kind = n.Details.Kind
	}
	quotedPct := func() int {
		if all := notifPercentRe.FindAllStringSubmatch(msg, -1); len(all) > 0 {
			p, _ := strconv.Atoi(all[0][1])
			return p
		}
		return 0
	}
	alertAt := func(unit string) string {
		if m := notifThreshRe.FindStringSubmatch(msg); m != nil {
			return "Alert at " + m[1] + unit
		}
		return ""
	}

	switch {
	case kind == "ram" || kind == "cpu" || kind == "disk":
		u := newNotifUsage(n.Details, v.Text)
		v.Icon, v.Ring, v.Percent, v.Color = kind, true, u.Percent, u.Color
		v.Value, v.Label, v.Note, v.Text = strconv.Itoa(u.Percent)+"%", u.Name, u.Note, u.More
		if n.Details.Processes != "" {
			v.PreLabel, v.Pre = "snapshot", n.Details.Processes
		}
		v.topUsers()
		if kind == "disk" {
			disks := n.Details.Disks()
			for _, d := range disks {
				if len(disks) > 1 {
					v.Items = append(v.Items, notifItem{Name: d.Mount, Text: d.Used + " of " + d.Size + " · " + strconv.Itoa(d.Percent) + "%"})
				}
			}
			if len(disks) == 0 && n.Details.Partitions != "" {
				v.PreLabel, v.Pre = "partitions", n.Details.Partitions
			}
		}

	case kind == "smart":
		v.Icon = "disk"
		v.Value, v.Label = n.Details.Disk, strings.TrimSpace(strings.TrimPrefix(t, "Disk "+n.Details.Disk))
		v.diskHealth(n.Details)
		v.Art = newNotifDisk(n.Details, t, n.Severity)

	case kind == "load" || t == "High load from an account at its CPU limit":
		v.Icon = "load"
		if _, rest, ok := strings.Cut(v.Text, "Load average is "); ok {
			v.Value, _, _ = strings.Cut(rest, " ")
			v.Label, v.Note = "load average", alertAt("")
			if _, tail, ok := strings.Cut(rest, "checks in a row."); ok {
				v.Text = strings.TrimSpace(tail)
				if m := regexp.MustCompile(`for (\d+) checks`).FindStringSubmatch(rest); m != nil {
					v.Note += " · " + m[1] + " checks in a row"
				}
			} else if _, tail, ok := strings.Cut(rest, "), but "); ok {
				v.Text = upperFirst(tail)
			}
		}
		v.topUsers()

	case kind == "oom" || strings.HasPrefix(t, "OOM Alert") || strings.HasPrefix(t, "Processes were killed"):
		v.fillOOM(n)

	case strings.Contains(t, "SWAP"):
		v.Icon = "swap"
		pct := quotedPct()
		if strings.HasPrefix(t, "SWAP cleared") {
			if all := notifPercentRe.FindAllStringSubmatch(msg, -1); len(all) > 1 {
				pct, _ = strconv.Atoi(all[len(all)-1][1])
				v.Note = "Was " + all[0][1] + "% before Sentinel cleared it"
				v.Text = ""
			}
		} else if strings.HasPrefix(t, "URGENT") {
			if all := notifPercentRe.FindAllStringSubmatch(msg, -1); len(all) > 1 {
				pct, _ = strconv.Atoi(all[len(all)-1][1])
			}
			v.Note = alertAt("%")
			v.Text = "Sentinel dropped caches and turned swap off and on, but it is still in use. The server likely needs more RAM."
		} else if m := notifSwapSizeRe.FindStringSubmatch(msg); m != nil {
			v.Note = m[1] + " of " + m[2] + " MB"
			if _, tail, ok := strings.Cut(v.Text, ") again, it was"); ok {
				v.Text = "It was" + tail
			}
		} else if _, tail, ok := strings.Cut(v.Text, "%, only "); ok {
			v.Text = "Only " + strings.Replace(tail, " vs ", ", and there is ", 1)
		}
		if notifPercentRe.MatchString(msg) {
			v.ring(pct, 70)
			v.Value, v.Label = strconv.Itoa(pct)+"%", "SWAP"
		}

	case t == "Rate limit reached":
		v.Icon = "traffic"
		hits := parseRateLimitedDomains(n)
		if hits == nil {
			return
		}
		total := 0
		v.Items = nil
		for _, h := range hits {
			c, _ := strconv.Atoi(strings.Fields(h.Text)[0])
			total += c
			v.Items = append(v.Items, notifItem{Name: h.Domain, Href: "/domains/" + url.PathEscape(h.Domain), Text: h.Text, Links: []notifLink{{Text: "View blocked requests", Href: h.LogHref}, {Text: "Edit limit", Href: h.LimitHref}}})
		}
		v.Value, v.Label = strconv.Itoa(total), "requests blocked"
		if total == 1 {
			v.Label = "request blocked"
		}
		if _, last, ok := strings.Cut(v.Text, " in the last "); ok {
			v.Note = fmt.Sprintf("%d domains in the last %s", len(hits), strings.TrimSuffix(last, ":"))
			if len(hits) == 1 {
				v.Note = "In the last " + strings.TrimSuffix(last, ":")
			}
		}
		v.Text = "Visitors got 429 Too Many Requests."

	case t == "Mail delivery problems":
		v.Icon = "mail"
		m := notifMailRe.FindStringSubmatch(msg)
		if m == nil {
			v.Value = "Mail server is not running"
			v.Text = "Mail is not being sent or received."
			v.Commands = []string{"cd /usr/local/mail/openmail && podman-compose up -d mailserver"}
			return
		}
		v.Items, v.Text = nil, ""
		var why []string
		for _, line := range strings.Split(msg, "\n") {
			if b := notifMailBadRe.FindStringSubmatch(line); b != nil {
				pct, _ := strconv.Atoi(b[3])
				if v.Value == "" {
					limit, _ := strconv.Atoi(b[4])
					v.ring(pct, limit)
					v.Value, v.Label, v.Note = b[3]+"%", b[2], m[1]+" · alert at "+b[4]+"%"
				}
				v.Stats = append(v.Stats, notifItem{Name: upperFirst(b[2]), Text: b[1]})
				why = append(why, upperFirst(b[5])+".")
			}
		}
		v.Stats = append([]notifItem{{Name: "Received", Text: m[2]}, {Name: "Delivered", Text: m[3]}}, v.Stats...)
		v.Stats = append(v.Stats, notifItem{Name: "Rejected", Text: m[4]})
		v.Text = strings.Join(why, " ")

	case t == "Server IP is on a mail blocklist":
		v.Icon = "mailblock"
		if m := regexp.MustCompile(`server IP (\S+) is listed on (\d+) of (\d+)`).FindStringSubmatch(msg); m != nil {
			v.Value, v.Label, v.Note = m[2]+" of "+m[3], "blocklists", "Server IP "+m[1]
			for i := range v.Items {
				v.Items[i].Name, _, _ = strings.Cut(v.Items[i].Name, " (")
			}
			v.Text = "Mail from this server may be rejected or go to spam. Usually a hacked mailbox or website sent spam, so check the mail queue first."
			v.Actions = append(v.Actions, notifLink{Text: "Look up the reason", Href: "https://mxtoolbox.com/SuperTool.aspx?action=" + url.QueryEscape("blacklist:"+m[1]), External: true})
		}

	case t == "Large mail queue!":
		v.Icon = "queue"
		if m := regexp.MustCompile(`^(\d+) emails are waiting`).FindStringSubmatch(msg); m != nil {
			v.Value, v.Label, v.Note = m[1], "emails waiting", alertAt("")
		}
		_, rest, ok := strings.Cut(msg, "Top senders:\n")
		if !ok {
			return
		}
		v.Items = nil
		for _, line := range strings.Split(rest, "\n") {
			f := strings.Fields(line)
			if len(f) == 2 && strings.Contains(f[1], "@") {
				v.Items = append(v.Items, notifItem{Name: f[1], Text: f[0] + " emails"})
			}
		}
		v.Text = "A mailbox password may be stolen, or spammers abuse a website form."
		if m := regexp.MustCompile(`put (\d+) email\(s\) from (\S+) on hold`).FindStringSubmatch(msg); m != nil {
			v.Text = "Sentinel put " + m[1] + " emails from " + m[2] + " on hold. " + v.Text
		}

	case strings.HasPrefix(t, "Websites tried to send mail on port 25"):
		v.Icon = "mailblock"
		v.Value, v.Label, v.Note = strconv.Itoa(len(v.Items)), "accounts blocked", "Outgoing mail on port 25"
		if len(v.Items) == 1 {
			v.Label = "account blocked"
		}
		for i, it := range v.Items {
			if !strings.Contains(it.Name, " ") {
				v.Items[i].Href = userLink(it.Name)
			}
		}
		v.Text = "They tried to connect straight to other mail servers. Malware on a hacked website sends spam this way, so scan the websites of those accounts."

	case strings.HasPrefix(t, "Admin ") && strings.HasSuffix(t, " accessed from new IPs"):
		who := strings.TrimSuffix(strings.TrimPrefix(t, "Admin "), " accessed from new IPs")
		v.Icon, v.Value, v.Label, v.Note = "login", strconv.Itoa(n.Count), "new IPs", "Signed in as "+who
		v.Items = nil
		if n.Details != nil {
			for _, ip := range n.Details.IPs {
				v.Items = append(v.Items, notifItem{Name: ip.IP, Text: ip.Time})
			}
		}
		v.Text = "If any of these isn't yours, change the password right away."
		v.Actions = append(v.Actions, notifLink{Text: "View activity", Href: "/administrators/activity/" + url.PathEscape(who)}, notifLink{Text: "Change password", Href: "/administrators"})

	case strings.HasPrefix(t, "Admin ") && strings.Contains(t, " accessed from new IP: "):
		who, ip, _ := strings.Cut(strings.TrimPrefix(t, "Admin "), " accessed from new IP: ")
		v.Icon, v.Value, v.Note = "login", ip, "Signed in as "+who
		v.Text = "If this wasn't you, change the password right away."
		v.Actions = append(v.Actions, notifLink{Text: "View activity", Href: "/administrators/activity/" + url.PathEscape(who)}, notifLink{Text: "Change password", Href: "/administrators"})

	case t == "Suspicious SSH login detected":
		v.Icon = "ssh"
		v.Value, v.Note = strings.Join(notifIPRe.FindAllString(msg, -1), ", "), "Connected over SSH now"
		v.Text = "This IP never signed in to OpenAdmin and is not on the login whitelist."
		if n.Details != nil && len(n.Details.IPs) > 1 {
			v.Value, v.Label, v.Note = strconv.Itoa(len(n.Details.IPs)), "unknown IPs", "Connected over SSH"
			v.Text = "These IPs never signed in to OpenAdmin and are not on the login whitelist."
			v.Items = nil
			for _, ip := range n.Details.IPs {
				v.Items = append(v.Items, notifItem{Name: ip.IP, Text: ip.Time})
			}
		}
		v.Actions = append(v.Actions, notifLink{Text: "Allow this IP", Href: "/settings/notifications#ssh_allowlist"}, notifLink{Text: "SSH settings", Href: "/server/ssh"})

	case t == "SYSTEM REBOOT!":
		v.fillReboot(msg)

	case strings.HasPrefix(t, "License expires"):
		v.Icon = "license"
		if m := regexp.MustCompile(`expires on (\S+)\. Renew`).FindStringSubmatch(msg); m != nil {
			v.Value, v.Note = m[1], "OpenPanel Enterprise"
			v.Text = "Renew it to keep the Enterprise features working."
		}
		v.Actions = append(v.Actions, notifLink{Text: "Renew", Href: "https://my.openpanel.com/clientarea.php?action=services", External: true})

	case strings.Contains(t, "did not finish"):
		v.Icon = "timer"

	case n.Category == "traffic":
		v.fillTraffic(n, t, msg)
		v.fillTrafficDetails(n)

	case n.Category == "dns":
		v.fillDNS(msg)

	case n.Category == "service":
		v.fillService(t, msg)

	case n.Category == "update":
		v.Icon = "update"
		if _, rest, ok := strings.Cut(msg, "Installed version: "); ok {
			old, latest, _ := strings.Cut(rest, " | Available version: ")
			latest, more, _ := strings.Cut(latest, " ")
			v.Value, v.Label, v.Note, v.Text = latest, "is available", "Installed "+old, more
		} else if m := notifVersionRe.FindStringSubmatch(msg); m != nil {
			v.Value = m[1] + m[2]
			switch {
			case t == "OpenPanel updated successfully!", t == "OpenPanel update finished":
				v.Label, v.Text = "installed", ""
			case t == "OpenPanel update started":
				v.Label, v.Text = "is being installed", ""
			case strings.HasSuffix(t, "with errors"):
				v.Label = "installed"
				if _, why, ok := strings.Cut(v.Text, " failed: "); ok {
					v.Note = "One or more steps failed"
					v.Text = why
				}
			case t == "OpenPanel update failed!":
				v.Label = "not installed"
				if text, ok := strings.CutSuffix(v.Text, ", the server still runs the previous version."); ok {
					v.Note, v.Text = "The server still runs the previous version", text+"."
				}
			}
		}

	case strings.HasPrefix(t, "Port speed limit"):
		v.Icon = "traffic"
		if who, ok := strings.CutPrefix(t, "Port speed limit not applied for "); ok {
			v.Value, v.ValueHref, v.Note = who, userLink(who), "Without its port speed limit"
		}
	}
}

func (v *notifView) fillOOM(n Notification) {
	v.Icon = "ram"
	// one row per account and limit, with what was killed
	type group struct {
		item  notifItem
		why   string
		names []string
		count map[string]int
	}
	var groups []*group
	total, more := 0, ""
	for _, line := range strings.Split(n.Message, "\n") {
		if m := regexp.MustCompile(`^(\d+) (?:system service|user process)\S* killed by OOM since (.+)\.$`).FindStringSubmatch(line); m != nil {
			c, _ := strconv.Atoi(m[1])
			total += c
			v.Note = "Since " + m[2]
			continue
		}
		if rest, ok := strings.CutPrefix(line, "- ...and "); ok {
			more = rest
			continue
		}
		m := notifOOMRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		item := notifItem{Name: "System"}
		if m[2] != "" {
			item = notifItem{Name: m[2], Href: userLink(m[2])}
		}
		var g *group
		for _, x := range groups {
			if x.item.Name == item.Name && x.why == m[6] {
				g = x
			}
		}
		if g == nil {
			g = &group{item: item, why: m[6], count: map[string]int{}}
			groups = append(groups, g)
		}
		if g.count[m[3]]++; g.count[m[3]] == 1 {
			g.names = append(g.names, m[3])
		}
	}
	if total == 0 && len(groups) == 0 && v.Text != "" && n.Details == nil {
		return
	}
	v.Items = nil
	for _, g := range groups {
		var killed []string
		for _, name := range g.names {
			if c := g.count[name]; c > 1 {
				name = strconv.Itoa(c) + "× " + name
			}
			killed = append(killed, name)
		}
		g.item.Text = strings.Join(killed, ", ") + " · " + g.why
		v.Items = append(v.Items, g.item)
	}
	if more != "" {
		v.Items = append(v.Items, notifItem{Name: "And " + more})
	}
	if total > 0 {
		v.Value, v.Label = strconv.Itoa(total), "processes killed"
		if total == 1 {
			v.Label = "process killed"
		}
		v.Text = "They ran out of memory. Raise the memory limit of the container, or find out what uses so much."
	}
	if d := n.Details; d != nil {
		var pre []string
		if len(d.System) > 0 {
			pre = append(pre, "System services\n"+strings.Join(d.System, "\n"))
		}
		for _, u := range d.Users {
			pre = append(pre, "User processes: "+u.Username+"\n"+strings.Join(u.Entries, "\n"))
		}
		if len(pre) > 0 {
			v.PreLabel, v.Pre = "kernel log", strings.Join(pre, "\n\n")
		}
	}
}

func (v *notifView) fillReboot(msg string) {
	v.Icon = "restart"
	v.Text = ""
	var text []string
	for _, line := range strings.Split(msg, "\n") {
		switch {
		case strings.HasPrefix(line, "Cause: "):
			text = append(text, upperFirst(strings.TrimPrefix(line, "Cause: ")))
		case strings.HasPrefix(line, "Down from "):
			if i := strings.LastIndex(line, "("); i > 0 {
				down := strings.TrimPrefix(strings.TrimRight(line[i+1:], ")."), "0m ")
				if !strings.Contains(down, "(") {
					v.Value, v.Label = down, "offline"
					v.Note = upperFirst(strings.TrimSpace(line[:i]))
					continue
				}
			}
			text = append(text, line)
		case strings.HasPrefix(line, "- "), strings.TrimSpace(line) == "":
		case strings.HasPrefix(line, "System was rebooted."):
			if v.Note == "" {
				v.Note = strings.Join(strings.Fields(strings.TrimPrefix(line, "System was rebooted.")), " ")
			}
		default:
			text = append(text, oneOrMany(line))
		}
	}
	v.Text = strings.Join(text, " ")
	v.linkUsers()
}

// linkUsers links the account at the start of each row
func (v *notifView) linkUsers() {
	for i, it := range v.Items {
		if it.Href == "" && !strings.ContainsAny(it.Name, " /.@") {
			v.Items[i].Href = userLink(it.Name)
		}
	}
}

func (v *notifView) fillTraffic(n Notification, t, msg string) {
	v.Icon = "traffic"
	if m := regexp.MustCompile(`^Port (\S+): (\d+) connections in SYN_RECV state\.\s*(.*)$`).FindStringSubmatch(msg); m != nil {
		v.Value, v.Label, v.Note, v.Text = m[2], "half-open connections", "Port "+m[1], m[3]
		return
	}
	if m := regexp.MustCompile(`^(\d+) total connections`).FindStringSubmatch(msg); m != nil {
		v.Value, v.Label, v.Note, v.Text = m[1], "connections", "Ports 80 and 443", ""
		return
	}
	if !strings.HasPrefix(t, "High traffic from") {
		return
	}
	total := 0
	var items []notifItem
	for _, line := range strings.Split(msg, "\n") {
		m := notifConnsRe.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		c, _ := strconv.Atoi(m[3])
		total += c
		text := m[3] + " connections on port " + m[2]
		for _, extra := range strings.Split(m[4], " | ") {
			domains, ok := strings.CutPrefix(strings.TrimSpace(extra), "domains: ")
			if ok && n.Details != nil && n.Details.Did[m[1]] != nil && len(n.Details.Did[m[1]].Sites) > 0 {
				continue // listed with their requests
			}
			if extra = strings.ReplaceAll(domains, ",", ", "); extra != "" {
				text += " · " + extra
			}
		}
		items = append(items, notifItem{Name: m[1], Text: text})
	}
	if len(items) == 0 {
		return
	}
	v.Items, v.Text = items, ""
	v.Value, v.Label, v.Note = strconv.Itoa(total), "connections", fmt.Sprintf("From %d IPs", len(items))
	if len(items) == 1 {
		v.Note = "From " + items[0].Name
	}
}

func (v *notifView) fillDNS(msg string) {
	v.Icon = "dns"
	if m := regexp.MustCompile(`^(\S+) should point to (\S+) but resolves to (.+?)\. (.*)$`).FindStringSubmatch(msg); m != nil {
		v.Value, v.Note, v.Text = m[1], "Resolves to the wrong address", m[4]
		v.Stats = []notifItem{{Name: "Now", Text: m[3]}, {Name: "Should be", Text: m[2]}}
		return
	}
	var text []string
	for _, line := range strings.Split(msg, "\n") {
		if m := notifNSRe.FindStringSubmatch(line); m != nil {
			got := m[2]
			if got == "" {
				got = "nothing"
			}
			v.Items = append(v.Items, notifItem{Name: m[1], Text: got + ", should be " + strings.Join(strings.Fields(m[3]), " or ")})
		} else {
			text = append(text, line)
		}
	}
	if len(v.Items) > 0 {
		v.Value, v.Label, v.Note = strconv.Itoa(len(v.Items)), "nameservers", "Do not point to this server"
		if len(v.Items) == 1 {
			v.Label = "nameserver"
			v.Note = "Does not point to this server"
		}
		v.Text = strings.Join(text, " ")
	}
}

func (v *notifView) fillService(t, msg string) {
	v.Icon = "server"
	switch {
	case t == "Dead/required user containers started":
		if m := regexp.MustCompile(`^Started/restarted (\d+) container\(s\) of (\d+) user\(s\) in (\S+?)\.`).FindStringSubmatch(msg); m != nil {
			v.Icon = "restart"
			v.Value, v.Label = m[1], "containers started"
			if m[1] == "1" {
				v.Label = "container started"
			}
			v.Note = oneOrMany(m[2]+" user(s)") + ", in " + m[3]
			v.Text = ""
		}
		v.linkUsers()
		return
	case strings.HasPrefix(t, "Podman socket restarted for "):
		m := regexp.MustCompile(`was down for (\d+) user\(s\): (.*)\.`).FindStringSubmatch(msg)
		if m == nil {
			return
		}
		v.Icon, v.Value, v.Label, v.Note = "restart", m[1], "Podman sockets", "Were down, Sentinel started them again"
		if m[1] == "1" {
			v.Label, v.Note = "Podman socket", "Was down, Sentinel started it again"
		}
		down := map[string]bool{}
		if _, rest, ok := strings.Cut(msg, "Still down ("); ok {
			_, rest, _ = strings.Cut(rest, "): ")
			rest, _, _ = strings.Cut(rest, ". ")
			for _, u := range strings.Split(rest, ", ") {
				down[strings.TrimSpace(u)] = true
			}
		}
		for _, u := range strings.Split(m[2], ", ") {
			state := "Working again"
			if down[u] {
				state = "Still down"
			}
			v.Items = append(v.Items, notifItem{Name: u, Href: userLink(strings.Fields(u + " ")[0]), Text: state})
		}
		v.Text = ""
		return
	}

	if n := strings.ToLower(t); strings.Contains(n, "restarted") {
		v.Icon = "restart"
	}
}

// diskHealth lists what the disk said when the alert was sent, the serial tells which one to pull out of the server
func (v *notifView) diskHealth(d *NotificationDetails) {
	add := func(name, text string) {
		if text != "" {
			v.Items = append(v.Items, notifItem{Name: name, Text: text})
		}
	}
	add("Model", d.Model)
	add("Serial", d.Serial)
	if d.Size > 0 {
		size := strconv.FormatInt((d.Size+5e8)/1e9, 10) + " GB"
		if d.Size >= 1e12 {
			size = strconv.FormatFloat(float64(d.Size/1e11)/10, 'f', -1, 64) + " TB"
		}
		kind := d.Type
		if strings.HasPrefix(d.Disk, "nvme") {
			kind = "NVMe"
		}
		add("Size", strings.TrimSpace(size+" "+kind))
	}
	if d.Temp > 0 {
		add("Temperature", strconv.FormatInt(d.Temp, 10)+" °C")
	}
	if d.Hours > 0 {
		add("Powered on", strconv.FormatInt(d.Hours/24, 10)+" days")
	}
	if d.Wear != nil {
		add("Life used", strconv.FormatInt(*d.Wear, 10)+"%")
	}
	add("Bad sectors", strconv.FormatInt(d.BadSectors, 10))
	add("Unreadable sectors", strconv.FormatInt(d.Unreadable, 10))
}

// fillAction is for what admins, users and opencli did, the message has the names in quotes
func (v *notifView) fillAction(n Notification, msg string) {
	t, q := strings.TrimSpace(n.Title), quotedValues(msg)
	at := func(i int) string {
		if i < len(q) {
			return q[i]
		}
		return ""
	}
	a := n.Source
	switch {
	case strings.HasPrefix(a, "domains_"):
		v.Icon = map[bool]string{true: "ssl", false: "dns"}[a == "domains_ssl" || a == "domains_hsts"]
		domain, owner := at(0), at(1)
		switch a {
		case "domains_hsts":
			domain, owner = at(1), ""
			v.Note = "HSTS " + at(0)
		case "domains_status":
			if f := strings.Fields(t); domain == "" && len(f) > 1 {
				domain = f[len(f)-2]
			}
			owner = ""
		case "domains_add":
			v.Note = "Added to "
		case "domains_delete":
			v.Note = "Removed from "
		case "domains_ssl":
			v.Note = strings.TrimSuffix(t, " set for domain") + ", owned by "
		}
		if domain == "" {
			v.Note = ""
			return
		}
		v.Value, v.Text = domain, ""
		v.Note += owner
		if a != "domains_delete" {
			v.ValueHref = "/domains/" + url.PathEscape(domain)
		}

	case a == "user_quota":
		v.Icon = "disk"
		m := notifQuotaRe.FindAllStringSubmatch(msg, -1)
		if len(m) == 0 {
			return
		}
		names := map[string]string{"disk": "disk space", "inodes": "inodes"}
		worst := m[0]
		for _, x := range m {
			p, _ := strconv.Atoi(x[2])
			if w, _ := strconv.Atoi(worst[2]); p > w {
				worst = x
			}
		}
		pct, _ := strconv.Atoi(worst[2])
		v.ring(pct, 0)
		if pct >= 100 {
			v.Color = "stroke-red-500"
		} else {
			v.Color = "stroke-yellow-500"
		}
		v.Value, v.Label, v.Note = worst[2]+"%", names[worst[1]], worst[3]+" of "+worst[4]
		if len(m) > 1 {
			for _, x := range m {
				v.Items = append(v.Items, notifItem{Name: upperFirst(names[x[1]]), Text: x[3] + " of " + x[4] + " · " + x[2] + "%"})
			}
		}
		v.Text = "Websites and email can stop working once the plan's limit is reached."
		if pct >= 100 {
			v.Text = "Websites and email can stop working until space is freed or the plan is changed."
		}
		v.Actions = append(v.Actions, notifLink{Text: "View user", Href: userLink(at(0))})

	case a == "user_transfer":
		v.Icon = "user"
		if m := regexp.MustCompile(`^Account (\S+) was transferred from (\S+) in (.+?)\. (.*)$`).FindStringSubmatch(msg); m != nil {
			v.Value, v.ValueHref, v.Note, v.Text = m[1], userLink(m[1]), "From "+m[2]+" in "+m[3], m[4]
		}

	case strings.HasPrefix(a, "user_"):
		v.Icon = map[bool]string{true: "password", false: "user"}[a == "user_password"]
		if at(0) == "" {
			return
		}
		rest := oneOrMany(afterFirstSentence(msg))
		v.Value, v.ValueHref, v.Text = at(0), userLink(at(0)), ""
		switch a {
		case "user_rename":
			v.Value, v.ValueHref, v.Note = at(1), userLink(at(1)), "Was "+at(0)
		case "user_email", "user_ip":
			v.Note = "Now " + at(1)
			if a == "user_email" {
				v.Email = at(1)
			}
		case "user_delete":
			v.ValueHref = ""
		case "user_plan":
			v.Note = at(1) + " → " + at(2)
		case "user_password":
			v.Note = strings.TrimSuffix(rest, ".")
		case "user_status":
			v.Note = strings.TrimSuffix(rest, ".")
		case "user_create":
			if at(1) != "" {
				v.Note = "From " + at(1)
			} else if _, plan, ok := strings.Cut(msg, "plan: "); ok {
				v.Note = plan
				if _, mail, ok := strings.Cut(msg, "email: "); ok {
					mail, _, _ = strings.Cut(mail, ";")
					v.Note += " · " + mail
					v.Email = strings.TrimSpace(mail)
				}
			}
		}

	case strings.HasPrefix(a, "ftp_"):
		v.Icon = "ftp"
		if at(0) == "" {
			return
		}
		v.Value, v.Text = at(0), ""
		switch a {
		case "ftp_create":
			v.ValueHref = userLink(at(0))
			if _, dir, ok := strings.Cut(msg, "Directory: "); ok {
				dir, _, _ = strings.Cut(dir, " | ")
				if m := regexp.MustCompile(`_html_data/_data(/.*)?$`).FindStringSubmatch(dir); m != nil {
					dir = "/var/www/html" + strings.TrimSuffix(m[1], "/")
				}
				v.Note = "Folder " + dir
			}
		}

	case a == "admin_api":
		v.Icon = "api"

	case strings.HasPrefix(a, "admin_"), strings.HasPrefix(a, "reseller_"):
		v.Icon = map[bool]string{true: "password", false: "admin"}[a == "admin_password"]
		if at(0) == "" {
			return
		}
		v.Value, v.Text = at(0), oneOrMany(afterFirstSentence(msg))
		if strings.HasSuffix(a, "_rename") && at(1) != "" {
			v.Value, v.Note = at(1), "Was "+at(0)
		}
		if strings.HasPrefix(a, "admin_") && a != "admin_delete" && a != "admin_port" {
			v.ValueHref = "/administrators"
		}

	case strings.HasPrefix(a, "waf"):
		v.Icon = "waf"
		if at(0) != "" {
			v.Value, v.ValueHref, v.Text = at(0), "/domains/"+url.PathEscape(at(0)), ""
			v.Note = strings.TrimSuffix(t, " for domain")
		}

	case a == "imunify_scan", a == "realtime_scan":
		v.fillMalware(t, msg)

	case a == "docker_backup":
		v.Icon = "backup"
		if at(0) != "" {
			v.Value, v.ValueHref = at(0), userLink(at(0))
			v.Note, v.Text = "Not backed up", ""
		}
		v.Actions = append(v.Actions, notifLink{Text: "Backups", Href: "/backups/user"})

	case a == "docker_update":
		v.Icon = "image"
		if m := regexp.MustCompile(`had (\d+) problem\(s\).*saved in: (\S+)$`).FindStringSubmatch(msg); m != nil {
			v.Value, v.Label, v.Note, v.Text = m[1], "problems", "Report in "+m[2], ""
			if m[1] == "1" {
				v.Label = "problem"
			}
		}

	case a == "cluster":
		v.fillCluster(t, msg)

	case a == "update":
		v.Icon = "update"
		if t == "Reboot required" {
			v.Icon = "restart"
			if m := regexp.MustCompile(`new kernel (\S+) installed, running (\S+)\. `).FindStringSubmatch(msg); m != nil {
				v.Value, v.Label, v.Note = m[1], "kernel installed", "Still running "+m[2]
				v.Text = "Reboot the server when it suits you."
			}
			v.Actions = append(v.Actions, notifLink{Text: "Reboot", Href: "/server/reboot"}, notifLink{Text: "Patch without a reboot", Href: "https://openpanel.com/docs/articles/security/kernel-livepatch/", External: true})
			return
		}
		if name, ok := strings.CutPrefix(t, "Recreate "); ok {
			v.Value, _, _ = strings.Cut(name, " to use")
			v.Note = "Updated image with security fixes is ready"
			v.Text = "It was not restarted, so connections are not dropped during the update."
			if _, tail, ok := strings.Cut(msg, "openpanel_redis signs everyone out"); ok || tail != "" {
				v.Text += " Recreating openpanel_redis signs everyone out of OpenPanel."
			}
			v.Actions = append(v.Actions, notifLink{Text: "What is fixed", Href: "https://openpanel.com/security/vulnerabilities/", External: true}, notifLink{Text: "Services", Href: "/services"})
		}
	}
}

func (v *notifView) fillMalware(t, msg string) {
	v.Icon = "bug"
	if m := regexp.MustCompile(`found (\d+) malicious file`).FindStringSubmatch(t); m != nil {
		v.Value = m[1]
	} else if m := regexp.MustCompile(`^(\d+) malicious file`).FindStringSubmatch(msg); m != nil {
		v.Value = m[1]
	} else {
		if t == "Real-time scan is failing" {
			v.Text, v.PreLabel, v.Pre = "Changed files are not being scanned for malware.", "error", msg
			if _, rest, ok := strings.Cut(msg, "Failed to open file. "); ok {
				v.Text += " " + rest
			}
		}
		return
	}
	v.Label = "malicious files"
	if v.Value == "1" {
		v.Label = "malicious file"
	}
	users := map[string]bool{}
	list := msg
	if _, after, ok := strings.Cut(msg, " and found: "); ok {
		list = after
	}
	if _, after, ok := strings.Cut(msg, "irst files: "); ok {
		list = after
	}
	for _, m := range notifHomeRe.FindAllStringSubmatch(list, -1) {
		users[m[1]] = true
		v.Items = append(v.Items, notifItem{Name: strings.TrimRight(m[2], "."), Text: m[1]})
	}
	if len(users) == 1 {
		for u := range users {
			v.Note = "Account " + u
			v.Actions = append(v.Actions, notifLink{Text: "View user", Href: userLink(u)})
		}
		for i := range v.Items {
			v.Items[i].Text = ""
		}
	} else if len(users) > 1 {
		v.Note = fmt.Sprintf("%d accounts", len(users))
	}
	if strings.Contains(msg, "moved to quarantine") {
		v.Text = "They were moved to quarantine right after they changed."
	} else {
		v.Text = "Review them in ImunifyAV."
		if m := regexp.MustCompile(`checked (\d+) files in (\S+)`).FindStringSubmatch(msg); m != nil {
			v.Text = m[1] + " files were checked in " + m[2] + ". " + v.Text
		}
	}
	if len(v.Items) == 0 {
		v.Text = oneOrMany(msg)
	}
}

func (v *notifView) fillCluster(t, msg string) {
	v.Icon = "cluster"
	for _, re := range []struct {
		re   *regexp.Regexp
		note string
	}{
		{regexp.MustCompile(`^(\S+) (?:is being )?moved from (\S+) to (.+)\.$`), "From $2 to $3"},
		{regexp.MustCompile(`^(\S+) is on (\S+) now, (.*)$`), "Copied to $2"},
		{regexp.MustCompile(`^(\S+): (.*)$`), "$2"},
		{regexp.MustCompile(`^(\S+) \((\S+)\) joined as a (\w+)\.$`), "$2, joined as a $3"},
		{regexp.MustCompile(`^(\S+) \((\S+)\) doesn't answer the master: (?:\S+: )?(.*)$`), "$2, doesn't answer the master"},
		{regexp.MustCompile(`^(\S+) is standalone again, (.*)$`), "Standalone again"},
	} {
		m := re.re.FindStringSubmatch(msg)
		if m == nil {
			continue
		}
		v.Value, v.Text = m[1], ""
		v.Note = oneOrMany(re.re.ReplaceAllString(msg, re.note))
		switch re.note {
		case "Copied to $2":
			v.Text = upperFirst(m[3])
		case "$2, doesn't answer the master":
			v.Text = upperFirst(m[3])
		case "Standalone again":
			v.Text = upperFirst(m[2])
		}
		if strings.HasPrefix(t, "Account ") {
			v.Icon = "user"
		}
		return
	}
}

// notifThresholds are the settings with a number instead of an on/off switch
var notifThresholds = map[string]struct{ section, unit string }{
	"load": {"DEFAULT", ""}, "cpu": {"DEFAULT", "%"}, "ram": {"DEFAULT", "%"}, "du": {"DEFAULT", "%"}, "swap": {"DEFAULT", "%"},
	"mail_bounce": {"DEFAULT", "%"}, "mail_defer": {"DEFAULT", "%"}, "mail_queue": {"DEFAULT", ""},
	"max_total_conn": {"HTTP", ""}, "max_conn_per_ip": {"HTTP", ""},
}

func (v *notifView) threshold(key string) {
	text := "Change threshold"
	if val := config.Load(NotificationsConfigPath).Get(notifThresholds[key].section, key, ""); val != "" {
		text += " (" + val + notifThresholds[key].unit + ")"
	}
	v.Settings = append(v.Settings, notifLink{Text: text, Href: "/settings/notifications#" + key})
}

// addLinks adds the buttons under the text and where the alert is changed or turned off
func (v *notifView) addLinks(n Notification, key, msg string) {
	add := func(text, href string) {
		for _, a := range v.Actions {
			if a.Href == href {
				return
			}
		}
		if href != "" && href != v.ValueHref {
			v.Actions = append(v.Actions, notifLink{Text: text, Href: href, External: strings.HasPrefix(href, "https://")})
		}
	}
	t := strings.TrimSpace(n.Title)
	info := n.Severity != "warning" && n.Severity != "critical"
	if d := n.Details; d != nil {
		if d.Crashlog != "" {
			add("View crashlog", "/services/crashlogs/log/?log_name="+filepath.Base(d.Crashlog))
		} else if d.LogFile != "" {
			add(notificationLogLink(d.LogFile))
		}
	}
	if n.Category == "update" && v.Value != "" && v.Label != "not installed" {
		add("What's new", "https://openpanel.com/docs/changelog/"+url.PathEscape(v.Value)+"/")
	}
	// names in the headline already link to their page, routine changes don't need a button too
	if !info || n.Category != "action" {
		add(notificationPageLink(n))
	}
	switch {
	case t == "Running out of Disk Space!":
		add("Clean up images", "/services/podman")
	case strings.HasPrefix(t, "OOM Alert"):
		add("Service limits", "/services/limits")
	case t == "Server IP is on a mail blocklist":
		add("Mail queue", "/emails/queue")
	case t == "Mail delivery problems":
		add("Mail queue", "/emails/queue")
	case n.Source == "realtime_scan":
		add("ImunifyAV", "/security/imunify/")
	case strings.Contains(t, " does not resolve to "):
		add("Domain settings", "/settings/general")
	case key == "smtp_block":
		add("Scan for malware", "/security/imunify/")
		add("SMTP restrictions", "/security/smtp-restrictions")
	case key == "attack":
		add("Bot control", "/security/bot-control")
	}

	if info && n.Category == "action" {
		return
	}
	switch {
	case key == "":
	case key == "mail":
		if strings.Contains(msg, " deferred (") {
			v.threshold("mail_defer")
		} else if strings.Contains(msg, " bounced (") {
			v.threshold("mail_bounce")
		}
	case key == "attack" && t == "High total connections":
		v.threshold("max_total_conn")
	case key == "attack" && strings.HasPrefix(t, "High traffic from"):
		v.threshold("max_conn_per_ip")
	}
	if _, ok := notifThresholds[key]; ok {
		v.threshold(key)
	} else if key != "" {
		v.Settings = append(v.Settings, notifLink{Text: "Turn off alert", Href: "/settings/notifications#" + key})
	}
}
