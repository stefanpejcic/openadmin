package handlers

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"openadmin/internal/auth"
)

// NotificationTraffic is what sentinel read from the access logs when it raised a traffic alert
type NotificationTraffic struct {
	Minutes  int    `json:"minutes"`
	Requests int    `json:"requests"`
	Refused  int    `json:"refused"`
	Bytes    int64  `json:"bytes"`
	Partial  bool   `json:"partial"`
	Guess    string `json:"guess"`
	Sites    []struct {
		Domain   string `json:"domain"`
		User     string `json:"user"`
		Requests int    `json:"requests"`
	} `json:"sites"`
	Paths []struct {
		Path     string `json:"path"`
		Domain   string `json:"domain"`
		Requests int    `json:"requests"`
		Status   int    `json:"status"`
	} `json:"paths"`
	Agents []struct {
		Name     string `json:"name"`
		Requests int    `json:"requests"`
	} `json:"agents"`

	Addresses int `json:"addresses"`
	Sources   []struct {
		IP    string `json:"ip"`
		Count int    `json:"count"`
	} `json:"sources"`
	// only a SYN flood has these two
	Cookies *bool `json:"cookies"`
	Working int   `json:"working"`
}

var notifBlockedForRe = regexp.MustCompile(`blocked for (\d+) min`)

// fillTrafficDetails adds who the traffic was for and what it did, alerts from an older opencli have none of it
func (v *notifView) fillTrafficDetails(n Notification) {
	if n.Details == nil {
		return
	}
	if t := n.Details.Traffic; t != nil {
		if t.Cookies != nil {
			v.fillSYN(t)
			return
		}
		v.trafficStats(t)
		v.trafficGroups(t, "", "Websites")
		return
	}
	if len(n.Details.Did) == 0 || len(v.Items) == 0 {
		return
	}
	ips := map[string]bool{}
	for _, it := range v.Items {
		ips[it.Name] = true
	}
	if len(ips) > 1 {
		for i, it := range v.Items {
			if t := n.Details.Did[it.Name]; t != nil {
				v.Items[i].Sub = t.line()
				if len(t.Sites) > 0 {
					v.Items[i].Links = []notifLink{{Text: "Access log", Href: accessLogURL(t.Sites[0].Domain, it.Name)}}
				}
			}
		}
		return
	}
	ip := v.Items[0].Name
	if t := n.Details.Did[ip]; t != nil {
		v.Text = t.Guess
		if len(v.Items) == 1 {
			// the one row would only repeat the headline
			_, rest, _ := strings.Cut(v.Items[0].Text, " connections on ")
			v.Note, v.Items = v.Note+" · "+rest, nil
		}
		v.trafficStats(t)
		v.trafficGroups(t, ip, "Websites it opened")
		if len(t.Sites) > 0 {
			v.Actions = append(v.Actions, notifLink{Text: "Access log", Href: accessLogURL(t.Sites[0].Domain, ip)})
		}
	}
	if n.ID != "" && !stillBlocked(n) && blockableIP(ip) && firewallCommandAvailableRun("csf") {
		v.BlockIP, v.BlockID = ip, "block_"+n.ID
	}
}

func (v *notifView) fillSYN(t *NotificationTraffic) {
	v.Text = strings.TrimSpace("These connections were never completed, so there is no website or page to show. " + t.Guess + " " + v.Text)
	cookies := "Off"
	if *t.Cookies {
		cookies = "On"
	}
	v.Stats = []notifItem{{Name: "Different addresses", Text: thousands(t.Addresses)}, {Name: "SYN cookies", Text: cookies}, {Name: "Working connections", Text: thousands(t.Working)}}
	v.addSources(t, "Most from", "half-open")
}

func (v *notifView) addSources(t *NotificationTraffic, title, what string) {
	var rows []notifItem
	for _, s := range t.Sources {
		rows = append(rows, notifItem{Name: s.IP, Text: thousands(s.Count) + " " + what})
	}
	if rows != nil {
		v.Groups = append(v.Groups, notifGroup{title, rows})
	}
}

func (v *notifView) trafficStats(t *NotificationTraffic) {
	if t.Requests > 0 {
		more := ""
		if t.Partial {
			more = "+"
		}
		v.Stats = append(v.Stats, notifItem{Name: fmt.Sprintf("Requests in %d min", t.Minutes), Text: thousands(t.Requests) + more},
			notifItem{Name: "Refused (4xx)", Text: thousands(t.Refused)}, notifItem{Name: "Sent", Text: humanSize(t.Bytes)})
	}
	if t.Addresses > 0 {
		v.Stats = append(v.Stats, notifItem{Name: "Different addresses", Text: thousands(t.Addresses)})
	}
}

func (v *notifView) trafficGroups(t *NotificationTraffic, ip, sites string) {
	add := func(title string, rows []notifItem) {
		if len(rows) > 0 {
			v.Groups = append(v.Groups, notifGroup{title, rows})
		}
	}
	var rows []notifItem
	for _, s := range t.Sites {
		text := secPlural(s.Requests, "request", "requests")
		if s.User != "" {
			text = s.User + " · " + text
		}
		rows = append(rows, notifItem{Name: s.Domain, Href: accessLogURL(s.Domain, ip), Text: text})
	}
	add(sites, rows)
	if ip == "" {
		v.addSources(t, "Most connections from", "connections")
	}
	rows = nil
	for _, p := range t.Paths {
		text := fmt.Sprintf("%s · answered %d", thousands(p.Requests), p.Status)
		if len(t.Sites) > 1 {
			text = p.Domain + " · " + text
		}
		rows = append(rows, notifItem{Name: p.Path, Text: text})
	}
	add("Most opened", rows)
	if ip != "" {
		rows = nil
		for _, a := range t.Agents {
			rows = append(rows, notifItem{Name: a.Name, Text: secPlural(a.Requests, "request", "requests")})
		}
		add("Browser", rows)
	}
}

// line is the short version for a list of several IPs
func (t *NotificationTraffic) line() string {
	if t.Guess != "" || len(t.Paths) == 0 {
		return t.Guess
	}
	p := t.Paths[0]
	return fmt.Sprintf("Mostly %s on %s, %s of %s", p.Path, p.Domain, thousands(p.Requests), secPlural(t.Requests, "request", "requests"))
}

func accessLogURL(domain, ip string) string {
	u := "/domains/log/" + url.PathEscape(domain)
	if ip != "" {
		u += "?ip=" + url.QueryEscape(ip)
	}
	return u
}

// stillBlocked is true until the time sentinel blocked the IP for runs out
func stillBlocked(n Notification) bool {
	m := notifBlockedForRe.FindStringSubmatch(n.Message)
	if m == nil {
		return false
	}
	last := n.LastSeen
	if last == "" {
		last = n.Time
	}
	at, err := time.ParseInLocation(notificationTimeFormat, last, time.Local)
	min, _ := strconv.Atoi(m[1])
	return err != nil || time.Since(at) < time.Duration(min)*time.Minute
}

// blockableIP is the same rule as in sentinel, only public IPv4
func blockableIP(ip string) bool {
	a, err := netip.ParseAddr(ip)
	return err == nil && a.Is4() && a.IsGlobalUnicast() && !a.IsPrivate()
}

// swapped in tests
var notifBlockRun = func(ip string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, "csf", "-td", ip, "3600", "Blocked from OpenAdmin notifications").Run()
}

// HandleBlockIP handles POST /notifications/block_ip/{line_number}, only for an IP that notification reported
func (n *Notifications) HandleBlockIP(w http.ResponseWriter, r *http.Request) {
	lineNumber, _ := strconv.Atoi(r.PathValue("line_number"))
	ip := r.PostFormValue("ip")
	lines, err := readNotificationLines(NotificationsLogPath)
	idx := -1
	if err == nil {
		idx = notificationLineIndex(r, lines, lineNumber)
	}
	if idx < 0 {
		http.Error(w, "Invalid line number", http.StatusBadRequest)
		return
	}
	alert := parseNotification(lines[idx])
	reported := false
	if strings.HasPrefix(alert.Title, "High traffic from") {
		for _, l := range strings.Split(alert.Message, "\n") {
			m := notifConnsRe.FindStringSubmatch(strings.TrimSpace(l))
			reported = reported || m != nil && m[1] == ip
		}
	}
	kind, text := "error", ""
	switch {
	case !reported || !blockableIP(ip):
		text = "This IP can't be blocked from here."
	case ip == clientIP(r):
		text = "This is your own IP, so it was not blocked."
	case !firewallCommandAvailableRun("csf"):
		text = "CSF is not installed, so the IP was not blocked."
	case notifBlockRun(ip) != nil:
		text = "CSF could not block " + ip + "."
	default:
		kind, text = "success", ip+" is blocked for 1 hour."
	}
	_ = auth.AddFlash(w, r, n.Sessions, text, kind)
	http.Redirect(w, r, "/notifications", http.StatusSeeOther)
}
