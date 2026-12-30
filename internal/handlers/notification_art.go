package handlers

import (
	"crypto/md5"
	"database/sql"
	"encoding/hex"
	"math"
	"regexp"
	"strconv"
	"strings"

	"openadmin/internal/config"
)

var (
	notifBlockedRe = regexp.MustCompile(`: (\d+) of (\d+) requests blocked`)
	artShades      = []string{"on g2", "on g3", "on g1", "on g4", "on g2", "on g3", "on g2", "on g1", "on g3", "on g4", "on g2", "on g1", "on g3"}
)

func artShade(i int) string { return artShades[(i*5+(i>>2))%len(artShades)] }

// squareGrid puts squares row by row from the bottom left, class says how each one looks
func squareGrid(cols, count int, left, bottom, step, side float64, class func(int) string) []diskSquare {
	out := make([]diskSquare, count)
	for i := range out {
		out[i] = diskSquare{Class: class(i), X: left + float64(i%cols)*step, Y: bottom - float64(i/cols)*step, Side: side}
	}
	return out
}

func filledTo(percent, count int) func(int) string {
	on := int(math.Round(float64(percent) / 100 * float64(count)))
	return func(i int) string {
		if i < on {
			return artShade(i)
		}
		return ""
	}
}

// setArt picks the drawing of an alert, what someone did in the panel gets a short row without one
func (v *notifView) setArt(n Notification) {
	if v.Art != nil {
		return
	}
	t, resolved := strings.TrimSpace(n.Title), n.ResolvedAt != ""
	v.Small = n.Severity == "info" && n.Category != "update"
	a := &notifArt{State: "warn"}
	if n.Severity == "critical" || strings.Contains(v.Color, "red") {
		a.State = "bad"
	}
	info := n.Severity == "info"
	if info && a.State != "bad" {
		a.State = ""
	}
	switch {
	case v.Icon == "disk":
		a.Type, a.Squares = "SSD", squareGrid(9, 99, 26.75, 210, 15.5, 12.5, filledTo(v.Percent, 99))
	case v.Icon == "ram", v.Icon == "swap", v.Icon == "oom", strings.HasPrefix(t, "OOM Alert"):
		pct := v.Percent
		if !v.Ring && !info {
			pct = 100
		}
		a.Type, a.Squares = "ram", squareGrid(3, 48, 8, 239, 12.5, 10, filledTo(pct, 48))
	case v.Icon == "cpu", v.Icon == "load":
		pct := v.Percent
		if !v.Ring {
			pct = 100
		}
		a.Type, a.Squares = "cpu", squareGrid(7, 49, 42.25, 135.25, 15.5, 12.5, filledTo(pct, 49))
	case t == "Rate limit reached":
		blocked, all := 0, 0
		for _, m := range notifBlockedRe.FindAllStringSubmatch(n.Message, -1) {
			b, _ := strconv.Atoi(m[1])
			r, _ := strconv.Atoi(m[2])
			blocked, all = blocked+b, all+r
		}
		if all == 0 {
			return
		}
		red := max(1, blocked*100/all)
		a.Type = "grid"
		a.Squares = squareGrid(10, 100, 19, 173, 15.5, 12.5, func(i int) string {
			if i >= 100-red {
				return "er"
			}
			return "ok"
		})
	case t == "Mail delivery problems" && len(v.Stats) > 0:
		// one square is 1% of the mail that went out
		count := map[string]int{}
		sent := 0
		for _, s := range v.Stats {
			c, _ := strconv.Atoi(s.Text)
			count[s.Name] = c
			if s.Name == "Delivered" || s.Name == "Deferred" || s.Name == "Bounced" {
				sent += c
			}
		}
		if sent == 0 {
			return
		}
		good := count["Delivered"] * 100 / sent
		late := good + count["Deferred"]*100/sent
		if count["Bounced"] == 0 {
			late = 100
		}
		a.Type = "grid"
		a.Squares = squareGrid(10, 100, 19, 173, 15.5, 12.5, func(i int) string {
			switch {
			case i < good:
				return "ok"
			case i < late:
				return "wa"
			}
			return "er"
		})
	case t == "Server IP is on a mail blocklist":
		on, all, _ := strings.Cut(v.Value, " of ")
		listed, _ := strconv.Atoi(on)
		total, _ := strconv.Atoi(all)
		if total < 1 || total > 100 {
			return
		}
		cols := int(math.Ceil(math.Sqrt(float64(total))))
		rows := (total + cols - 1) / cols
		step := 158 / float64(cols)
		a.Type = "grid"
		a.Squares = squareGrid(cols, total, 19, 36+float64(rows-1)*step, step, step-6, func(i int) string {
			if i >= total-listed {
				return "er"
			}
			return "ok"
		})
	case t == "Large mail queue!":
		a.Type = "queue"
	case n.Category == "email" || v.Icon == "mailblock" || v.Icon == "mail":
		a.Type, a.Badge = "mail", "block"
	case v.Icon == "ssh":
		a.Type, a.Badge = "ssh", "key"
	case v.Icon == "login":
		a.Type, a.Badge = "login", "key"
	case n.Category == "traffic":
		a.Type = "traffic"
		for i, h := range []int{22, 30, 18, 36, 28, 44, 72, 98, 110, 92, 104, 64} {
			class := "na-f"
			if h > 66 {
				class = "na-s"
			}
			a.Bars = append(a.Bars, trafficBar{Class: class, X: 17 + i*13, Y: 152 - h, H: h})
		}
	case n.Category == "dns":
		a.Type, a.Badge = "dns", "x"
	case v.Icon == "bug":
		a.Type, a.Badge = "file", "alert"
		if found, _ := strconv.Atoi(v.Value); found > 0 {
			a.Type, a.Badge = "files", ""
			a.Files, a.More = malwareFiles(found)
			break
		}
		if info {
			a.State, a.Badge = actionBadge(t)
		}
		a.Squares = squareGrid(6, 36, 43, 158, 16, 13, func(int) string { return "" })
	case v.Icon == "license":
		a.Type, a.Badge = "license", "alert"
	case t == "SYSTEM REBOOT!", t == "Reboot required":
		a.Type, a.Badge = "rack", "power"
	case n.Category == "update", strings.HasPrefix(t, "Recreate "):
		a.Type, a.Badge = "box", "up"
		switch {
		case n.Severity == "critical":
			a.Badge = "x"
		case strings.Contains(t, "failed"), strings.HasSuffix(t, "with errors"):
			a.Badge = "alert"
		case strings.HasSuffix(t, "successfully!"), t == "OpenPanel update finished":
			a.Badge, a.State = "ok", ""
		}
	case n.Category == "service", v.Icon == "timer", n.Category == "system":
		a.Type, a.Badge = "rack", "alert"
		if a.State == "bad" {
			a.Badge = "x"
		}
	default:
		a.Type = actionArt(n.Source, v.Icon)
		a.State, a.Badge = actionBadge(t)
		if !info {
			a.State, a.Badge = map[bool]string{true: "bad", false: "warn"}[n.Severity == "critical"], "alert"
		}
	}
	if info && a.Type == "rack" {
		a.State, a.Badge = actionBadge(t)
	}
	// the circle and the drawing next to it always have the same color
	if v.Ring && a.State == "bad" {
		v.Color = "stroke-red-500"
	}
	if resolved {
		a.State = ""
		if a.Badge != "" {
			a.Badge = "ok"
		}
	}
	v.Art = a
	a.Small = v.OneLine()
}

func actionArt(source, icon string) string {
	switch {
	case source == "cluster", source == "admin_status":
		return "rack"
	case source == "admin_api":
		return "api"
	case source == "admin_port":
		return "site"
	case strings.HasPrefix(source, "admin_"), strings.HasPrefix(source, "reseller_"):
		return "admin"
	case strings.HasPrefix(source, "user_"):
		return "user"
	case source == "domains_ssl", source == "domains_hsts":
		return "ssl"
	case strings.HasPrefix(source, "domains_"):
		return "site"
	case strings.HasPrefix(source, "ftp_"):
		return "ftp"
	case strings.HasPrefix(source, "waf"):
		return "waf"
	case icon == "backup", icon == "image":
		return "box"
	}
	return "rack"
}

// actionBadge reads from the title what was done, unsuspended has to come before suspended
func actionBadge(title string) (state, badge string) {
	t := strings.ToLower(title)
	for _, b := range []struct{ words, state, badge string }{
		{"fail|problem|error|malicious|malware|not applied|close to", "warn", "alert"},
		{"deleted|removed", "note", "minus"},
		{"password", "note", "key"},
		{"transferred|moved|copied|move started|scan running", "note", "right"},
		{"created|added|restored", "", "plus"},
		{"unsuspended", "", "ok"},
		{"suspended", "warn", "block"},
		{"unconfigured|disabled| off", "note", "power"},
		{"configured|enabled|synced|clean| on|started|restarted|finished|successfully|completed", "", "ok"},
	} {
		for _, w := range strings.Split(b.words, "|") {
			if strings.Contains(t, w) {
				return b.state, b.badge
			}
		}
	}
	return "note", "edit"
}

// addAvatars gives the profile drawings the user's Gravatar, the same picture the user has in OpenPanel
func addAvatars(db *sql.DB, rows []notificationRow) {
	if !strings.EqualFold(config.Load(config.OpenpanelConfigPath).Get("USERS", "avatar_type", ""), "gravatar") {
		return
	}
	emails := map[string]string{}
	var names []any
	for _, r := range rows {
		if u := r.View.User; r.View.Email != "" {
			emails[u] = r.View.Email
		} else if _, seen := emails[u]; u != "" && !seen {
			emails[u] = ""
			names = append(names, u)
		}
	}
	if db != nil && len(names) > 0 {
		q, err := db.Query("SELECT username, email FROM users WHERE username IN (?"+strings.Repeat(",?", len(names)-1)+")", names...)
		if err == nil {
			for q.Next() {
				var u, e string
				if q.Scan(&u, &e) == nil && emails[u] == "" {
					emails[u] = e
				}
			}
			_ = q.Close()
		}
	}
	for _, r := range rows {
		email := r.View.Email
		if email == "" {
			email = emails[r.View.User]
		}
		if a := r.View.Art; a != nil && a.Type == "user" && strings.Contains(email, "@") {
			sum := md5.Sum([]byte(strings.ToLower(strings.TrimSpace(email)))) //nolint:gosec // Gravatar asks for md5
			a.Avatar = hex.EncodeToString(sum[:])
		}
	}
}
