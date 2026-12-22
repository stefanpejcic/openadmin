package handlers

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

// PanelAccessLog is OpenPanel's request log, logrotate keeps the older ones next to it as access.log.1 or access.log-20261220 depending on the distro
var PanelAccessLog = "/var/log/openpanel/user/access.log"

// summaryPanelErrors is every request OpenPanel answered with a 5xx that day
type summaryPanelErrors struct {
	Total int
	// how many accounts ran into one
	Accounts int
	Pages    []summaryPanelError
	// pages left out of the list once it's cut
	MorePages int
	// the log with the cause, on the server the errors happened on
	Link string
}

type summaryPanelError struct {
	Method, Path, Status string
	Count                int
	// when it last happened, 15:04
	Last string
	// the first few accounts that hit it, Accounts is how many there were
	Users    []string
	Accounts int
}

// TotalLabel, CountLabel and UsersLabel are what the page and the email show
func (e summaryPanelErrors) TotalLabel() string {
	s := countWord(e.Total, "request", "requests") + " failed"
	if e.Accounts > 0 {
		s += " for " + countWord(e.Accounts, "account", "accounts")
	}
	return s
}

func (e summaryPanelError) CountLabel() string { return commaNum(e.Count) }

func (e summaryPanelError) UsersLabel() string {
	s := strings.Join(e.Users, ", ")
	if more := e.Accounts - len(e.Users); more > 0 {
		s += " and " + commaNum(more) + " more"
	}
	return s
}

// time ip user via "METHOD uri proto" status, see core/accesslog in OpenPanel
var panelLogLineRe = regexp.MustCompile(`^(\S+) \S+ (\S+) \S+ "([A-Z]+) ((?:[^"\\]|\\.)*) HTTP/[0-9.]+" (5\d\d) `)

// summaryPanelErrorsFor groups the day's failed panel requests by page, most frequent first, nil when there were none
func summaryPanelErrorsFor(day string, limit int) *summaryPanelErrors {
	from, err := time.ParseInLocation("2006-01-02", day, time.Local)
	if err != nil {
		return nil
	}
	to := from.AddDate(0, 0, 1)

	type page struct {
		summaryPanelError
		last  time.Time
		users []string
	}
	pages := map[string]*page{}
	accounts := map[string]bool{}
	out := &summaryPanelErrors{Link: "/services/logs?log_name=OpenPanel+Error+Log"}
	files, _ := filepath.Glob(PanelAccessLog + "*")
	for _, f := range files {
		if info, err := os.Stat(f); err != nil || info.ModTime().Before(from) {
			continue
		}
		eachLogLine(f, func(raw []byte) {
			// most lines aren't errors, skip them before the regex
			if !bytes.Contains(raw, []byte(`" 5`)) {
				return
			}
			m := panelLogLineRe.FindSubmatch(raw)
			if m == nil {
				return
			}
			ts, err := time.Parse(time.RFC3339, string(m[1]))
			if err != nil || ts.Before(from) || !ts.Before(to) {
				return
			}
			user, method, status := string(m[2]), string(m[3]), string(m[5])
			path := panelPagePath(string(m[4]), user)
			key := status + " " + method + " " + path
			p := pages[key]
			if p == nil {
				p = &page{summaryPanelError: summaryPanelError{Method: method, Path: path, Status: status}}
				pages[key] = p
			}
			out.Total++
			p.Count++
			if ts.After(p.last) {
				p.last = ts
			}
			if user != "-" {
				accounts[user] = true
				if !slices.Contains(p.users, user) {
					p.users = append(p.users, user)
				}
			}
		})
	}
	if out.Total == 0 {
		return nil
	}
	out.Accounts = len(accounts)
	for _, p := range pages {
		sort.Strings(p.users)
		p.Last = p.last.In(time.Local).Format("15:04")
		p.Users, p.Accounts = firstN(p.users, 3), len(p.users)
		out.Pages = append(out.Pages, p.summaryPanelError)
	}
	sort.Slice(out.Pages, func(i, j int) bool {
		a, b := out.Pages[i], out.Pages[j]
		if a.Count != b.Count {
			return a.Count > b.Count
		}
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		return a.Method+a.Status < b.Method+b.Status
	})
	out.MorePages = max(len(out.Pages)-limit, 0)
	out.Pages = firstN(out.Pages, limit)
	return out
}

// everything after these is a folder or file of the user, one broken file manager page would fill the list otherwise
var panelFilePaths = []string{
	"/files/", "/files.trash/", "/disk-usage/", "/inodes-explorer/", "/json/folders/", "/backup-wizard/download/",
	"/file-manager/edit-file/", "/file-manager/view-file/", "/file-manager/download-file/",
	"/api/files/", "/api/trash/", "/api/disk-usage/", "/api/inodes/", "/api/folders/", "/api/backup-wizard/download/",
	"/api/file-manager/edit-file/", "/api/file-manager/view-file/", "/api/file-manager/download-file/",
}

// ids, dates and long tokens, not names like mysql or php-fpm
var panelIDRe = regexp.MustCompile(`^(\d[\d-]*|[0-9A-Za-z_-]*\d[0-9A-Za-z_-]{19,}|REDACTED)$`)

// panelPagePath turns /domains/log/example.com?page=2 into /domains/log/*, so the same page counts once whatever domain, file or id it was opened for
func panelPagePath(uri, user string) string {
	path, _, _ := strings.Cut(uri, "?")
	for _, prefix := range panelFilePaths {
		if strings.HasPrefix(path, prefix) && len(path) > len(prefix) {
			return prefix + "*"
		}
	}
	segs := strings.Split(path, "/")
	// segs[0] is empty and segs[1] is always the page itself
	for i := 2; i < len(segs); i++ {
		s := segs[i]
		named := user != "-" && (s == user || strings.HasPrefix(s, user+"_"))
		// a dot or @ is a domain, email or version, except in our own .json endpoints
		dotted := strings.ContainsAny(s, ".@") && !strings.HasSuffix(s, ".json")
		if named || dotted || panelIDRe.MatchString(s) {
			segs[i] = "*"
		}
	}
	return strings.Join(segs, "/")
}
