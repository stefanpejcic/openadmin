package handlers

import (
	"database/sql"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/webtemplates"
)

// per domain access logs live in <dir>/<domain>/access.log
var AccessLogsDir = "/var/log/caddy/domlogs"

// only decides if the Show all N rows checkbox shows, doesn't cap what show_all returns
const AccessLogTotalAllowedForShowAll = 10000

// AccessLogPageSize is the page size used when not showing all rows.
const AccessLogPageSize = 1000

// AccessLogs bundles the /domains/log handlers.
type AccessLogs struct {
	MySQL    *sql.DB
	Sessions *auth.Manager
}

// clampSlice counts negative positions from the end, page=0 gives a negative start
func clampSlice(logs []map[string]interface{}, start, end int) []map[string]interface{} {
	n := len(logs)
	norm := func(i int) int {
		if i < 0 {
			i += n
			if i < 0 {
				i = 0
			}
		}
		if i > n {
			i = n
		}
		return i
	}
	s, e := norm(start), norm(end)
	if s >= e {
		return []map[string]interface{}{}
	}
	return logs[s:e]
}

// accessLogFile is the domain's current log, the last rotated one for day "previous", or an older one by its name
func accessLogFile(domain, day string) string {
	name := "access.log"
	switch day {
	case "":
	case "previous":
		name += ".1"
	default:
		name = filepath.Base(day)
	}
	return filepath.Join(AccessLogsDir, domain, name)
}

// accessLogDay keeps ?day= only when it's a rotated log this domain has
func accessLogDay(day string, older []os.FileInfo) string {
	if day == "previous" || day == "access.log.1" {
		return "previous"
	}
	for _, info := range older {
		if info.Name() == day {
			return day
		}
	}
	return ""
}

// olderLogOption is one older log in the select, access.log.1 has its own button
type olderLogOption struct{ Name, Label string }

func olderLogOptions(older []os.FileInfo) []olderLogOption {
	var out []olderLogOption
	for _, info := range older {
		if info.Name() != "access.log.1" {
			out = append(out, olderLogOption{info.Name(), "until " + info.ModTime().UTC().Format("Jan 2 15:04") + ", " + humanSize(info.Size())})
		}
	}
	return out
}

func hasLog(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Size() > 0
}

// accessLogPage is everything the page of one log shows
type accessLogPage struct {
	accessLogFilter
	accessLogScan
	Domain, File, Day, View string
	HasPrevious, ShowAll    bool
	Older                   []olderLogOption
	Page, TotalPages, From  int
	Rows                    []accessLogEntryRow
	Details                 []accessLogDetail
}

// URL keeps the log, search and view, for the status buttons and page links
func (p accessLogPage) URL(page int, status string) string {
	v := p.values(status)
	if page > 1 {
		v.Set("page", strconv.Itoa(page))
	}
	if len(v) == 0 {
		return "/domains/log/" + p.Domain
	}
	return "/domains/log/" + p.Domain + "?" + v.Encode()
}

// PreviousURL is the same search in the previous log
func (p accessLogPage) PreviousURL() string {
	p.Day = "previous"
	return p.URL(1, p.Status)
}

func (p accessLogPage) CanShowAll() bool {
	return p.ShowAll || (p.TotalPages > 1 && p.Matched() <= AccessLogTotalAllowedForShowAll)
}

func (p accessLogPage) To() int { return p.From + len(p.Rows) - 1 }

// ServeAccessLog handles GET /domains/log, GET /domains/log/ and GET /domains/log/{domain_name}.
func (h *AccessLogs) ServeAccessLog(w http.ResponseWriter, r *http.Request) {
	domainName := r.PathValue("domain_name")
	if domainName == "" {
		h.serveList(w, r)
		return
	}
	if !isDomain(domainName) {
		auth.AddFlash(w, r, h.Sessions, "Invalid domain name format.", "danger")
		http.Redirect(w, r, "/domains", http.StatusSeeOther)
		return
	}

	q := r.URL.Query()
	p := accessLogPage{Domain: domainName, HasPrevious: hasLog(accessLogFile(domainName, "previous"))}
	p.accessLogFilter = accessLogFilter{Status: accessLogStatus(q.Get("status")), IP: strings.TrimSpace(q.Get("ip")), Search: strings.TrimSpace(q.Get("q"))}
	older := olderAccessLogs(domainName)
	p.Older = olderLogOptions(older)
	p.Day = accessLogDay(q.Get("day"), older)
	if q.Get("view") == "raw" {
		p.View = "raw"
	}
	p.File = accessLogFile(domainName, p.Day)

	scan, err := scanAccessLog(p.File, p.accessLogFilter)
	// a missing current log still opens the page when there are older ones to pick
	openAnyway := os.IsNotExist(err) && (p.Day != "" || len(older) > 0)
	if err != nil && !openAnyway {
		msg := "Error reading log file: " + err.Error()
		if os.IsNotExist(err) {
			msg = "Log file not found for domain " + domainName + "."
		}
		_ = auth.AddFlash(w, r, h.Sessions, msg, "error")
		http.Redirect(w, r, "/domains/log", http.StatusSeeOther)
		return
	}
	p.accessLogScan = scan

	perPage := AccessLogPageSize
	if p.ShowAll = q.Get("show_all") == "true" && scan.Matched() <= AccessLogTotalAllowedForShowAll; p.ShowAll {
		perPage = max(scan.Matched(), 1)
	}
	p.TotalPages = max(1, (scan.Matched()+perPage-1)/perPage)
	p.Page, _ = strconv.Atoi(q.Get("page"))
	p.Page = min(max(p.Page, 1), p.TotalPages)
	p.From = (p.Page-1)*perPage + 1
	p.Rows, p.Details = readAccessLogRows(p.File, domainName, scan.newest(p.From-1, perPage))

	_ = webtemplates.Render(w, "domains_logs.html", mergeChrome(map[string]interface{}{
		"DomainName": domainName,
		"Log":        p,
		"CSRFToken":  csrf.Token(r),
		"Flashes":    auth.PopFlashes(w, r, h.Sessions),
	}, r, domainName+" Access Log"))
}

// ServeRaw handles GET /domains/log/{domain_name}/raw, the log as it is on disk
func (h *AccessLogs) ServeRaw(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain_name")
	if !isDomain(domain) {
		http.Error(w, "Invalid domain name format.", http.StatusBadRequest)
		return
	}
	path := accessLogFile(domain, accessLogDay(r.URL.Query().Get("day"), olderAccessLogs(domain)))
	f, err := os.Open(path)
	if err != nil {
		http.Error(w, "Log file not found.", http.StatusNotFound)
		return
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		http.Error(w, "Log file not found.", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	if strings.HasSuffix(path, ".gz") {
		w.Header().Set("Content-Type", "application/gzip")
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+domain+"-"+filepath.Base(path)+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, "", info.ModTime(), f)
}
