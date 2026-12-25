// This file implements the /domains/log table: every domain with the size and age of its access log, from file info only since the logs can be huge.
package handlers

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/paneldb"
	"openadmin/internal/webtemplates"
)

const accessLogsPerPage = 100

type accessLogRow struct {
	Domain string
	Owner  string
	Size   int64
	Last   time.Time

	// only filled for the rows on the page
	SizeText, LastText, LastAgo string
	Older                       int
	OlderText                   string
	HasPrevious                 bool
}

// BulkSkip lists the actions with nothing to do for this domain
func (r accessLogRow) BulkSkip() string {
	var skip []string
	if r.Older == 0 {
		skip = append(skip, "older")
	}
	if r.Last.IsZero() {
		skip = append(skip, "current")
	}
	return strings.Join(skip, ",")
}

var accessLogSortKeys = map[string]bool{"domain": true, "owner": true, "size": true, "last": true}

// diskSize skips holes, a log emptied while caddy writes to it can look far bigger than it is
func diskSize(info os.FileInfo) int64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return min(info.Size(), st.Blocks*512)
	}
	return info.Size()
}

// statAccessLog leaves Last empty for an empty log, its time is only when it was rotated
func statAccessLog(row *accessLogRow) {
	info, err := os.Stat(filepath.Join(AccessLogsDir, row.Domain, "access.log"))
	if err != nil || info.Size() == 0 {
		return
	}
	row.Size, row.Last = diskSize(info), info.ModTime()
}

// fillAccessLogRow adds the texts and the rotated logs
func fillAccessLogRow(row *accessLogRow, now time.Time) {
	if !row.Last.IsZero() {
		row.SizeText = humanSize(row.Size)
		row.LastText, row.LastAgo = row.Last.Format("2006-01-02 15:04:05"), humanizeAgo(row.Last, now)
	}
	row.HasPrevious = hasLog(accessLogFile(row.Domain, "previous"))
	var size int64
	for _, info := range olderAccessLogs(row.Domain) {
		row.Older++
		size += diskSize(info)
	}
	if row.Older > 0 {
		row.OlderText = humanSize(size)
	}
}

// olderAccessLogs are the rotated logs, access.log.1 and .gz from logrotate and access-<date>.log.gz from caddy
func olderAccessLogs(domain string) []os.FileInfo {
	entries, _ := os.ReadDir(filepath.Join(AccessLogsDir, domain))
	var out []os.FileInfo
	for _, e := range entries {
		if e.Name() == "access.log" || !strings.HasPrefix(e.Name(), "access") {
			continue
		}
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() {
			out = append(out, info)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ModTime().After(out[j].ModTime()) })
	return out
}

func sortAccessLogRows(rows []accessLogRow, col, direction string) {
	less := map[string]func(a, b accessLogRow) bool{
		"domain": func(a, b accessLogRow) bool { return a.Domain < b.Domain },
		"owner":  func(a, b accessLogRow) bool { return stripSuspendedPrefix(a.Owner) < stripSuspendedPrefix(b.Owner) },
		"size":   func(a, b accessLogRow) bool { return a.Size < b.Size },
		"last":   func(a, b accessLogRow) bool { return a.Last.Before(b.Last) },
	}[col]
	if less != nil {
		sortBy(rows, direction, less)
	}
}

func (h *AccessLogs) serveList(w http.ResponseWriter, r *http.Request) {
	domains, err := paneldb.GetAllDomains(h.MySQL)
	q := r.URL.Query()
	query := strings.TrimSpace(q.Get("q"))
	needle := strings.ToLower(query)

	rows := []accessLogRow{}
	for _, d := range domains {
		var row accessLogRow
		row.Domain, _ = d["domain_url"].(string)
		row.Owner, _ = d["username"].(string)
		if !isDomain(row.Domain) || !strings.Contains(strings.ToLower(row.Domain+" "+stripSuspendedPrefix(row.Owner)), needle) {
			continue
		}
		rows = append(rows, row)
	}

	sortCol, sortDirection := readSort(r, accessLogSortKeys)
	byFile := sortCol == "size" || sortCol == "last"
	if byFile {
		for i := range rows {
			statAccessLog(&rows[i])
		}
	}
	sortAccessLogRows(rows, "domain", "asc")
	sortAccessLogRows(rows, sortCol, sortDirection)

	matched := len(rows)
	totalPages := max(1, (matched+accessLogsPerPage-1)/accessLogsPerPage)
	page, _ := strconv.Atoi(q.Get("page"))
	page = min(max(page, 1), totalPages)
	rows = rows[(page-1)*accessLogsPerPage : min(page*accessLogsPerPage, matched)]
	now := time.Now()
	for i := range rows {
		if !byFile {
			statAccessLog(&rows[i])
		}
		fillAccessLogRow(&rows[i], now)
	}

	sortExtra := map[string][]string{}
	if query != "" {
		sortExtra["q"] = []string{query}
	}
	pageURL := func(p int) string {
		v := url.Values{}
		if query != "" {
			v.Set("q", query)
		}
		if sortCol != "" {
			v.Set("sort", sortCol)
			v.Set("direction", sortDirection)
		}
		v.Set("page", strconv.Itoa(p))
		return "/domains/log?" + v.Encode()
	}

	_ = webtemplates.Render(w, "domains_logs_list.html", mergeChrome(map[string]interface{}{
		"Rows":          rows,
		"MySQLIsDown":   err != nil,
		"Query":         query,
		"Matched":       matched,
		"Page":          page,
		"TotalPages":    totalPages,
		"PrevURL":       pageURL(page - 1),
		"NextURL":       pageURL(page + 1),
		"SortCol":       sortCol,
		"SortDirection": sortDirection,
		"SortExtra":     sortExtra,
		"BulkActions":   AccessLogsBulkActions(),
		"CSRFToken":     csrf.Token(r),
		"Flashes":       auth.PopFlashes(w, r, h.Sessions),
	}, r, "Access logs"))
}

// AccessLogsBulkActions are the /domains/log bulk actions, the page of a domain has the same two as buttons
func AccessLogsBulkActions() []webtemplates.BulkAction {
	return []webtemplates.BulkAction{
		{Key: "older", Icon: "trash", Danger: true, Label: "Delete older logs", Confirm: "Delete the older logs of the selected domains? Statistics can't include those days anymore."},
		{Key: "current", Icon: "file-x", Danger: true, Label: "Empty current log", Confirm: "Empty the current log of the selected domains? Their users don't see these requests anymore and the usage on Rate limiting starts over."},
	}
}

// clearAccessLogs deletes the rotated logs or empties the current one, caddy has that open so it can't be deleted
func clearAccessLogs(domain, action string) BulkResult {
	res := BulkResult{Item: domain}
	if !isDomain(domain) {
		res.Message = "Invalid domain."
		return res
	}
	var freed int64
	switch action {
	case "older":
		older := olderAccessLogs(domain)
		if len(older) == 0 {
			res.Message = "No older logs."
			return res
		}
		for _, info := range older {
			if err := os.Remove(filepath.Join(AccessLogsDir, domain, info.Name())); err != nil && !os.IsNotExist(err) {
				res.Message = "Could not delete " + info.Name() + "."
				return res
			}
			freed += diskSize(info)
		}
		res.OK, res.Message = true, "Older logs deleted, "+humanSize(freed)+" freed."
	case "current":
		path := accessLogFile(domain, "")
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			res.Message = "The current log is already empty."
			return res
		}
		if err := os.Truncate(path, 0); err != nil {
			res.Message = "Could not empty the current log."
			return res
		}
		res.OK, res.Message = true, "Current log emptied, "+humanSize(diskSize(info))+" freed."
	default:
		res.Message = "Unknown action."
	}
	return res
}

func accessLogsBulkBatch(action, value string, items []string) ([]BulkResult, bool) {
	results := make([]BulkResult, len(items))
	for i, d := range items {
		results[i] = clearAccessLogs(d, action)
	}
	return results, true
}

func accessLogsBulkRoute(action, value, domain string) (*BulkCall, BulkResult) {
	return BulkSkip("Unknown bulk action.")
}

// HandleClear handles POST /domains/log/{domain_name}
func (h *AccessLogs) HandleClear(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain_name")
	res := clearAccessLogs(domain, r.PostFormValue("action"))
	kind, back := "error", "/domains/log"
	if res.OK {
		kind = "success"
	}
	if isDomain(domain) && (hasLog(accessLogFile(domain, "")) || hasLog(accessLogFile(domain, "previous"))) {
		back += "/" + domain
	}
	_ = auth.AddFlash(w, r, h.Sessions, domain+": "+res.Message, kind)
	http.Redirect(w, r, back, http.StatusSeeOther)
}
