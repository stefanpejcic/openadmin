package handlers

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/paneldb"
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

// filterAccessLog keeps entries with this status and client IP, empty means any
func filterAccessLog(logs []map[string]interface{}, status, ip string) []map[string]interface{} {
	if status == "" && ip == "" {
		return logs
	}
	out := []map[string]interface{}{}
	for _, e := range logs {
		if status != "" && fmt.Sprint(e["status"]) != status {
			continue
		}
		if ip != "" {
			req, _ := e["request"].(map[string]interface{})
			if req == nil || fmt.Sprint(req["client_ip"]) != ip {
				continue
			}
		}
		out = append(out, e)
	}
	return out
}

// ServeAccessLog handles GET /domains/log, GET /domains/log/ and GET /domains/log/{domain_name}.
func (h *AccessLogs) ServeAccessLog(w http.ResponseWriter, r *http.Request) {
	domainName := r.PathValue("domain_name")

	if domainName == "" {
		domains, err := paneldb.GetAllDomains(h.MySQL)
		mysqlIsDown := err != nil
		if mysqlIsDown {
			domains = nil
		}
		webtemplates.Render(w, "domains_logs.html", mergeChrome(map[string]interface{}{
			"Domains":     domains,
			"MySQLIsDown": mysqlIsDown,
			"DomainName":  "",
			"JSONLogs":    nil,
			"CSRFToken":   csrf.Token(r),
			"Flashes":     auth.PopFlashes(w, r, h.Sessions),
		}, r, "Access Logs"))
		return
	}

	if !isDomain(domainName) {
		auth.AddFlash(w, r, h.Sessions, "Invalid domain name format.", "danger")
		http.Redirect(w, r, "/domains", http.StatusSeeOther)
		return
	}

	logFilePath := filepath.Join(AccessLogsDir, domainName, "access.log")

	info, statErr := os.Stat(logFilePath)
	if statErr != nil {
		auth.AddFlash(w, r, h.Sessions, "Log file not found for domain "+domainName+".", "error")
		http.Redirect(w, r, "/domains/log", http.StatusSeeOther)
		return
	}

	if info.Size() == 0 {
		auth.AddFlash(w, r, h.Sessions, "Log file for domain "+domainName+" is empty.", "info")
		http.Redirect(w, r, "/domains/log", http.StatusSeeOther)
		return
	}

	content, readErr := os.ReadFile(logFilePath)
	if readErr != nil {
		auth.AddFlash(w, r, h.Sessions, "Error reading log file: "+readErr.Error(), "danger")
		http.Redirect(w, r, "/domains/log", http.StatusSeeOther)
		return
	}

	// a broken line flashes an error and redirects instead of crashing
	lines := strings.Split(strings.TrimRight(string(content), "\n"), "\n")
	jsonLogs := make([]map[string]interface{}, 0, len(lines))
	for _, line := range lines {
		if line == "" {
			continue
		}
		var entry map[string]interface{}
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			auth.AddFlash(w, r, h.Sessions, "Error reading log file: "+err.Error(), "danger")
			http.Redirect(w, r, "/domains/log", http.StatusSeeOther)
			return
		}
		jsonLogs = append(jsonLogs, entry)
	}
	// newest first
	for i, j := 0, len(jsonLogs)-1; i < j; i, j = i+1, j-1 {
		jsonLogs[i], jsonLogs[j] = jsonLogs[j], jsonLogs[i]
	}

	// ?status= and ?ip= look through the whole log, the search box only sees the current page
	status, ip := strings.TrimSpace(r.URL.Query().Get("status")), strings.TrimSpace(r.URL.Query().Get("ip"))
	jsonLogs = filterAccessLog(jsonLogs, status, ip)
	filter := url.Values{}
	if status != "" {
		filter.Set("status", status)
	}
	if ip != "" {
		filter.Set("ip", ip)
	}
	filterQuery := ""
	if len(filter) > 0 {
		filterQuery = "&" + filter.Encode()
	}

	totalLogs := len(jsonLogs)
	showAll := r.URL.Query().Get("show_all") == "true"

	var itemsPerPage, totalPages int
	if showAll {
		itemsPerPage = totalLogs
		totalPages = 1
	} else {
		itemsPerPage = AccessLogPageSize
		totalPages = totalLogs / itemsPerPage
		if totalLogs%itemsPerPage != 0 {
			totalPages++
		}
	}

	page := 1
	if raw := r.URL.Query().Get("page"); raw != "" {
		if parsed, err := strconv.Atoi(raw); err == nil {
			page = parsed
		}
	}

	startIdx := (page - 1) * itemsPerPage
	endIdx := startIdx + itemsPerPage
	paginated := clampSlice(jsonLogs, startIdx, endIdx)

	webtemplates.Render(w, "domains_logs.html", mergeChrome(map[string]interface{}{
		"Domains":                     nil,
		"DomainName":                  domainName,
		"JSONLogs":                    paginated,
		"FilterStatus":                status,
		"FilterIP":                    ip,
		"FilterQuery":                 template.URL(filterQuery),
		"ShowAll":                     showAll,
		"CurrentPage":                 page,
		"ItemsPerPage":                itemsPerPage,
		"TotalPages":                  totalPages,
		"TotalLines":                  totalLogs,
		"TotalAllowedLinesForShowAll": AccessLogTotalAllowedForShowAll,
		"CSRFToken":                   csrf.Token(r),
		"Flashes":                     auth.PopFlashes(w, r, h.Sessions),
	}, r, domainName+" Access Log"))
}
