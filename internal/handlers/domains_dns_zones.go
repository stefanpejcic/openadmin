package handlers

import (
	"bytes"
	"database/sql"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/paneldb"
	"openadmin/internal/podman"
	"openadmin/internal/safefile"
	"openadmin/internal/webtemplates"
)

// DNSZoneEditor bundles the /domains/dns handlers.
type DNSZoneEditor struct {
	MySQL    *sql.DB
	Sessions *auth.Manager
}

// BindZonesDir is the BIND zone files directory (/etc/bind/zones).
var BindZonesDir = "/etc/bind/zones"

// where zone backups go
var DNSZoneBackupDir = "/tmp"

// podmanExecCapture returns stdout, stderr and exit code, nonzero exit isn't an error, err is only for failing to run at all, used by the DNS and Caddy editors
func podmanExecCapture(context string, args ...string) (stdout, stderr string, exitCode int, err error) {
	cmd, cmdErr := podman.Command(context, args...)
	if cmdErr != nil {
		return "", "", 0, cmdErr
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	runErr := cmd.Run()
	if runErr != nil {
		if exitErr, ok := runErr.(*exec.ExitError); ok {
			return outBuf.String(), errBuf.String(), exitErr.ExitCode(), nil
		}
		return outBuf.String(), errBuf.String(), 0, runErr
	}
	return outBuf.String(), errBuf.String(), 0, nil
}

// podmanFireAndForgetRun only errors when the command can't run, exit code is ignored since nobody checks it
func podmanFireAndForgetRun(context string, args ...string) error {
	cmd, err := podman.Command(context, args...)
	if err != nil {
		return err
	}
	if runErr := cmd.Run(); runErr != nil {
		if _, ok := runErr.(*exec.ExitError); ok {
			return nil
		}
		return runErr
	}
	return nil
}

// an unreadable parent dir counts as not there
func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// copyFileWithMode copies content and permission bits
func copyFileWithMode(src, dst string) error {
	data, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	mode := os.FileMode(0644)
	if info, statErr := os.Stat(src); statErr == nil {
		mode = info.Mode()
	}
	return safefile.Write(dst, data, mode)
}

// a resource record line: "name TTL IN TYPE" or an indented "IN TYPE" continuing the previous name
var zoneRecordRe = regexp.MustCompile(`(?m)^[^;$\s][^;\n]*\sIN\s+[A-Z]+\s|^[ \t]+[^;\n]*\bIN\s+[A-Z]+\s`)

// addZoneSummary adds whether the domain's zone file exists, its record count and when it last changed, for the zone list
func addZoneSummary(row paneldb.RowMap, domain string) {
	row["zone_exists"] = false
	if !isDomain(domain) {
		return
	}
	path := filepath.Join(BindZonesDir, domain+".zone")
	info, err := os.Stat(path)
	if err != nil || info.IsDir() {
		return
	}
	row["zone_exists"] = true
	row["zone_modified"] = info.ModTime()
	// zone files are small, skip counting anything unusually large
	if info.Size() < 1<<20 {
		if b, err := os.ReadFile(path); err == nil {
			row["zone_records"] = len(zoneRecordRe.FindAll(b, -1))
		}
	}
}

var dnsZoneSortKeys = map[string]bool{"domain": true, "owner": true, "zone": true, "records": true, "changed": true}

// sortDNSZoneRows leaves the order alone without a column, zone, records and changed need addZoneSummary first
func sortDNSZoneRows(rows []paneldb.RowMap, col, direction string) {
	str := func(row paneldb.RowMap, key string) string {
		s, _ := row[key].(string)
		return strings.ToLower(stripSuspendedPrefix(s))
	}
	// a domain with no zone file goes below one with 0 records
	records := func(row paneldb.RowMap) int {
		if row["zone_exists"] != true {
			return -1
		}
		n, _ := row["zone_records"].(int)
		return n
	}
	changed := func(row paneldb.RowMap) time.Time {
		t, _ := row["zone_modified"].(time.Time)
		return t
	}
	less := map[string]func(a, b paneldb.RowMap) bool{
		"domain":  func(a, b paneldb.RowMap) bool { return str(a, "domain_url") < str(b, "domain_url") },
		"owner":   func(a, b paneldb.RowMap) bool { return str(a, "username") < str(b, "username") },
		"zone":    func(a, b paneldb.RowMap) bool { return boolLess(a["zone_exists"] == true, b["zone_exists"] == true) },
		"records": func(a, b paneldb.RowMap) bool { return records(a) < records(b) },
		"changed": func(a, b paneldb.RowMap) bool { return changed(a).Before(changed(b)) },
	}[col]
	if less != nil {
		sortBy(rows, direction, less)
	}
}

// latestBackupFile is the last match by name, the newest since names end in YYYYMMDDHHMMSS
func latestBackupFile(pattern string) (string, bool) {
	matches, err := filepath.Glob(pattern)
	if err != nil || len(matches) == 0 {
		return "", false
	}
	sort.Sort(sort.Reverse(sort.StringSlice(matches)))
	return matches[0], true
}

// swapped in tests so podman and named-checkzone never run
var dnsZoneValidateRun = func(domainName, zonePath string) (stdout, stderr string, exitCode int, err error) {
	return podmanExecCapture("default", "exec", "openpanel_dns", "named-checkzone", domainName, zonePath)
}

// fire and forget rndc reload through podman exec, callers ignore the result, swapped in tests
var dnsZoneReloadRun = func() error {
	return podmanFireAndForgetRun("default", "exec", "openpanel_dns", "rndc", "reload")
}

// ServeEditDNSZone handles GET /domains/dns, GET /domains/dns/{domain_name} and POST /domains/dns/{domain_name}.
func (h *DNSZoneEditor) ServeEditDNSZone(w http.ResponseWriter, r *http.Request) {
	domainName := r.PathValue("domain_name")

	scope := scopeFor(r, h.MySQL)
	if domainName == "" {
		domains, err := paneldb.GetAllDomains(h.MySQL)
		mysqlIsDown := err != nil
		if mysqlIsDown {
			domains = nil
		}
		domains = filterRows(scope, domains, func(row paneldb.RowMap) bool {
			u, _ := row["domain_url"].(string)
			return scope.AllowsDomain(u)
		})
		sortCol, sortDirection := readSort(r, dnsZoneSortKeys)
		byFile := sortCol == "zone" || sortCol == "records" || sortCol == "changed"
		addSummaries := func(rows []paneldb.RowMap) {
			for _, row := range rows {
				u, _ := row["domain_url"].(string)
				addZoneSummary(row, u)
			}
		}
		if byFile {
			addSummaries(domains)
		}
		sortDNSZoneRows(domains, sortCol, sortDirection)
		domains, pager := pageRows(r, domains, func(row paneldb.RowMap) string { return rowText(row, "domain_url", "username") }, nil)
		if !byFile {
			addSummaries(domains)
		}
		for _, row := range domains {
			u, _ := row["domain_url"].(string)
			row["bulk_skip"] = dnsZoneBulkSkip(u, row["zone_exists"] == true)
		}
		webtemplates.Render(w, "domains_dns_zone_editor.html", mergeChrome(map[string]interface{}{
			"Domains":       domains,
			"BulkActions":   DNSZonesBulkActions(),
			"Pager":         pager,
			"SortCol":       sortCol,
			"SortDirection": sortDirection,
			"MySQLIsDown":   mysqlIsDown,
			"DomainName":    "",
			"CSRFToken":     csrf.Token(r),
			"Flashes":       auth.PopFlashes(w, r, h.Sessions),
		}, r, "DNS zone editor"))
		return
	}

	if !isDomain(domainName) {
		auth.AddFlash(w, r, h.Sessions, "Invalid domain name format.", "danger")
		http.Redirect(w, r, "/domains/dns", http.StatusSeeOther)
		return
	}
	if !scope.AllowsDomain(domainName) {
		auth.AddFlash(w, r, h.Sessions, "Domain "+domainName+" is not owned by one of your users.", "danger")
		http.Redirect(w, r, "/domains/dns", http.StatusSeeOther)
		return
	}

	bindFilePath := filepath.Join(BindZonesDir, domainName+".zone")
	backupGlobPattern := filepath.Join(DNSZoneBackupDir, domainName+".zone.backup_*")

	var tmpFileContent string
	var hasTmpFileContent bool
	if latest, ok := latestBackupFile(backupGlobPattern); ok {
		if content, err := os.ReadFile(latest); err == nil {
			tmpFileContent = string(content)
			hasTmpFileContent = true
		}
	}

	if r.Method == http.MethodPost {
		r.ParseForm()
		bindContentForm := unixNewlines(r.PostFormValue("bind_content"))
		timestamp := dnsZoneBackupTimestamp()
		backupFilePath := filepath.Join(DNSZoneBackupDir, domainName+".zone.backup_"+timestamp)

		procErr := func() error {
			if fileExists(bindFilePath) {
				if err := copyFileWithMode(bindFilePath, backupFilePath); err != nil {
					return err
				}
			}
			if err := safefile.Write(bindFilePath, []byte(bindContentForm), 0644); err != nil {
				return err
			}

			zonePath := filepath.Join(BindZonesDir, domainName+".zone")
			stdout, stderr, exitCode, verr := dnsZoneValidateRun(domainName, zonePath)
			if verr != nil {
				return verr
			}
			if exitCode == 0 {
				if rerr := dnsZoneReloadRun(); rerr != nil {
					return rerr
				}
				auth.AddFlash(w, r, h.Sessions, "Zone file for "+domainName+" saved successfully and DNS service reloaded.", "success")
				if fileExists(backupFilePath) {
					if err := os.Remove(backupFilePath); err != nil {
						return err
					}
				}
				return nil
			}

			// Validation failed: revert.
			if fileExists(backupFilePath) {
				if err := copyFileWithMode(backupFilePath, bindFilePath); err != nil {
					return err
				}
			}
			// named-checkzone reports zone errors on stdout
			_ = auth.AddFlash(w, r, h.Sessions, "Zone file validation failed. Changes reverted. Error: "+strings.TrimSpace(stdout+" "+stderr), "error")
			return nil
		}()

		if procErr != nil {
			// the restored flash shows even when there was no backup to restore, known quirk left as is
			var copyErr error
			if fileExists(backupFilePath) {
				copyErr = copyFileWithMode(backupFilePath, bindFilePath)
			}
			if copyErr == nil {
				auth.AddFlash(w, r, h.Sessions, "Error occurred, original zone file restored. Exception: "+procErr.Error(), "error")
			} else {
				auth.AddFlash(w, r, h.Sessions, "Critical error: could not restore backup! Exception: "+copyErr.Error(), "error")
			}
		}
	}

	var bindContent string
	if fileExists(bindFilePath) {
		content, err := os.ReadFile(bindFilePath)
		if err == nil {
			bindContent = string(content)
		}
	} else {
		auth.AddFlash(w, r, h.Sessions, "Error reading DNS zone file for "+domainName+".", "error")
		bindContent = ""
	}

	webtemplates.Render(w, "domains_dns_zone_editor.html", mergeChrome(map[string]interface{}{
		"Domains":           nil,
		"DomainName":        domainName,
		"BindContent":       bindContent,
		"TmpFileContent":    tmpFileContent,
		"HasTmpFileContent": hasTmpFileContent,
		"CSRFToken":         csrf.Token(r),
		"Flashes":           auth.PopFlashes(w, r, h.Sessions),
	}, r, "DNS zone editor"))
}

// defaultBackupTimestamp is now as YYYYMMDDHHMMSS, used by the DNS and Caddy editors
func defaultBackupTimestamp() string {
	return time.Now().Format("20060102150405")
}

// swapped in tests for a fixed backup name
var dnsZoneBackupTimestampRun = defaultBackupTimestamp

func dnsZoneBackupTimestamp() string { return dnsZoneBackupTimestampRun() }
