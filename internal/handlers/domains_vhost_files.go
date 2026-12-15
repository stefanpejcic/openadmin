// This file implements the per-domain VirtualHost file editor at
// /domains/vhost and /domains/vhost/<username>/<domain_name>. Structurally
// similar to the DNS zone editor and Caddy file editor (domains_dns_zones.go,
// domains_caddy_files.go), whose fileExists/podmanFireAndForgetRun helpers
// this file reuses -- but notably simpler: there is no validate-then-revert-
// on-failure step or backup/restore-from-tmp-file banner for this editor,
// so neither is implemented here.
package handlers

import (
	"bufio"
	"database/sql"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/paneldb"
	"openadmin/internal/webtemplates"
)

// VHostFileEditor bundles the /domains/vhost handlers.
type VHostFileEditor struct {
	MySQL    *sql.DB
	Sessions *auth.Manager
}

// home prefix for vhost bind paths and the context's .env
var VHostHomeDir = "/home"

// getWebserverFor reads WEB_SERVER from /home/<context>/.env, a missing .env returns the text ".env file not found." which then goes into the restart and the flash, old quirk kept
func getWebserverFor(context string) string {
	envPath := filepath.Join(VHostHomeDir, context, ".env")
	f, err := os.Open(envPath)
	if err != nil {
		return ".env file not found."
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		trimmed := strings.TrimSpace(scanner.Text())
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		idx := strings.Index(trimmed, "=")
		if idx < 0 {
			// a line without = is skipped, only a hand-broken .env has that
			continue
		}
		key := strings.TrimSpace(trimmed[:idx])
		if key == "WEB_SERVER" {
			value := strings.TrimSpace(trimmed[idx+1:])
			value = strings.Trim(value, `'"`)
			return value
		}
	}
	return ""
}

// ServeEditVHostFile handles GET /domains/vhost, GET /domains/vhost/{username}/{domain_name} and POST /domains/vhost/{username}/{domain_name}.
func (h *VHostFileEditor) ServeEditVHostFile(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	domainName := r.PathValue("domain_name")

	if domainName == "" || username == "" {
		domains, err := paneldb.GetAllDomains(h.MySQL)
		mysqlIsDown := err != nil
		if mysqlIsDown {
			domains = nil
		}
		webtemplates.Render(w, "domains_vhost_editor.html", mergeChrome(map[string]interface{}{
			"Domains":     domains,
			"MySQLIsDown": mysqlIsDown,
			"DomainName":  "",
			"CSRFToken":   csrf.Token(r),
			"Flashes":     auth.PopFlashes(w, r, h.Sessions),
		}, r, "Edit domain VirtualHosts file"))
		return
	}

	if !isDomain(domainName) {
		auth.AddFlash(w, r, h.Sessions, "Invalid domain name format.", "danger")
		http.Redirect(w, r, "/domains/vhost", http.StatusSeeOther)
		return
	}

	// "" on a DB error or missing user gives /home//docker-data/... which ends in the same file not found flash
	context, _ := queryContextByUsername(h.MySQL, username)
	bindFilePath := filepath.Join(VHostHomeDir, context, "docker-data", "volumes", context+"_webserver_data", "_data", domainName+".conf")

	if r.Method == http.MethodPost {
		r.ParseForm()
		bindContentForm := unixNewlines(r.PostFormValue("bind_content"))

		procErr := func() error {
			if err := os.WriteFile(bindFilePath, []byte(bindContentForm), 0644); err != nil {
				return err
			}
			webserver := getWebserverFor(context)
			if err := podmanFireAndForgetRun(context, "restart", webserver); err != nil {
				return err
			}
			auth.AddFlash(w, r, h.Sessions, "VirtualHosts file for "+domainName+" saved successfully and "+webserver+" restarted.", "success")
			return nil
		}()

		if procErr != nil {
			auth.AddFlash(w, r, h.Sessions, "Error saving VirtualHosts file for "+domainName+".", "error")
		}
	}

	var bindContent string
	if fileExists(bindFilePath) {
		content, err := os.ReadFile(bindFilePath)
		if err == nil {
			bindContent = string(content)
		}
	} else {
		auth.AddFlash(w, r, h.Sessions, "Error reading VirtualHosts file for domain "+domainName+".", "error")
		bindContent = ""
	}

	webtemplates.Render(w, "domains_vhost_editor.html", mergeChrome(map[string]interface{}{
		"Domains":     nil,
		"DomainName":  domainName,
		"BindContent": bindContent,
		"CSRFToken":   csrf.Token(r),
		"Flashes":     auth.PopFlashes(w, r, h.Sessions),
	}, r, "Edit domain VirtualHosts file"))
}
