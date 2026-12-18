// This file implements the JSON REST API's raw-domain-file routes: viewing/
// replacing a domain's per-domain Caddy config snippet (validated and
// reloaded on save, like the DNS zone editor's flow in api_dns.go), viewing/
// replacing a user's raw webserver vhost file (restarted on save), and
// viewing/updating the default nginx/apache/varnish/caddy domain file
// templates used for new domains. Each reuses the same on-disk paths and
// podman plumbing as its HTML admin-page equivalent (domains_caddy_files.go,
// domains_vhost_files.go, domain_templates.go) -- only the response shape
// differs.
package handlers

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
)

// APIDomainFiles holds the /api/domains caddy, vhost and template handlers
type APIDomainFiles struct {
	MySQL *sql.DB
}


// ServeDomainCaddyConfig handles GET/POST /api/domains/{domain_name}/caddy.
func (a *APIDomainFiles) ServeDomainCaddyConfig(w http.ResponseWriter, r *http.Request) {
	domainName := r.PathValue("domain_name")
	if !isDomain(domainName) {
		writeJSONError(w, http.StatusBadRequest, "Invalid domain name.")
		return
	}
	bindFilePath := filepath.Join(CaddyDomainsConfDir, domainName+".conf")

	if r.Method == http.MethodPost {
		var body map[string]interface{}
		if !apiDecodeJSONBody(r, &body) {
			writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
			return
		}
		contentVal, hasContent := body["content"]
		if !hasContent || contentVal == nil {
			writeJSONError(w, http.StatusBadRequest, "content is required")
			return
		}
		bindContent, isString := contentVal.(string)

		timestamp := caddyBackupTimestampRun()
		backupFilePath := filepath.Join(CaddyFileBackupDir, domainName+".conf.backup_"+timestamp)

		// any failure in backup/write/validate below, revert included, is a 500 with the error text, these three track which one happened
		var stderrOut string
		var crashErr error
		validationFailed := false

		func() {
			if !isString {
				crashErr = fmt.Errorf("write() argument must be str")
				return
			}
			if fileExists(bindFilePath) {
				if err := copyFileWithMode(bindFilePath, backupFilePath); err != nil {
					crashErr = err
					return
				}
			}
			if err := os.WriteFile(bindFilePath, []byte(bindContent), 0644); err != nil {
				crashErr = err
				return
			}

			_, stderr, exitCode, verr := caddyValidateRun()
			if verr != nil {
				crashErr = verr
				return
			}
			if exitCode == 0 {
				// a failed reload still counts as a saved file
				_ = caddyReloadRun()
				if fileExists(backupFilePath) {
					_ = os.Remove(backupFilePath)
				}
				return
			}

			stderrOut = stderr
			validationFailed = true
			if fileExists(backupFilePath) {
				if err := copyFileWithMode(backupFilePath, bindFilePath); err != nil {
					crashErr = err
				}
			}
		}()

		if crashErr != nil {
			writeJSONStatus(w, http.StatusInternalServerError, map[string]interface{}{"success": false, "error": crashErr.Error()})
			return
		}
		if validationFailed {
			writeJSONStatus(w, http.StatusBadRequest, map[string]interface{}{
				"success": false,
				"error":   fmt.Sprintf("Caddyfile validation failed. Changes were reverted. Error: %s", stderrOut),
			})
			return
		}
		writeJSON(w, map[string]interface{}{
			"success": true,
			"message": fmt.Sprintf("Caddyfile for domain %s saved successfully and reloaded.", domainName),
		})
		return
	}

	if !fileExists(bindFilePath) {
		writeJSONError(w, http.StatusNotFound, fmt.Sprintf("Caddy file for domain %s not found", domainName))
		return
	}
	content, err := os.ReadFile(bindFilePath)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]interface{}{"domain": domainName, "content": string(content)})
}

// ServeDomainVHostConfig handles GET/POST /api/domains/{domain_name}/vhost/{username}.
func (a *APIDomainFiles) ServeDomainVHostConfig(w http.ResponseWriter, r *http.Request) {
	domainName := r.PathValue("domain_name")
	username := r.PathValue("username")
	// PathValue decodes %2F, so without this ../ in the domain wrote any .conf file on the server
	if !isDomain(domainName) {
		writeJSONError(w, http.StatusBadRequest, "Invalid domain name.")
		return
	}
	if !scopeFor(r, a.MySQL).AllowsDomain(domainName) {
		writeJSONError(w, http.StatusForbidden, "Forbidden: domain is not owned by one of your users")
		return
	}

	context, err := queryContextByUsername(a.MySQL, username)
	if errors.Is(err, sql.ErrNoRows) {
		writeJSONError(w, http.StatusNotFound, "No context found for user")
		return
	}
	// any other lookup error leaves context empty, the path then doesn't exist and we get the same file not found

	bindFilePath := filepath.Join(VHostHomeDir, context, "docker-data", "volumes", context+"_webserver_data", "_data", domainName+".conf")

	if r.Method == http.MethodPost {
		var body map[string]interface{}
		if !apiDecodeJSONBody(r, &body) {
			writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
			return
		}
		contentVal, hasContent := body["content"]
		if !hasContent || contentVal == nil {
			writeJSONError(w, http.StatusBadRequest, "content is required")
			return
		}
		bindContent, isString := contentVal.(string)

		if !isString {
			writeJSONStatus(w, http.StatusInternalServerError, map[string]interface{}{"success": false, "error": "write() argument must be str"})
			return
		}
		webserver := getWebserverFor(context)
		action, saved, err := saveWebserverFile(bindFilePath, bindContent, context, webserver)
		var rejected *webserverConfigError
		if errors.As(err, &rejected) {
			writeJSONStatus(w, http.StatusBadRequest, map[string]interface{}{
				"success": false,
				"error":   fmt.Sprintf("%s configuration test failed. Changes were reverted. Error: %s", webserver, rejected.Out),
			})
			return
		}
		if !saved {
			writeJSONStatus(w, http.StatusInternalServerError, map[string]interface{}{"success": false, "error": err.Error()})
			return
		}
		if err != nil {
			// a failed reload or restart still counts as a saved file
			writeJSON(w, map[string]interface{}{
				"success": true,
				"message": fmt.Sprintf("VirtualHosts file for %s saved successfully, but %s could not be reloaded: %v", domainName, webserver, err),
			})
			return
		}
		writeJSON(w, map[string]interface{}{
			"success": true,
			"message": fmt.Sprintf("VirtualHosts file for %s saved successfully and %s %s.", domainName, webserver, action),
		})
		return
	}

	if !fileExists(bindFilePath) {
		writeJSONError(w, http.StatusNotFound, fmt.Sprintf("VirtualHosts file for domain %s not found", domainName))
		return
	}
	content, err := os.ReadFile(bindFilePath)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, map[string]interface{}{"domain": domainName, "content": string(content)})
}

// ServeDomainFileTemplates handles GET/POST /api/domains/file-templates.
func (a *APIDomainFiles) ServeDomainFileTemplates(w http.ResponseWriter, r *http.Request) {
	serveAPITemplateFiles(w, r, domainTemplateFieldOrder)
}

// ServeVhostTemplates handles GET/POST /api/domains/vhost-templates.
func (a *APIDomainFiles) ServeVhostTemplates(w http.ResponseWriter, r *http.Request) {
	serveAPITemplateFiles(w, r, vhostTemplateFieldOrder)
}

func serveAPITemplateFiles(w http.ResponseWriter, r *http.Request, keys []string) {
	if r.Method == http.MethodPost {
		var body map[string]interface{}
		if !apiDecodeJSONBody(r, &body) {
			writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
			return
		}
		for _, key := range keys {
			v, present := body[key]
			if !present || v == nil {
				continue
			}
			s, isString := v.(string)
			if !isString {
				writeJSONError(w, http.StatusBadRequest, key+" must be a string")
				return
			}
			os.WriteFile(domainTemplateFilePaths[key], []byte(s), 0644)
		}
		writeJSON(w, map[string]interface{}{"success": true, "message": "Templates updated successfully!"})
		return
	}

	fileContents := make(map[string]string, len(keys))
	for _, key := range keys {
		content, err := readFileOrEmpty(domainTemplateFilePaths[key])
		if err != nil {
			http.Error(w, "Internal Server Error", http.StatusInternalServerError)
			return
		}
		fileContents[key] = content
	}
	writeJSON(w, fileContents)
}
