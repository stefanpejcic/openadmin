package handlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"os/exec"
	"strings"

	"openadmin/internal/paneldb"
)

// APIDomains bundles the /api/domains handlers.
type APIDomains struct {
	MySQL *sql.DB
}

// apiRunCapture always returns stdout, stderr and the exit code
var apiRunCapture = func(args ...string) (stdout, stderr string, returncode int) {
	cmd := exec.Command(args[0], args[1:]...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return outBuf.String(), errBuf.String(), exitErr.ExitCode()
		}
		// never started, like a missing binary, -1 just means not a normal exit
		return outBuf.String(), errBuf.String(), -1
	}
	return outBuf.String(), errBuf.String(), 0
}

func writeAPIRunResult(w http.ResponseWriter, stdout, stderr string, returncode int) {
	writeJSON(w, map[string]interface{}{
		"stdout":     stdout,
		"stderr":     stderr,
		"returncode": returncode,
	})
}

// ServeDomains handles GET /api/domains.
func (a *APIDomains) ServeDomains(w http.ResponseWriter, r *http.Request) {
	domains, err := paneldb.GetAllDomains(a.MySQL)
	if err != nil || domains == nil {
		domains = []paneldb.RowMap{}
	}
	scope := scopeFor(r, a.MySQL)
	domains = filterRows(scope, domains, func(row paneldb.RowMap) bool {
		u, _ := row["domain_url"].(string)
		return scope.AllowsDomain(u)
	})
	writeJSON(w, map[string]interface{}{"domains": domains})
}

// HandleAddDomain handles POST /api/domains/new.
func (a *APIDomains) HandleAddDomain(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Username string `json:"username"`
		Domain   string `json:"domain"`
		Docroot  string `json:"docroot"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON body")
		return
	}

	if body.Docroot == "" && body.Domain != newOnionDomain {
		body.Docroot = "/var/www/html/" + body.Domain
	}

	if body.Username == "" || body.Domain == "" {
		writeJSONError(w, http.StatusBadRequest, "username and domain are required")
		return
	}
	if !scopeFor(r, a.MySQL).AllowsUser(body.Username) {
		writeJSONError(w, http.StatusForbidden, "Forbidden: you do not own this account")
		return
	}
	args := []string{"opencli", "domains-add", body.Domain, body.Username}
	if body.Docroot != "" {
		if errMsg := validateDocroot(body.Docroot); errMsg != "" {
			writeJSONError(w, http.StatusBadRequest, errMsg)
			return
		}
		args = append(args, "--docroot", body.Docroot)
	}

	stdout, stderr, returncode := apiRunCapture(args...)
	writeAPIRunResult(w, stdout, stderr, returncode)
}

var apiDomainActionMap = map[string]string{
	"suspend":   "domains-suspend",
	"unsuspend": "domains-unsuspend",
	"delete":    "domains-delete",
}

// HandleDomainAction handles POST /api/domains/{action}/{domain}.
func (a *APIDomains) HandleDomainAction(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	domain := r.PathValue("domain")

	if domain == "" {
		writeJSONError(w, http.StatusBadRequest, "domain is required")
		return
	}
	if !scopeFor(r, a.MySQL).AllowsDomain(domain) {
		writeJSONError(w, http.StatusForbidden, "Forbidden: domain is not owned by one of your users")
		return
	}

	cliCmd, ok := apiDomainActionMap[strings.ToLower(action)]
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "Invalid action. Use suspend, unsuspend, or delete")
		return
	}

	args := []string{"opencli", cliCmd, domain}
	switch cliCmd {
	case "domains-suspend":
		// body is optional, {"template": "dmca", "comment": "...", "services": ["web", "mail", "ftp"]}
		var body struct {
			Template string   `json:"template"`
			Comment  string   `json:"comment"`
			Services []string `json:"services"`
		}
		if r.ContentLength != 0 && json.NewDecoder(r.Body).Decode(&body) != nil {
			writeJSONError(w, http.StatusBadRequest, "Invalid JSON body")
			return
		}
		args = append(args, "--by=admin")
		if body.Template != "" && body.Template != "default" {
			if !suspensionTemplateExists(body.Template) {
				writeJSONError(w, http.StatusBadRequest, "Unknown suspension template: "+body.Template)
				return
			}
			args = append(args, "--template="+body.Template)
		}
		if c := strings.TrimSpace(body.Comment); c != "" {
			args = append(args, "--comment="+c)
		}
		if body.Services != nil {
			only, err := onlyArg(body.Services)
			if err != nil {
				writeJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			if only != "" {
				args = append(args, only)
			}
		}
	case "domains-unsuspend":
		args = append(args, "--by=admin")
	}

	stdout, stderr, returncode := apiRunCapture(args...)
	writeAPIRunResult(w, stdout, stderr, returncode)
}

// ServeDomainDocroot handles GET/POST /api/domains/docroot/{domain}.
func (a *APIDomains) ServeDomainDocroot(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	if domain == "" {
		writeJSONError(w, http.StatusBadRequest, "domain is required")
		return
	}
	if !scopeFor(r, a.MySQL).AllowsDomain(domain) {
		writeJSONError(w, http.StatusForbidden, "Forbidden: domain is not owned by one of your users")
		return
	}

	var stdout, stderr string
	var returncode int

	if r.Method == http.MethodPost {
		var body struct {
			Docroot string `json:"docroot"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			writeJSONError(w, http.StatusBadRequest, "Invalid JSON body")
			return
		}
		if body.Docroot == "" {
			writeJSONError(w, http.StatusBadRequest, "docroot is required")
			return
		}
		if !strings.HasPrefix(body.Docroot, "/var/www/html/") {
			writeJSONError(w, http.StatusBadRequest, "docroot must start with /var/www/html/")
			return
		}
		stdout, stderr, returncode = apiRunCapture("opencli", "domains-docroot", domain, "update", body.Docroot)
	} else {
		stdout, stderr, returncode = apiRunCapture("opencli", "domains-docroot", domain)
	}

	writeAPIRunResult(w, stdout, stderr, returncode)
}
