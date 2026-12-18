// This file implements the per-user main webserver configuration file
// editor at /domains/config and /domains/config/<username>. Structurally
// mirrors the VHost file editor (domains_vhost_files.go): it reads
// WEB_SERVER out of the user's .env to know which file to edit and which
// container to reload, writes the file on POST, then tests and reloads
// that user's webserver (webserver_apply.go). A config the webserver
// rejects is reverted and the test output shown.
package handlers

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/paneldb"
	"openadmin/internal/webtemplates"
)

// ConfigFileEditor bundles the /domains/config handlers.
type ConfigFileEditor struct {
	MySQL    *sql.DB
	Sessions *auth.Manager
}

// main webserver conf per WEB_SERVER, sits in /home/<context>/ next to docker-compose.yml, not the per-domain vhosts, hardcoded since nothing on disk marks it as the main one
var webserverMainConfFilenames = map[string]string{
	"apache":        "httpd.conf",
	"nginx":         "nginx.conf",
	"openresty":     "openresty.conf",
	"openlitespeed": "openlitespeed.conf",
	"litespeed":     "litespeed.conf",
}

// mainConfPathFor is the context's main webserver conf, "" for an unknown webserver
func mainConfPathFor(context, webserver string) string {
	filename, ok := webserverMainConfFilenames[webserver]
	if !ok {
		return ""
	}
	return filepath.Join("/home", context, filename)
}

var errEmptyMainConf = errors.New("empty main configuration file")

// unixNewlines undoes the CRLF a browser sends for a textarea, config files are read line by line with LF
func unixNewlines(s string) string {
	return strings.ReplaceAll(s, "\r\n", "\n")
}

// ServeEditConfigFile handles GET /domains/config, GET /domains/config/{username} and POST /domains/config/{username}.
func (h *ConfigFileEditor) ServeEditConfigFile(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")

	if username == "" {
		domains, err := paneldb.GetAllDomains(h.MySQL)
		mysqlIsDown := err != nil
		if mysqlIsDown {
			domains = nil
		}
		webtemplates.Render(w, "domains_config_editor.html", mergeChrome(map[string]interface{}{
			"Domains":     domains,
			"MySQLIsDown": mysqlIsDown,
			"Username":    "",
			"CSRFToken":   csrf.Token(r),
			"Flashes":     auth.PopFlashes(w, r, h.Sessions),
		}, r, "Edit main webserver configuration"))
		return
	}

	// "" on a DB error or missing user gives /home//... which ends in the same file not found flash
	context, _ := queryContextByUsername(h.MySQL, username)
	webserver := readEnvFile(context)["WEB_SERVER"]
	confPath := mainConfPathFor(context, webserver)

	if r.Method == http.MethodPost {
		r.ParseForm()
		confContentForm := unixNewlines(r.PostFormValue("conf_content"))

		procErr := func() error {
			if confPath == "" {
				return fmt.Errorf("unrecognized webserver %q for user %q", webserver, username)
			}
			// an empty file takes the user's webserver and every site on it down
			if strings.TrimSpace(confContentForm) == "" {
				return errEmptyMainConf
			}
			action, _, err := saveWebserverFile(confPath, confContentForm, context, webserver)
			if err != nil {
				return err
			}
			auth.AddFlash(w, r, h.Sessions, "Main configuration file for "+username+" saved successfully and "+webserver+" "+action+".", "success")
			return nil
		}()

		var rejected *webserverConfigError
		if procErr == errEmptyMainConf {
			auth.AddFlash(w, r, h.Sessions, "Main configuration file for "+username+" can't be empty, nothing was saved.", "error")
		} else if errors.As(procErr, &rejected) {
			auth.AddFlash(w, r, h.Sessions, "The "+webserver+" configuration test failed, nothing was changed: "+rejected.Out, "error")
		} else if procErr != nil {
			auth.AddFlash(w, r, h.Sessions, "Error saving main configuration file for "+username+".", "error")
		}
	}

	var confContent string
	if confPath != "" && fileExists(confPath) {
		content, err := os.ReadFile(confPath)
		if err == nil {
			confContent = string(content)
		}
	} else {
		_ = auth.AddFlash(w, r, h.Sessions, "Error reading main configuration file for user "+username+".", "error")
	}

	webtemplates.Render(w, "domains_config_editor.html", mergeChrome(map[string]interface{}{
		"Domains":     nil,
		"Username":    username,
		"Webserver":   webserver,
		"ConfContent": confContent,
		"CSRFToken":   csrf.Token(r),
		"Flashes":     auth.PopFlashes(w, r, h.Sessions),
	}, r, "Edit main webserver configuration"))
}
