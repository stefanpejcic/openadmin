// This file implements generating a one-time admin -> user-panel
// impersonation/autologin link.
package handlers

import (
	"bufio"
	"database/sql"
	"fmt"
	"crypto/rand"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"openadmin/internal/admindb"
	"openadmin/internal/auth"
	"openadmin/internal/bootstrap"
	"openadmin/internal/config"
)

// Autologin bundles the /login/token/{username} handler.
type Autologin struct {
	MySQL    *sql.DB
	Sessions *auth.Manager
	PublicIP string
	// read once at startup, force_domain and port below are read on every request
	AdminPort string
}

// own copy of the Caddyfile path, panelinfo and bootstrap cache theirs differently
var autologinCaddyfilePath = "/etc/openpanel/caddy/Caddyfile"

// var so tests can point it at a scratch dir
var AutologinTokenBaseDir = "/etc/openpanel/openpanel/core/users"

var autologinUserpanelDomainLineRe = regexp.MustCompile(`^([\w.-]+)\s*\{`)

// swapped in tests, read fresh each time since a stale domain, port or SSL state gives a broken autologin link
var autologinOpenpanelDomainRun = func() string {
	if d := readUserpanelDomainFresh(); d != "" {
		return d
	}
	out, err := exec.Command("opencli", "domain").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func readUserpanelDomainFresh() string {
	f, err := os.Open(autologinCaddyfilePath)
	if err != nil {
		return ""
	}
	defer f.Close()

	inBlock := false
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		switch {
		case strings.Contains(line, "# START USERPANEL DOMAIN #"):
			inBlock = true
			continue
		case strings.Contains(line, "# END USERPANEL DOMAIN #"):
			return ""
		}
		if inBlock {
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if m := autologinUserpanelDomainLineRe.FindStringSubmatch(line); m != nil {
				return m[1]
			}
		}
	}
	return ""
}

var autologinOpenpanelPortRun = func() string {
	out, err := exec.Command("opencli", "port").Output()
	if err != nil {
		return "2083"
	}
	port := strings.TrimSpace(string(out))
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return "2083"
	}
	return port
}

// same cert/key lookup OpenPanel uses to decide on https
var autologinCheckSSLExistsRun = func(domain string) bool {
	_, ok := bootstrap.CheckSSLExists(domain)
	return ok
}

const autologinTokenCharset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

// crypto/rand bytes mapped onto the charset, the small modulo bias is fine here
func generateRandomToken(length int) string {
	b := make([]byte, length)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	for i := range b {
		b[i] = autologinTokenCharset[int(b[i])%len(autologinTokenCharset)]
	}
	return string(b)
}

// admin and user roles own every account, only resellers are checked against the owner column
func checkIfOwnerForUser(db *sql.DB, username string, actingUser *admindb.User) bool {
	if actingUser.Role != "reseller" {
		return true
	}
	if db == nil {
		return false
	}
	var dummy int
	err := db.QueryRow("SELECT 1 FROM users WHERE username = ? AND owner = ? LIMIT 1", username, actingUser.Username).Scan(&dummy)
	return err == nil
}

// checkIfOwnerForUser skips the DB for admins, without this a stale or mangled username would still get a token and a working looking link
func userExists(db *sql.DB, username string) bool {
	if db == nil {
		return false
	}
	var dummy int
	err := db.QueryRow("SELECT 1 FROM users WHERE username = ? LIMIT 1", username).Scan(&dummy)
	return err == nil
}

// ServeLoginToken handles GET /login/token/{username}.
func (a *Autologin) ServeLoginToken(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	if username == "" {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	currentUser := auth.CurrentUser(r)
	if !checkIfOwnerForUser(a.MySQL, username, currentUser) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	if !userExists(a.MySQL, username) {
		http.Error(w, "Not Found", http.StatusNotFound)
		return
	}

	tokenDir := filepath.Join(AutologinTokenBaseDir, username)
	if err := os.MkdirAll(tokenDir, 0755); err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	randomToken := generateRandomToken(30)
	if err := os.WriteFile(filepath.Join(tokenDir, "logintoken.txt"), []byte(randomToken), 0600); err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return
	}
	// WriteFile keeps the old mode when the file is already there
	_ = os.Chmod(filepath.Join(tokenDir, "logintoken.txt"), 0600)

	forceDomain := autologinOpenpanelDomainRun()
	port := autologinOpenpanelPortRun()

	var hostname, scheme string
	if forceDomain != "" && autologinCheckSSLExistsRun(forceDomain) {
		hostname = strings.TrimSpace(forceDomain)
		scheme = "https"
	} else {
		hostname = a.PublicIP
		scheme = "http"
	}

	openPanel := fmt.Sprintf("%s://%s:%s", scheme, hostname, port)

	impersonate := config.Load(config.AdminConfigPath).Get("USERS", "impersonate", "no")

	// support=1 tells the panel it's an admin, those visits aren't counted in the usage stats
	var link string
	if impersonate == "yes" {
		link = fmt.Sprintf("%s/login_autologin?username=%s&admin_port=%s&impersonate=yes&support=1&admin_token=%s", openPanel, url.QueryEscape(username), a.AdminPort, randomToken)
	} else {
		link = fmt.Sprintf("%s/login_autologin?username=%s&admin_port=%s&support=1&admin_token=%s", openPanel, url.QueryEscape(username), a.AdminPort, randomToken)
	}

	// openpanel checks next is a local path before redirecting to it
	if next := r.URL.Query().Get("next"); strings.HasPrefix(next, "/") {
		link += "&next=" + url.QueryEscape(next)
	}

	if r.URL.Query().Get("output") == "json" {
		writeJSON(w, map[string]string{"link": link})
		return
	}
	http.Redirect(w, r, link, http.StatusFound)
}
