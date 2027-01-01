package handlers

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"fmt"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"openadmin/internal/paneldb"
	"openadmin/internal/safefile"
)

// APIUsers bundles the /api/users handlers.
type APIUsers struct {
	MySQL    *sql.DB
	PublicIP string
}

// usernames account creation refuses, one per line, case insensitive
var ForbiddenUsernamesPath = "/etc/openpanel/openadmin/config/forbidden_usernames.txt"

// isJSONRequest only checks Content-Type, an empty or broken body still counts
func isJSONRequest(r *http.Request) bool {
	mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil {
		return false
	}
	return mt == "application/json" || strings.HasSuffix(mt, "+json")
}

// stdout only on purpose, opencli errors go to stderr so a failure often returns "" and callers pass that on as is
var apiCheckOutputRun = func(args ...string) (output string, runErr error) {
	cmd := openCLICommand(args...)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = os.Stderr
	err := cmd.Run()
	return out.String(), err
}

// scanRowsAsOrderedMaps turns rows into column maps, []byte as string, a duplicate alias keeps the later column like a dict cursor
func scanRowsAsOrderedMaps(rows *sql.Rows) ([]map[string]interface{}, error) {
	columns, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	var out []map[string]interface{}
	for rows.Next() {
		raw := make([]interface{}, len(columns))
		ptrs := make([]interface{}, len(columns))
		for i := range raw {
			ptrs[i] = &raw[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		row := make(map[string]interface{}, len(columns))
		for i, col := range columns {
			if b, ok := raw[i].([]byte); ok {
				row[col] = string(b)
			} else {
				row[col] = raw[i]
			}
		}
		out = append(out, row)
	}
	return out, rows.Err()
}

// fetchUserPlanRow joins a user with its plan, same exact-or-suspended match as paneldb.GetUserDataByUsername
func (a *APIUsers) fetchUserPlanRow(username string) (map[string]interface{}, bool) {
	rows, err := a.MySQL.Query(`
		SELECT
			u.id AS user_id,
			u.username,
			u.email,
			u.owner,
			u.user_domains,
			u.twofa_enabled,
			u.registered_date,
			u.server,
			u.plan_id,
			p.id AS plan_id,
			p.name AS plan_name,
			p.description AS plan_description,
			p.domains_limit,
			p.websites_limit,
			p.email_limit,
			p.ftp_limit,
			p.disk_limit,
			p.inodes_limit,
			p.db_limit,
			p.cpu,
			p.ram,
			p.bandwidth,
			p.feature_set
		FROM users u
		LEFT JOIN plans p ON u.plan_id = p.id
		WHERE u.username = ? OR (u.username REGEXP '^SUSPENDED_[0-9]{14}_' AND SUBSTRING(u.username, 26) = ?)
		ORDER BY u.username = ? DESC
		LIMIT 1
	`, username, username, username)
	if err != nil {
		return nil, false
	}
	defer rows.Close()
	maps, err := scanRowsAsOrderedMaps(rows)
	if err != nil || len(maps) == 0 {
		return nil, false
	}
	return maps[0], true
}

// fetchDomainsAndSites is userID's domains, deduped in first seen order, plus every site on them
func (a *APIUsers) fetchDomainsAndSites(userID interface{}) ([]map[string]interface{}, []map[string]interface{}) {
	domains := []map[string]interface{}{}
	sites := []map[string]interface{}{}

	rows, err := a.MySQL.Query(`
		SELECT
			d.domain_id,
			d.docroot,
			d.domain_url,
			d.php_version,
			s.id AS site_id,
			s.site_name,
			s.admin_email,
			s.version,
			s.created_date AS site_created,
			s.type,
			s.ports,
			s.path,
			s.container
		FROM domains d
		LEFT JOIN sites s ON d.domain_id = s.domain_id
		WHERE d.user_id = ?
	`, userID)
	if err != nil {
		return domains, sites
	}
	defer rows.Close()

	all, err := scanRowsAsOrderedMaps(rows)
	if err != nil {
		return domains, sites
	}

	seen := map[interface{}]bool{}
	for _, row := range all {
		domainID := row["domain_id"]
		if !seen[domainID] {
			seen[domainID] = true
			domains = append(domains, map[string]interface{}{
				"domain_id":   domainID,
				"docroot":     row["docroot"],
				"domain_url":  row["domain_url"],
				"php_version": row["php_version"],
			})
		}
		if row["site_id"] != nil {
			sites = append(sites, map[string]interface{}{
				"id":           row["site_id"],
				"site_name":    row["site_name"],
				"domain_id":    domainID,
				"admin_email":  row["admin_email"],
				"version":      row["version"],
				"created_date": row["site_created"],
				"type":         row["type"],
				"ports":        row["ports"],
				"path":         row["path"],
				"container":    row["container"],
			})
		}
	}
	return domains, sites
}

// apiDiskUsageForContext finds the user's row in QuotaReportPath (users.go) by context, the report is keyed by system user
func apiDiskUsageForContext(userContext string) map[string]interface{} {
	raw, err := os.ReadFile(QuotaReportPath)
	if err != nil {
		return map[string]interface{}{}
	}
	var parsed struct {
		Users []map[string]interface{} `json:"users"`
	}
	if json.Unmarshal(raw, &parsed) != nil {
		return map[string]interface{}{}
	}
	for _, u := range parsed.Users {
		name, _ := u["username"].(string)
		if name != userContext {
			continue
		}
		homePath, _ := u["home_path"].(string)
		if homePath == "" {
			homePath = "/var/www/html/"
		}
		return map[string]interface{}{
			"disk_used":   u["disk_used"],
			"disk_soft":   u["disk_soft"],
			"disk_hard":   u["disk_hard"],
			"inodes_used": u["inodes_used"],
			"inodes_soft": u["inodes_soft"],
			"inodes_hard": u["inodes_hard"],
			"home_path":   homePath,
		}
	}
	return map[string]interface{}{}
}

// userDataForAPI builds the user, plan, domains, sites and disk_usage payload for GET /api/users/{username}
func (a *APIUsers) userDataForAPI(username string) (map[string]interface{}, bool) {
	row, ok := a.fetchUserPlanRow(username)
	if !ok {
		return nil, false
	}

	userInfo := map[string]interface{}{
		"id":              row["user_id"],
		"username":        row["username"],
		"email":           row["email"],
		"owner":           row["owner"],
		"twofa_enabled":   row["twofa_enabled"],
		"registered_date": row["registered_date"],
		"server":          row["server"],
	}
	planInfo := map[string]interface{}{
		"id":             row["plan_id"],
		"name":           row["plan_name"],
		"description":    row["plan_description"],
		"domains_limit":  row["domains_limit"],
		"websites_limit": row["websites_limit"],
		"email_limit":    row["email_limit"],
		"ftp_limit":      row["ftp_limit"],
		"disk_limit":     row["disk_limit"],
		"inodes_limit":   row["inodes_limit"],
		"db_limit":       row["db_limit"],
		"cpu":            row["cpu"],
		"ram":            row["ram"],
		"bandwidth":      row["bandwidth"],
		"feature_set":    row["feature_set"],
	}

	domains, sites := a.fetchDomainsAndSites(row["user_id"])
	userContext, _ := row["server"].(string)
	if userContext == "" {
		userContext = username
	}

	return map[string]interface{}{
		"user":       userInfo,
		"plan":       planInfo,
		"domains":    domains,
		"sites":      sites,
		"disk_usage": apiDiskUsageForContext(userContext),
	}, true
}

// ServeUsers handles GET/POST /api/users and GET/POST/DELETE/PATCH/PUT /api/users/{username}. Wrap with (*APIAuth).RequireAPIOwnerOrAdmin("username", ...).
func (a *APIUsers) ServeUsers(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")

	switch r.Method {
	case http.MethodGet:
		a.handleGet(w, r, username)
	case http.MethodPost:
		// POST /api/users/{username} acts like POST /api/users, the body's username is used and the path is ignored
		a.handleCreate(w, r)
	case http.MethodPut:
		a.handleChangePlan(w, r, username)
	case http.MethodPatch:
		a.handlePatch(w, r, username)
	case http.MethodDelete:
		a.handleDelete(w, r, username)
	}
}

func (a *APIUsers) handleGet(w http.ResponseWriter, r *http.Request, username string) {
	if username != "" {
		data, ok := a.userDataForAPI(username)
		if !ok {
			writeJSONError(w, http.StatusNotFound, "User not found")
			return
		}
		writeJSON(w, map[string]interface{}{"user": data})
		return
	}

	// admins get every account, a reseller only the ones it owns (actingReseller reads the API token's role)
	rows, err := paneldb.GetAllUsers(a.MySQL, actingReseller(r))
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Failed to load users")
		return
	}
	users := make([]map[string]interface{}, 0, len(rows))
	for _, row := range rows {
		users = append(users, apiUserListEntry(row))
	}
	writeJSON(w, map[string]interface{}{"users": users})
}

// apiUserListEntry is an allowlist since users.* also holds the password hash and otp_secret
func apiUserListEntry(row paneldb.RowMap) map[string]interface{} {
	username, _ := row["username"].(string)
	return map[string]interface{}{
		"id":              row["id"],
		"username":        username,
		"email":           row["email"],
		"owner":           row["owner"],
		"plan":            row["name"], // plans.name, the users.plan column is a leftover
		"plan_id":         row["plan_id"],
		"context":         row["server"],
		"registered_date": row["registered_date"],
		"twofa_enabled":   row["twofa_enabled"],
		"suspended":       strings.HasPrefix(username, "SUSPENDED_"),
		"disk_limit":      row["disk_limit"],
		"inodes_limit":    row["inodes_limit"],
		"cpu":             row["cpu"],
		"ram":             row["ram"],
	}
}

func (a *APIUsers) handleCreate(w http.ResponseWriter, r *http.Request) {
	if !isJSONRequest(r) {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
		return
	}

	var body struct {
		Email     string `json:"email"`
		Username  string `json:"username"`
		Password  string `json:"password"`
		PlanName  string `json:"plan_name"`
		Webserver string `json:"webserver"`
		SQLType   string `json:"sql_type"`
		Reseller  string `json:"reseller"`
	}
	if json.NewDecoder(r.Body).Decode(&body) != nil {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
		return
	}

	if body.Email == "" || body.Username == "" || body.Password == "" || body.PlanName == "" {
		writeJSONError(w, http.StatusBadRequest, "Missing required fields")
		return
	}

	if forbidden, err := os.ReadFile(ForbiddenUsernamesPath); err == nil {
		lower := strings.ToLower(body.Username)
		for _, line := range strings.Split(string(forbidden), "\n") {
			if strings.ToLower(strings.TrimSpace(line)) == lower {
				writeJSONError(w, http.StatusBadRequest, "Username is not allowed")
				return
			}
		}
	}

	if msg := newAccountError(body.Username, body.Password, body.Email, body.PlanName); msg != "" {
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}

	args := by(r, "opencli", "user-add", body.Username, body.Password, body.Email, body.PlanName)
	// a reseller always creates for themselves so opencli checks their limits, same as the GUI
	if acting := APIUserFromContext(r); acting != nil && acting.Role == "reseller" {
		args = append(args, "--reseller="+acting.Username)
	} else if body.Reseller != "" && body.Reseller != "root" {
		args = append(args, "--reseller="+body.Reseller)
	}
	if body.SQLType == "mysql" || body.SQLType == "mariadb" {
		args = append(args, "--sql="+body.SQLType)
	}
	switch body.Webserver {
	case "nginx", "apache", "openresty", "varnish+apache", "varnish+nginx", "varnish+openresty":
		args = append(args, "--webserver="+body.Webserver)
	}

	output, runErr := apiCheckOutputRun(args...)
	if runErr == nil {
		writeJSONStatus(w, http.StatusCreated, map[string]interface{}{
			"success":  true,
			"response": map[string]string{"message": strings.TrimSpace(output)},
		})
		return
	}
	writeJSONStatus(w, http.StatusInternalServerError, map[string]interface{}{
		"success": false,
		"error":   strings.TrimSpace(output),
	})
}

func (a *APIUsers) handleChangePlan(w http.ResponseWriter, r *http.Request, username string) {
	if !isJSONRequest(r) {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
		return
	}
	var body struct {
		PlanName string `json:"plan_name"`
	}
	json.NewDecoder(r.Body).Decode(&body)

	if username == "" || body.PlanName == "" {
		writeJSONError(w, http.StatusBadRequest, "Missing username or plan name.")
		return
	}

	if badOpencliValue(body.PlanName) || strings.HasPrefix(body.PlanName, "-") {
		writeJSONError(w, http.StatusBadRequest, "Invalid plan name.")
		return
	}

	output, runErr := apiCheckOutputRun(by(r, "opencli", "user-change_plan", username, body.PlanName)...)
	if runErr == nil {
		dropOpenpanelFeaturesCache()
		writeJSONStatus(w, http.StatusCreated, map[string]interface{}{
			"success":  true,
			"response": map[string]string{"message": strings.TrimSpace(output)},
		})
		return
	}
	writeJSONStatus(w, http.StatusInternalServerError, map[string]interface{}{
		"success": false,
		"error":   "Error changing plan for user: " + runErr.Error(),
	})
}

func (a *APIUsers) handlePatch(w http.ResponseWriter, r *http.Request, username string) {
	if !isJSONRequest(r) {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
		return
	}
	var body struct {
		Password string `json:"password"`
		Action   string `json:"action"`
	}
	json.NewDecoder(r.Body).Decode(&body)

	switch {
	case badOpencliValue(body.Password):
		writeJSONError(w, http.StatusBadRequest, "Invalid password.")

	case body.Password != "":
		output, runErr := apiCheckOutputRun(by(r, "opencli", "user-password", username, body.Password)...)
		if runErr == nil {
			writeJSONStatus(w, http.StatusCreated, map[string]interface{}{
				"success":  true,
				"response": map[string]string{"message": strings.TrimSpace(output)},
			})
			return
		}
		writeJSONStatus(w, http.StatusInternalServerError, map[string]interface{}{
			"success": false,
			"error":   "Error executing command: " + runErr.Error(),
		})

	case body.Action != "":
		if body.Action != "suspend" && body.Action != "unsuspend" {
			writeJSONError(w, http.StatusBadRequest, "Invalid action, only suspend and unsuspend are allowed.")
			return
		}

		var output string
		var runErr error
		if body.Action == "suspend" {
			output, runErr = apiCheckOutputRun(by(r, "opencli", "user-suspend", username, "-y")...)
		} else {
			output, runErr = apiCheckOutputRun(by(r, "opencli", "user-unsuspend", username)...)
		}

		if runErr == nil {
			writeJSONStatus(w, http.StatusCreated, map[string]interface{}{
				"success":  true,
				"response": map[string]string{"message": strings.TrimSpace(output)},
			})
			return
		}
		errPrefix := "Error suspending user: "
		if body.Action == "unsuspend" {
			errPrefix = "Error unsuspending user: "
		}
		writeJSONStatus(w, http.StatusInternalServerError, map[string]interface{}{
			"success": false,
			"error":   errPrefix + runErr.Error(),
		})

	default:
		writeJSONError(w, http.StatusBadRequest, "Something went wrong..")
	}
}

// a DELETE carries no body, so there's no JSON content type to insist on
func (a *APIUsers) handleDelete(w http.ResponseWriter, r *http.Request, username string) {
	if username == "" {
		writeJSONError(w, http.StatusBadRequest, "Missing username")
		return
	}

	output, runErr := apiCheckOutputRun(by(r, "opencli", "user-delete", username, "-y")...)
	if runErr == nil {
		writeJSONStatus(w, http.StatusCreated, map[string]interface{}{
			"success":  true,
			"response": map[string]string{"message": strings.TrimSpace(output)},
		})
		return
	}
	writeJSONStatus(w, http.StatusInternalServerError, map[string]interface{}{
		"success": false,
		"error":   "Error executing command: " + runErr.Error(),
	})
}

// writes the one-time admin_token that the user panel's /login_autologin reads, own POST route since nothing can send CONNECT to a path
func (a *APIUsers) ServeAutologin(w http.ResponseWriter, r *http.Request) {
	if !isJSONRequest(r) {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
		return
	}
	username := r.PathValue("username")
	if username == "" {
		writeJSONError(w, http.StatusBadRequest, "Missing username")
		return
	}

	tokenDir := filepath.Join(AutologinTokenBaseDir, username)
	if err := os.MkdirAll(tokenDir, 0755); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	token := generateRandomToken(30)
	if err := safefile.Write(filepath.Join(tokenDir, "logintoken.txt"), []byte(token), 0600); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	// WriteFile keeps the old mode when the file is already there
	_ = os.Chmod(filepath.Join(tokenDir, "logintoken.txt"), 0600)

	forceDomain := autologinOpenpanelDomainRun()
	port := autologinOpenpanelPortRun()

	var hostname, scheme string
	if forceDomain != "" {
		hostname = strings.TrimSpace(forceDomain)
		scheme = "https"
	} else {
		hostname = a.PublicIP
		scheme = "http"
	}

	link := fmt.Sprintf("%s://%s:%s/login_autologin?username=%s&admin_token=%s", scheme, hostname, port, username, token)
	writeJSON(w, map[string]string{"link": link})
}

// deletes the user's features.txt override so permissions follow the plan again, JSON side of HandleManage permissions_reset
func (a *APIUsers) ServePermissionsReset(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	currentUser := APIUserFromContext(r)

	userData, err := paneldb.GetUserDataByUsername(a.MySQL, username)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "User "+username+" not found")
		return
	}
	if err := os.Remove(userFeaturesPath(userData.Context)); err != nil && !os.IsNotExist(err) {
		writeJSONError(w, http.StatusInternalServerError, "Internal Server Error")
		return
	}
	dropOpenpanelFeaturesCache()

	logUserAction(username, clientIP(r), "Administrator "+currentUser.Username+" reset permissions for user "+username+" to plan defaults")
	writeJSON(w, map[string]interface{}{"success": true, "message": "Permissions for '" + username + "' reset to plan defaults"})
}
