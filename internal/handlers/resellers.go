package handlers

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"openadmin/internal/activity"
	"openadmin/internal/admindb"
	"openadmin/internal/auth"
	"openadmin/internal/config"
	"openadmin/internal/paneldb"
	"openadmin/internal/webtemplates"
)

// Resellers bundles the /resellers*, /account handlers.
type Resellers struct {
	DB       *admindb.DB
	MySQL    *sql.DB
	Sessions *auth.Manager
}

var resellerValidActions = map[string]bool{
	"create": true, "reset_password": true, "rename_user": true, "update": true,
	"suspend": true, "unsuspend": true, "delete": true, "disable_2fa": true, "disable_passkeys": true,
	"update_branding": true, "change_plan": true, "delete_with_users": true,
}

// admin.ini [RESELLERS] enabled=yes, off by default, can't be turned off while resellers exist
func resellersEnabled() bool {
	return config.Load(config.AdminConfigPath).Get("RESELLERS", "enabled", "no") == "yes"
}

// how many admindb accounts have the reseller role
func countResellers(db *admindb.DB) (int, error) {
	users, err := db.AllUsers()
	if err != nil {
		return 0, err
	}
	count := 0
	for _, u := range users {
		if strings.EqualFold(u.Role, "reseller") {
			count++
		}
	}
	return count, nil
}

type resellerRow struct {
	Username          string `json:"username"`
	IsActive          bool   `json:"is_active"`
	Role              string `json:"role"`
	LastIP            string `json:"last_ip"`
	LastLogin         string `json:"last_login"`
	LastAction        string `json:"last_action"`
	LastActionTime    string `json:"last_action_time"`
	TOTPEnabled       bool   `json:"totp_enabled"`
	PasskeysEnabled   bool   `json:"passkeys_enabled"`
	MaxAccounts       int    `json:"max_accounts"`
	CurrentAccounts   int    `json:"current_accounts"`
	CurrentDiskBlocks int    `json:"current_disk_blocks"`
	MaxDiskBlocks     int    `json:"max_disk_blocks"`
	AllowedPlans      []int  `json:"allowed_plans"`
	LogoURL           string `json:"logo_url"`
	ResellerPlan      string `json:"reseller_plan"`
}

type resellerData struct {
	MaxAccounts       int             `json:"max_accounts"`
	CurrentAccounts   int             `json:"current_accounts"`
	AllowedPlans      paneldb.PlanIDs `json:"allowed_plans"`
	CurrentDiskBlocks int             `json:"current_disk_blocks"`
	MaxDiskBlocks     int             `json:"max_disk_blocks"`
	LogoURL           string          `json:"logo_url"`
	ResellerPlan      string          `json:"reseller_plan"`
}

func defaultResellerData() resellerData {
	return resellerData{AllowedPlans: paneldb.PlanIDs{}}
}

// readResellerData reads the reseller's JSON, defaults if missing or broken
func readResellerData(username string) resellerData {
	raw, err := os.ReadFile(filepath.Join(paneldb.ResellerConfigDir, username+".json"))
	if err != nil {
		return defaultResellerData()
	}
	var parsed resellerData
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return defaultResellerData()
	}
	if parsed.AllowedPlans == nil {
		parsed.AllowedPlans = paneldb.PlanIDs{}
	}
	return parsed
}

// ServeResellers handles GET/POST /resellers.
func (rs *Resellers) ServeResellers(w http.ResponseWriter, r *http.Request) {
	currentUser := auth.CurrentUser(r)

	if r.Method == http.MethodPost {
		rs.handlePost(w, r, currentUser)
		// a bulk replay reads the flash from the cookie, so it must not be popped by the render below
		if r.Header.Get(bulkReplayHeader) != "" {
			http.Redirect(w, r, "/resellers", http.StatusSeeOther)
			return
		}
	}

	// non-resellers get the page re-rendered in this request, no redirect like administrators.go, resellers always go to /account
	if currentUser.Role == "reseller" {
		http.Redirect(w, r, "/account", http.StatusSeeOther)
		return
	}

	rs.render(w, r)
}

func (rs *Resellers) handlePost(w http.ResponseWriter, r *http.Request, currentUser *admindb.User) {
	r.ParseForm()
	action := r.PostFormValue("action")
	username := r.PostFormValue("username")
	password := r.PostFormValue("password")

	if currentUser.Role == "reseller" {
		if action == "update_branding" {
			// besides their own password a reseller can only set their own logo URL, username forced to theirs
			username = currentUser.Username
		} else {
			action = "reset_password"
			username = currentUser.Username
		}
	}

	// the on/off switch has no username, so handle it before the username check
	if action == "enable_resellers" || action == "disable_resellers" {
		rs.handleToggleResellers(w, r, action)
		return
	}

	if !resellerValidActions[action] || username == "" {
		auth.AddFlash(w, r, rs.Sessions, "Error: Missing required fields.", "error")
		return
	}

	success, message := rs.runAction(action, username, password, r, currentUser)
	if !success {
		activity.Fail(r.Context())
	} else if action == "rename_user" && username == currentUser.Username {
		// opencli already moved the log to the new name
		activity.SetActor(r.Context(), r.FormValue("new_username"))
	}
	if success && action == "reset_password" && username == currentUser.Username {
		if u, err := rs.DB.UserByUsername(username); err == nil {
			auth.KeepLogin(r, rs.Sessions, u)
		}
	}
	if success {
		// only failures get the Error: prefix here, success flashes as is
		auth.AddFlash(w, r, rs.Sessions, message, "success")
	} else {
		auth.AddFlash(w, r, rs.Sessions, "Error: "+message, "error")
	}
}

// the on/off switch for reseller accounts, turning it off is refused while any reseller exists
func (rs *Resellers) handleToggleResellers(w http.ResponseWriter, r *http.Request, action string) {
	if action == "disable_resellers" {
		count, err := countResellers(rs.DB)
		if err != nil {
			auth.AddFlash(w, r, rs.Sessions, "Error: "+err.Error(), "error")
			return
		}
		if count > 0 {
			auth.AddFlash(w, r, rs.Sessions, fmt.Sprintf("Error: Cannot disable resellers while %d reseller account(s) still exist. Delete them first.", count), "error")
			return
		}
	}

	data := config.Load(config.AdminConfigPath)
	value := "no"
	message := "Resellers disabled."
	if action == "enable_resellers" {
		value = "yes"
		message = "Resellers enabled. You can now create reseller accounts."
	}
	data.Set("RESELLERS", "enabled", value)
	if err := config.Save(config.AdminConfigPath, data); err != nil {
		auth.AddFlash(w, r, rs.Sessions, "Error: Failed to save setting: "+err.Error(), "error")
		return
	}
	auth.AddFlash(w, r, rs.Sessions, message, "success")
}

func (rs *Resellers) runAction(action, username, password string, r *http.Request, currentUser *admindb.User) (success bool, message string) {
	// reuse Administrators' role checked helpers
	admins := &Administrators{DB: rs.DB}

	switch action {
	case "reset_password":
		newPassword := r.FormValue("new_password")
		if admins.updatePasswordForUser(username, newPassword, currentUser) {
			return true, "Password changed for reseller user: " + username
		}
		return false, "Failed changing password for reseller user: " + username + ". It must be 6-30 characters without spaces."

	case "disable_2fa":
		if admins.disable2FAForUser(username, currentUser) {
			return true, "Two-factor authentication disabled for reseller: " + username
		}
		return false, "Failed disabling two-factor authentication for reseller: " + username + ". Only the Super Administrator can do this."

	case "disable_passkeys":
		if admins.disablePasskeysForUser(username, currentUser) {
			return true, "Passkeys disabled for reseller: " + username
		}
		return false, "Failed disabling passkeys for reseller: " + username + ". Only the Super Administrator can do this."

	case "create":
		// no Enterprise gate like admin create, but the on/off switch is checked here too since a direct POST skips the hidden form
		if !resellersEnabled() {
			return false, "Resellers are disabled. Enable them on this page first."
		}
		args := []string{"opencli", "admin", "new", username, password, "--reseller"}
		if plan := r.FormValue("reseller_plan"); plan != "" {
			if _, ok := readResellerPlan(plan); !ok {
				return false, "Reseller package '" + plan + "' does not exist."
			}
			args = append(args, "--plan="+plan)
		}
		return runOpenCLI(adminCommandError, args...)

	case "change_plan":
		return applyResellerPlan(username, r.FormValue("reseller_plan"))

	case "rename_user":
		return runOpenCLI(adminCommandError, "opencli", "admin", "rename", username, r.FormValue("new_username"))

	case "update":
		args := []string{"opencli", "admin", "update", username}
		if v := r.FormValue("allowed_plans"); v != "" {
			args = append(args, "--allowed_plans="+v)
		}
		if v := r.FormValue("max_accounts"); v != "" {
			args = append(args, "--max_accounts="+v)
		}
		if v := r.FormValue("max_disk_blocks"); v != "" {
			args = append(args, "--max_disk_blocks="+v)
		}
		return runOpenCLI(adminCommandError, args...)

	case "update_branding":
		// only sets the logo URL, admin.sh update_reseller_account only touches fields whose flag is passed
		logoURL := strings.TrimSpace(r.FormValue("logo_url"))
		if !validResellerLogoURL(logoURL) {
			return false, invalidLogoURLMessage
		}
		ok, out := runOpenCLI(adminCommandError, "opencli", "admin", "update", username, "--logo_url="+logoURL)
		if !ok {
			return false, opencliResultMessage(ok, out)
		}
		return true, "Branding updated for " + username + "."

	case "suspend":
		return runOpenCLI(adminCommandError, "opencli", "admin", "suspend", username)
	case "unsuspend":
		return runOpenCLI(adminCommandError, "opencli", "admin", "unsuspend", username)
	case "delete":
		return runOpenCLI(adminCommandError, "opencli", "admin", "delete", username)
	case "delete_with_users":
		return runOpenCLI(adminCommandError, "opencli", "admin", "delete", username, "--with-users")

	default:
		return false, "Unknown action."
	}
}

func (rs *Resellers) render(w http.ResponseWriter, r *http.Request) {
	users, err := rs.DB.AllUsers()
	if err != nil {
		http.Error(w, "Error loading resellers: "+err.Error(), http.StatusInternalServerError)
		return
	}

	lastLogin := parseLoginLog()

	var rows []resellerRow
	for _, u := range users {
		// case insensitive here unlike ServeEditForm's exact check, left as is
		if !strings.EqualFold(u.Role, "reseller") {
			continue
		}
		info := lastLogin[u.Username]
		credCount, _ := rs.DB.CredentialCountByUserID(u.ID)
		rd := readResellerData(u.Username)
		last, _ := activity.Last(u.Username)
		rows = append(rows, resellerRow{
			LastAction:        last.Action,
			LastActionTime:    last.Time,
			Username:          u.Username,
			IsActive:          u.IsActive,
			Role:              u.Role,
			LastIP:            orNA(info.ip),
			LastLogin:         orNA(info.login),
			TOTPEnabled:       u.TOTPEnabled,
			PasskeysEnabled:   credCount > 0,
			MaxAccounts:       rd.MaxAccounts,
			CurrentAccounts:   rd.CurrentAccounts,
			CurrentDiskBlocks: rd.CurrentDiskBlocks,
			MaxDiskBlocks:     rd.MaxDiskBlocks,
			AllowedPlans:      rd.AllowedPlans,
			LogoURL:           rd.LogoURL,
			ResellerPlan:      rd.ResellerPlan,
		})
	}

	sortCol, sortDirection := readSort(r, resellerSortKeys)
	sortResellers(rows, sortCol, sortDirection)

	if r.URL.Query().Get("output") == "json" {
		writeJSON(w, rows)
		return
	}

	webtemplates.Render(w, "users_resellers.html", mergeChrome(map[string]interface{}{
		"SortCol":          sortCol,
		"SortDirection":    sortDirection,
		"Users":            rows,
		"ResellersEnabled": resellersEnabled(),
		"Intro":            showIntro(r, "resellers", !resellersEnabled(), resellersEnabled()),
		"ResellerCount":    len(rows),
		"ResellerPlans":    listResellerPlans(),
		"Flashes":          auth.PopFlashes(w, r, rs.Sessions),
		"BulkActions":      AccountsBulkActions("resellers"),
	}, r, "Resellers"))
}

// ServeEditForm handles GET /resellers/{action}/{username}.
func (rs *Resellers) ServeEditForm(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	username := r.PathValue("username")

	if action != "rename" && action != "update" && action != "password" {
		auth.AddFlash(w, r, rs.Sessions, "Error: invalid action, only 'rename', 'update' and 'password' are permitted.", "error")
		http.Redirect(w, r, "/resellers", http.StatusSeeOther)
		return
	}

	user, err := rs.DB.UserByUsername(username)
	// exact match here, render() above is case insensitive
	if err != nil || user.Role != "reseller" {
		message := "Error: Administrator users cannot be edited!"
		if err != nil {
			message = fmt.Sprintf("Error: Reseller %s does not exist!", username)
		}
		auth.AddFlash(w, r, rs.Sessions, message, "error")
		http.Redirect(w, r, "/resellers", http.StatusSeeOther)
		return
	}

	switch action {
	case "rename":
		webtemplates.Render(w, "users_rename_reseller.html", mergeChrome(map[string]interface{}{
			"Username": user.Username,
			"Flashes":  auth.PopFlashes(w, r, rs.Sessions),
		}, r, "Rename reseller: "+user.Username))
	case "password":
		webtemplates.Render(w, "users_password_reseller.html", mergeChrome(map[string]interface{}{
			"Username":    user.Username,
			"SelfService": false,
			"Flashes":     auth.PopFlashes(w, r, rs.Sessions),
		}, r, "Change password for reseller: "+user.Username))
	case "update":
		rd := readResellerData(username)
		var plans []paneldb.RowMap
		if rs.MySQL != nil {
			plans, _ = paneldb.GetAllPlans(rs.MySQL, nil)
		}
		webtemplates.Render(w, "users_update_reseller.html", mergeChrome(map[string]interface{}{
			"Username":      user.Username,
			"ResellerData":  rd,
			"Plans":         plans,
			"ResellerPlans": listResellerPlans(),
			"Flashes":       auth.PopFlashes(w, r, rs.Sessions),
		}, r, "Edit Reseller: "+user.Username))
	}
}

// ServeAccount handles GET /account.
func (rs *Resellers) ServeAccount(w http.ResponseWriter, r *http.Request) {
	currentUser := auth.CurrentUser(r)
	if currentUser.Role != "reseller" {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	rd := readResellerData(currentUser.Username)
	webtemplates.Render(w, "users_password_reseller.html", mergeChrome(map[string]interface{}{
		"Username":     "",
		"SelfService":  true,
		"Self":         currentUser.Username,
		"ResellerData": rd,
		"Flashes":      auth.PopFlashes(w, r, rs.Sessions),
	}, r, "Change password"))
}

// invalidLogoURLMessage is shown for a logo URL validResellerLogoURL rejects
const invalidLogoURLMessage = "Invalid logo URL, use a plain http:// or https:// URL without quotes, spaces or shell characters."

// same URLs as reseller_logo_url_valid in opencli lib/reseller.sh, it goes into every owned account's .env so nothing that can break out
var resellerLogoURLRe = regexp.MustCompile(`^https?://[A-Za-z0-9._~:/?#@!&()*+,;=%\[\]-]+$`)

// validResellerLogoURL allows an empty value (no logo) or a plain http(s) URL up to 2048 characters
func validResellerLogoURL(u string) bool {
	return u == "" || (len(u) <= 2048 && resellerLogoURLRe.MatchString(u))
}
