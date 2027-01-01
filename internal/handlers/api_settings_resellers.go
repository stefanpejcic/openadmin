package handlers

import (
	"net/http"
	"strconv"
	"strings"

	"openadmin/internal/admindb"
	"openadmin/internal/config"
)

// APISettingsResellers bundles the /api/settings/resellers handler.
type APISettingsResellers struct {
	DB   *admindb.DB
	Auth *APIAuth
}

var apiResellerActions = map[string]bool{
	"create": true, "reset_password": true, "rename_user": true, "update": true,
	"suspend": true, "unsuspend": true, "delete": true, "disable_2fa": true, "disable_passkeys": true,
	"update_branding": true, "update_nameservers": true, "update_theme": true, "change_plan": true,
}

type apiResellerActionBody struct {
	Action        string `json:"action"`
	Username      string `json:"username"`
	Password      string `json:"password"`
	NewPassword   string `json:"new_password"`
	NewUsername   string `json:"new_username"`
	AllowedPlans  string `json:"allowed_plans"`
	MaxAccounts   string `json:"max_accounts"`
	MaxDiskBlocks string `json:"max_disk_blocks"`
	// pointers, a value that isn't sent stays as it is
	BrandName   *string `json:"brand_name"`
	LogoURL     *string `json:"logo_url"`
	LogoDarkURL *string `json:"logo_dark_url"`
	FaviconURL  *string `json:"favicon_url"`
	SupportURL  *string `json:"support_url"`
	NS1         *string `json:"ns1"`
	NS2         *string `json:"ns2"`
	NS3         *string `json:"ns3"`
	NS4         *string `json:"ns4"`
	Theme       *string `json:"theme"`
	UpdateZones bool    `json:"update_zones"`
	Plan        string  `json:"plan"`
	WithUsers   bool    `json:"with_users"`
}

func (b apiResellerActionBody) setting(key string) (string, bool) {
	v := map[string]*string{"brand_name": b.BrandName, "logo_url": b.LogoURL, "logo_dark_url": b.LogoDarkURL, "favicon_url": b.FaviconURL, "support_url": b.SupportURL,
		"ns1": b.NS1, "ns2": b.NS2, "ns3": b.NS3, "ns4": b.NS4, "theme": b.Theme}[key]
	if v == nil {
		return "", false
	}
	return *v, true
}

// RequireAPIToken since this resolves the user itself, resellers may call it to change their own password
func (a *APISettingsResellers) ServeSettingsResellers(w http.ResponseWriter, r *http.Request) {
	actingUser, ok := a.Auth.ActingAPIUserOr404(w, r)
	if !ok {
		return
	}

	if r.Method == http.MethodPost {
		a.handlePost(w, r, actingUser)
		return
	}

	if actingUser.Role == "reseller" {
		writeJSONError(w, http.StatusForbidden, "Resellers cannot list other resellers. Use GET /api/whoami and manage your own account.")
		return
	}

	users, err := a.DB.AllUsers()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	lastLogin := parseLoginLog()

	rows := []resellerRow{}
	for _, u := range users {
		if !strings.EqualFold(u.Role, "reseller") {
			continue
		}
		rows = append(rows, a.row(u, lastLogin))
	}
	writeJSON(w, rows)
}

func (a *APISettingsResellers) row(u admindb.User, lastLogin map[string]loginInfo) resellerRow {
	info := lastLogin[u.Username]
	credCount, _ := a.DB.CredentialCountByUserID(u.ID)
	rd := readResellerData(u.Username)
	return resellerRow{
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
		ResellerPlan:      rd.ResellerPlan,
		resellerSettings:  rd.resellerSettings,
	}
}

// ServeReseller handles GET /api/settings/resellers/{username}, admin only
func (a *APISettingsResellers) ServeReseller(w http.ResponseWriter, r *http.Request) {
	u, err := a.DB.UserByUsername(r.PathValue("username"))
	if err != nil || !strings.EqualFold(u.Role, "reseller") {
		writeJSONError(w, http.StatusNotFound, "Reseller not found.")
		return
	}
	writeJSON(w, a.row(*u, parseLoginLog()))
}

func (a *APISettingsResellers) handlePost(w http.ResponseWriter, r *http.Request, actingUser *admindb.User) {
	var body apiResellerActionBody
	if !apiDecodeJSONBody(r, &body) {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
		return
	}

	action := body.Action
	username := body.Username

	// resellers can only reset their own password or set their own branding, nameservers and theme, anything else they send is overridden
	if actingUser.Role == "reseller" {
		username = actingUser.Username
		if resellerSettingKeys[action] == nil {
			action = "reset_password"
		}
	}

	if !apiResellerActions[action] || username == "" {
		writeJSONError(w, http.StatusBadRequest, "Missing required fields.")
		return
	}

	admins := &Administrators{DB: a.DB}

	var ok bool
	var message string
	switch action {
	case "reset_password":
		ok = admins.updatePasswordForUser(r, username, body.NewPassword, actingUser)
		if ok {
			message = "Password changed for reseller user: " + username
		} else {
			message = "Failed changing password for reseller user: " + username + ". It must be 6-30 characters without spaces."
		}

	case "disable_2fa":
		ok = admins.disable2FAForUser(username, actingUser)
		if ok {
			message = "Two-factor authentication disabled for reseller: " + username
		} else {
			message = "Failed disabling two-factor authentication. Only the Super Administrator can do this."
		}

	case "disable_passkeys":
		ok = admins.disablePasskeysForUser(username, actingUser)
		if ok {
			message = "Passkeys disabled for reseller: " + username
		} else {
			message = "Failed disabling passkeys. Only the Super Administrator can do this."
		}

	case "create":
		// same path as the GUI so the reseller gets its limits file from the template
		if !resellersEnabled() {
			message = "Resellers are disabled. Enable them first via POST /api/settings/resellers/enabled."
			break
		}
		args := by(r, "opencli", "admin", "new", username, body.Password, "--reseller")
		if body.Plan != "" {
			if _, exists := readResellerPlan(body.Plan); !exists {
				message = "Reseller package '" + body.Plan + "' does not exist."
				break
			}
			args = append(args, "--plan="+body.Plan)
		}
		var out string
		ok, out = runOpenCLI(adminCommandError, args...)
		message = opencliResultMessage(ok, out)

	case "change_plan":
		ok, message = applyResellerPlan(username, body.Plan)

	case "rename_user":
		var out string
		ok, out = runOpenCLI(adminCommandError, by(r, "opencli", "admin", "rename", username, body.NewUsername)...)
		message = opencliResultMessage(ok, out)

	case "update":
		args := by(r, "opencli", "admin", "update", username)
		if body.AllowedPlans != "" {
			args = append(args, "--allowed_plans="+body.AllowedPlans)
		}
		if body.MaxAccounts != "" {
			args = append(args, "--max_accounts="+body.MaxAccounts)
		}
		if body.MaxDiskBlocks != "" {
			args = append(args, "--max_disk_blocks="+body.MaxDiskBlocks)
		}
		var out string
		ok, out = runOpenCLI(adminCommandError, args...)
		message = opencliResultMessage(ok, out)

	case "update_branding", "update_nameservers", "update_theme":
		ok, message = saveResellerSettings(action, username, body.setting, body.UpdateZones)

	case "suspend":
		var out string
		ok, out = runOpenCLI(adminCommandError, by(r, "opencli", "admin", "suspend", username)...)
		message = opencliResultMessage(ok, out)

	case "unsuspend":
		var out string
		ok, out = runOpenCLI(adminCommandError, by(r, "opencli", "admin", "unsuspend", username)...)
		message = opencliResultMessage(ok, out)

	case "delete":
		args := by(r, "opencli", "admin", "delete", username)
		// without it the reseller's accounts move to admin
		if body.WithUsers {
			args = append(args, "--with-users")
		}
		var out string
		ok, out = runOpenCLI(adminCommandError, args...)
		message = opencliResultMessage(ok, out)
	}

	if ok {
		writeJSON(w, map[string]interface{}{"success": true, "message": message})
		return
	}
	writeJSONFailure(w, http.StatusBadRequest, message)
}

// the switch for allowing reseller accounts, turning it off is refused while any reseller exists, JSON side of handleToggleResellers
func (a *APISettingsResellers) ServeSettingsResellersEnabled(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, map[string]interface{}{"enabled": resellersEnabled()})
		return
	}

	var body struct {
		Enabled bool `json:"enabled"`
	}
	if !apiDecodeJSONBody(r, &body) {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
		return
	}

	if !body.Enabled {
		count, err := countResellers(a.DB)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if count > 0 {
			writeJSONError(w, http.StatusConflict, "Cannot disable resellers while "+strconv.Itoa(count)+" reseller account(s) still exist. Delete them first.")
			return
		}
	}

	data := config.Load(config.AdminConfigPath)
	value := "no"
	if body.Enabled {
		value = "yes"
	}
	data.Set("RESELLERS", "enabled", value)
	if err := config.Save(config.AdminConfigPath, data); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Failed to save setting: "+err.Error())
		return
	}
	writeJSON(w, map[string]interface{}{"success": true, "enabled": body.Enabled})
}
