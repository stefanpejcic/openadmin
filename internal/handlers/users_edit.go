package handlers

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"strconv"
	"strings"
	"syscall"

	"openadmin/internal/activity"
	"openadmin/internal/admindb"
	"openadmin/internal/auth"
	"openadmin/internal/paneldb"
)

// some user-* commands exit 0 after printing an error, so "success" has to be in the output too
func opencliChangeSucceeded(success bool, output string) bool {
	return success && strings.Contains(strings.ToLower(output), "success")
}

// the Edit tab form, IP, reseller, email, password and plan all address the account by its current name so the rename goes last
func (u *Users) handleEditUser(w http.ResponseWriter, r *http.Request, username string, currentUser *admindb.User) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return
	}

	userData, err := paneldb.GetUserDataByUsername(u.MySQL, username)
	if err != nil {
		auth.AddFlash(w, r, u.Sessions, "Error: User "+username+" not found", "error")
		http.Redirect(w, r, "/users", http.StatusSeeOther)
		return
	}

	newUsername := strings.TrimSpace(r.FormValue("new_username"))
	newEmail := strings.TrimSpace(r.FormValue("new_email"))
	newPlanID := r.FormValue("plan_id")
	newPassword := r.FormValue("new_password")
	newIP := strings.TrimSpace(r.FormValue("new_ip"))
	newReseller := strings.TrimSpace(r.FormValue("reseller"))

	oldEmail := userData.Email
	oldIP := firstIPFor(username)
	oldReseller := userData.Owner.String

	oldPlanName := ""
	if row, err := paneldb.GetPlanByID(u.MySQL, strconv.FormatInt(userData.PlanID, 10)); err == nil {
		oldPlanName, _ = row["name"].(string)
	}
	newPlanName := oldPlanName
	if newPlanID != "" {
		if row, err := paneldb.GetPlanByID(u.MySQL, newPlanID); err == nil {
			if n, ok := row["name"].(string); ok && n != "" {
				newPlanName = n
			}
		}
	}

	fail := func(action, output string) {
		activity.Fail(r.Context())
		auth.AddFlash(w, r, u.Sessions, "Error "+action+" for user "+username+": "+output, "error")
		http.Redirect(w, r, "/users/"+username+"#stats", http.StatusSeeOther)
	}

	var changes []string

	_, resellerSent := r.PostForm["reseller"]
	resellerChanged := resellerSent && newReseller != oldReseller
	// an account without an owner has no reseller limits, so a reseller could free it and give it any plan
	if resellerChanged && currentUser.Role == "reseller" {
		fail("changing reseller", "only an administrator can do that")
		return
	}

	// the server's IP addresses aren't the reseller's to hand out
	if newIP != "" && newIP != oldIP && currentUser.Role == "reseller" {
		fail("changing IP address", "only an administrator can do that")
		return
	}

	if newIP != "" && newIP != oldIP {
		success, output := runOpenCLI("", by(r, "opencli", "user-ip", username, newIP, "-y")...)
		if !opencliChangeSucceeded(success, output) {
			fail("changing IP address", output)
			return
		}
		logUserAction(username, clientIP(r), "Administrator "+currentUser.Username+" changed IP address to "+newIP+" for user "+username)
		changes = append(changes, "IP address changed to "+newIP)
	}

	// a form without the reseller field, like a bulk password change, leaves it alone
	if resellerChanged {
		if ok, errMsg := u.updateUserReseller(userData.Username, newReseller); !ok {
			auth.AddFlash(w, r, u.Sessions, "Error: "+errMsg, "error")
			http.Redirect(w, r, "/users/"+username+"#stats", http.StatusSeeOther)
			return
		}
		if newReseller == "" || newReseller == "root" {
			logUserAction(username, clientIP(r), "Administrator "+currentUser.Username+" removed reseller for user "+username)
			changes = append(changes, "Reseller removed")
		} else {
			logUserAction(username, clientIP(r), "Administrator "+currentUser.Username+" changed reseller to "+newReseller+" for user "+username)
			changes = append(changes, "Reseller changed to "+newReseller)
		}
	}

	if badOpencliValue(newPassword) || badOpencliValue(newEmail) || badOpencliValue(newUsername) {
		fail("saving changes", "invalid username, email or password")
		return
	}

	if newEmail != "" && newEmail != oldEmail {
		success, output := runOpenCLI("", by(r, "opencli", "user-email", username, newEmail)...)
		if !opencliChangeSucceeded(success, output) {
			fail("changing email", output)
			return
		}
		logUserAction(username, clientIP(r), "Administrator "+currentUser.Username+" changed the email address to "+newEmail+" for user "+username)
		changes = append(changes, "Email changed")
	}

	if newPassword != "" {
		success, output := runOpenCLI("", by(r, "opencli", "user-password", username, newPassword)...)
		if !opencliChangeSucceeded(success, output) {
			fail("changing password", output)
			return
		}
		logUserAction(username, clientIP(r), "Administrator "+currentUser.Username+" changed password for user "+username)
		changes = append(changes, "Password changed")
	}

	if newPlanName != "" && newPlanName != oldPlanName {
		success, output := runOpenCLI("", by(r, "opencli", "user-change_plan", username, newPlanName)...)
		if !opencliChangeSucceeded(success, output) {
			fail("changing plan", output)
			return
		}
		dropOpenpanelFeaturesCache()
		logUserAction(username, clientIP(r), "Administrator "+currentUser.Username+" changed plan from "+oldPlanName+" to "+newPlanName+" for user "+username)
		changes = append(changes, "Plan changed from "+oldPlanName+" to "+newPlanName)
	}

	if newUsername != "" && newUsername != username {
		success, output := runOpenCLI("", by(r, "opencli", "user-rename", username, newUsername)...)
		if !opencliChangeSucceeded(success, output) {
			fail("renaming user", output)
			return
		}
		logUserAction(username, clientIP(r), "Administrator "+currentUser.Username+" changed username from "+username+" to "+newUsername)
		changes = append(changes, "Username changed from "+username+" to "+newUsername)
		username = newUsername
	}

	if len(changes) == 0 {
		auth.AddFlash(w, r, u.Sessions, "No data provided to change", "info")
	} else {
		auth.AddFlash(w, r, u.Sessions, "User '"+username+"' updated successfully: "+strings.Join(changes, ", "), "success")
	}
	http.Redirect(w, r, "/users/"+username+"#stats", http.StatusSeeOther)
}

// sets the owner in MySQL since opencli doesn't know about resellers, "" or root clears it, checks the reseller exists and its account limit and keeps current_accounts in sync
func (u *Users) updateUserReseller(username, newReseller string) (ok bool, errMsg string) {
	hasReseller := newReseller != "" && newReseller != "root"

	if hasReseller {
		acct, err := u.AdminDB.UserByUsername(newReseller)
		if err != nil || acct.Role != "reseller" {
			return false, "User '" + newReseller + "' is not a reseller or is not allowed to manage users."
		}

		ensureResellerLimitsFile(newReseller)
		limits, _, ok := readResellerLimits(newReseller)
		if !ok {
			return false, "Failed to read limits for reseller '" + newReseller + "'."
		}
		var currentAccounts int
		if err := u.MySQL.QueryRow(`SELECT COUNT(*) FROM users WHERE owner = ?`, newReseller).Scan(&currentAccounts); err != nil {
			return false, "Failed to verify reseller account limit."
		}
		if maxAccounts, capped := resellerMaxAccounts(limits); capped && currentAccounts >= maxAccounts {
			return false, fmt.Sprintf("Reseller '%s' has reached the maximum account limit (%d).", newReseller, maxAccounts)
		}
		var planID int
		if err := u.MySQL.QueryRow(`SELECT plan_id FROM users WHERE username = ?`, username).Scan(&planID); err == nil && !resellerPlanAllowed(newReseller, planID) {
			return false, fmt.Sprintf("The user's plan is not assigned to reseller '%s'.", newReseller)
		}
		if resellerOverDisk(limits) {
			return false, fmt.Sprintf("Reseller '%s' has reached the maximum disk usage limit.", newReseller)
		}
	}

	var err error
	if hasReseller {
		_, err = u.MySQL.Exec(`UPDATE users SET owner = ? WHERE username = ?`, newReseller, username)
	} else {
		_, err = u.MySQL.Exec(`UPDATE users SET owner = NULL WHERE username = ?`, username)
	}
	if err != nil {
		return false, err.Error()
	}

	if hasReseller {
		var currentAccounts int
		if err := u.MySQL.QueryRow(`SELECT COUNT(*) FROM users WHERE owner = ?`, newReseller).Scan(&currentAccounts); err == nil {
			saveResellerAccounts(newReseller, currentAccounts)
		}
	}
	if ok, out := syncAccountOwner(username); !ok {
		log.Printf("owner of %s changed, but not its branding: %s", username, out)
	}
	return true, ""
}

// ensureResellerLimitsFile creates a missing limits file from the template, same as opencli does
func ensureResellerLimitsFile(reseller string) {
	path := paneldb.ResellerConfigDir + "/" + reseller + ".json"
	if _, err := os.Stat(path); err == nil {
		return
	}
	raw, err := os.ReadFile(paneldb.ResellerTemplatePath)
	if err != nil {
		raw = []byte(`{"max_accounts":0,"current_accounts":0,"allowed_plans":[],"max_disk_blocks":0,"current_disk_blocks":0}`)
	}
	os.MkdirAll(paneldb.ResellerConfigDir, 0755)
	os.WriteFile(path, raw, 0644)
}

func resellerPlanAllowed(reseller string, planID int) bool {
	ids, _ := paneldb.AllowedPlansForReseller(reseller)
	for _, id := range ids {
		if id == planID {
			return true
		}
	}
	return false
}

// resellerOverDisk is the soft disk limit, 0 or missing max_disk_blocks means unlimited
func resellerOverDisk(limits map[string]interface{}) bool {
	limit := limitNumber(limits["max_disk_blocks"])
	return limit > 0 && limitNumber(limits["current_disk_blocks"]) >= limit
}

func limitNumber(v interface{}) float64 {
	switch t := v.(type) {
	case float64:
		return t
	case string:
		n, _ := strconv.ParseFloat(strings.TrimSpace(t), 64)
		return n
	}
	return 0
}

func readResellerLimits(reseller string) (limits map[string]interface{}, path string, ok bool) {
	path = paneldb.ResellerConfigDir + "/" + reseller + ".json"
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, path, false
	}
	if json.Unmarshal(raw, &limits) != nil {
		return nil, path, false
	}
	return limits, path, true
}

// opencliLockDir has the lock files of opencli, see conf.Lock there
var opencliLockDir = "/run/lock/opencli"

// saveResellerAccounts writes the number of accounts and keeps what opencli may have changed in the file meanwhile
func saveResellerAccounts(reseller string, accounts int) {
	path := paneldb.ResellerConfigDir + "/" + reseller + ".json"
	os.MkdirAll(opencliLockDir, 0700)
	lock, err := os.OpenFile(opencliLockDir+"/"+strings.ReplaceAll(strings.Trim(path, "/"), "/", "_")+".lock", os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if err == nil {
		defer lock.Close()
		syscall.Flock(int(lock.Fd()), syscall.LOCK_EX)
	}
	limits, _, ok := readResellerLimits(reseller)
	if !ok {
		return
	}
	limits["current_accounts"] = accounts
	out, err := json.MarshalIndent(limits, "", "  ")
	if err != nil || os.WriteFile(path+".tmp", out, 0644) != nil {
		os.Remove(path + ".tmp")
		return
	}
	os.Rename(path+".tmp", path)
}

// max_accounts can be "unlimited", 0 for no cap, or a number as JSON or string
func resellerMaxAccounts(limits map[string]interface{}) (max int, capped bool) {
	switch v := limits["max_accounts"].(type) {
	case string:
		if v == "" || v == "unlimited" || v == "0" {
			return 0, false
		}
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return 0, false
		}
		return n, true
	case float64:
		if v <= 0 {
			return 0, false
		}
		return int(v), true
	default:
		return 0, false
	}
}
