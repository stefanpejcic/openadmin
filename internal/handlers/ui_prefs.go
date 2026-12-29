package handlers

import (
	"encoding/json"
	"io"
	"log"
	"net/http"

	"openadmin/internal/admindb"
	"openadmin/internal/auth"
)

// UIPrefDB is set at startup, without it no section is shown and nothing is remembered
var UIPrefDB *admindb.DB

// uiPrefValues are the small choices a page can save for the signed-in admin, an empty value is the default
var uiPrefValues = map[string]string{
	"intro_dns-cluster":  "1",
	"intro_multi-server": "1",
	"intro_migrate":      "1",
	"intro_bot-control":  "1",
	"intro_resellers":    "1",
	"intro_crowdsec":     "1",
	"intro_imunify":      "1",
	"intro_email":        "1",
	"intro_ftp":          "1",
	"intro_rspamd":       "1",
	"intro_waf":          "1",
	"intro_csf":          "1",
	"disk_style":         "hdd",
	"io_style":           "rings",
}

// UIPref is an admin's saved choice, a cluster master also puts its own into the pages of its other servers
func UIPref(userID int64, key string) string {
	if UIPrefDB == nil || uiPrefValues[key] == "" {
		return ""
	}
	v, err := UIPrefDB.Pref(userID, key)
	if err != nil {
		log.Printf("ui pref %s: %v", key, err)
	}
	return v
}

func uiPref(r *http.Request, key string) string {
	u := auth.CurrentUser(r)
	if u == nil {
		return ""
	}
	return UIPref(u.ID, key)
}

// showIntro says if a page explains what it's for, off is when it isn't in use yet and on when it is, seen in use it never comes back
func showIntro(r *http.Request, id string, off, on bool) bool {
	u := auth.CurrentUser(r)
	if UIPrefDB == nil || u == nil || u.Role == "reseller" || (!off && !on) {
		return false
	}
	key := "intro_" + id
	if UIPref(u.ID, key) != "" {
		return false
	}
	if on {
		if err := UIPrefDB.SetPref(u.ID, key, uiPrefValues[key]); err != nil {
			log.Printf("ui pref %s: %v", key, err)
		}
		return false
	}
	return true
}

// HandleUIPref handles POST /ui/pref with {"key", "value"}
func HandleUIPref(w http.ResponseWriter, r *http.Request) {
	u := auth.CurrentUser(r)
	if u == nil || UIPrefDB == nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	var body struct{ Key, Value string }
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<10)).Decode(&body); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	allowed := uiPrefValues[body.Key]
	if allowed == "" || (body.Value != "" && body.Value != allowed) {
		http.Error(w, "unknown setting", http.StatusBadRequest)
		return
	}
	if err := UIPrefDB.SetPref(u.ID, body.Key, body.Value); err != nil {
		http.Error(w, "could not save it", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
