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
	"disk_style": "hdd",
	"io_style":   "rings",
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
