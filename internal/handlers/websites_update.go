package handlers

import (
	"net/http"
	"strings"
	"sync"

	"openadmin/internal/activity"
	"openadmin/internal/auth"
)

// wpUpdateJob is one site's WordPress update, a finished one stays so the row can show why it failed
type wpUpdateJob struct {
	Running bool
	OK      bool
	Message string
}

var (
	wpUpdatesMu sync.Mutex
	wpUpdates   = map[int]wpUpdateJob{}
	// each update downloads and unpacks all of WordPress, so many selected sites wait here
	wpUpdateSlots = make(chan struct{}, 2)
)

// wpUpdateRun is a var so tests don't run opencli
var wpUpdateRun = func(site string) (bool, string) {
	ok, msg := runOpenCLI("The update failed.", "opencli", "websites-update", site)
	return ok, strings.TrimPrefix(msg, "Error: ")
}

func wpUpdateOf(id int) wpUpdateJob {
	wpUpdatesMu.Lock()
	defer wpUpdatesMu.Unlock()
	return wpUpdates[id]
}

// startWPUpdate updates the site in the background, false when it's already being updated
func startWPUpdate(id int, site string) bool {
	wpUpdatesMu.Lock()
	defer wpUpdatesMu.Unlock()
	if wpUpdates[id].Running {
		return false
	}
	wpUpdates[id] = wpUpdateJob{Running: true}
	go func() {
		wpUpdateSlots <- struct{}{}
		defer func() { <-wpUpdateSlots }()
		ok, msg := wpUpdateRun(site)
		wpUpdatesMu.Lock()
		defer wpUpdatesMu.Unlock()
		wpUpdates[id] = wpUpdateJob{OK: ok, Message: msg}
	}()
	return true
}

// CanUpdate is true for a WordPress site with a newer version that isn't being updated already
func (s websiteRow) CanUpdate() bool {
	return s.LatestVersion != "" && s.Owner != "" && !s.Suspended() && !s.Update.Running
}

// HandleUpdate handles POST /websites/update, updates WordPress core of one site
func (ws *Websites) HandleUpdate(w http.ResponseWriter, r *http.Request) {
	flash := func(msg, category string) {
		if category == "error" {
			activity.Fail(r.Context())
		}
		_ = auth.AddFlash(w, r, ws.Sessions, msg, category)
		http.Redirect(w, r, "/websites", http.StatusSeeOther)
	}
	site, ok := ws.siteFor(r, r.FormValue("id"))
	switch {
	case !ok:
		flash("Website not found.", "error")
	case !site.IsWordPress():
		flash("Only WordPress sites can be updated here.", "error")
	case !startWPUpdate(site.ID, site.SiteName):
		flash(site.SiteName+" is already being updated.", "error")
	default:
		activity.Describe(r.Context(), "Started WordPress update of "+site.SiteName)
		flash("Updating WordPress on "+site.SiteName+", the new version shows in the list when it's done.", "info")
	}
}
