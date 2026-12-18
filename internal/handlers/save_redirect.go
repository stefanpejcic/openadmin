package handlers

import "net/http"

// redirectAfterSave opens the page again after a saved form, reloading the POST's own answer would send the form again without its files
func redirectAfterSave(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.Query().Get("output") == "json" {
		return false
	}
	http.Redirect(w, r, r.URL.RequestURI(), http.StatusSeeOther)
	return true
}
