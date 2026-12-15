// This file implements the JSON REST API's user-export endpoints: the
// JSON counterpart to user_export.go's HTML Export tab (the "Generate
// full account backup" option) on /users/{username}. Reuses the exact
// same plumbing -- only the request/response shape differs.
package handlers

import (
	"net/http"

	"openadmin/internal/auth"
)

// APIUserExport bundles the /api/users/{username}/export/* handlers.
type APIUserExport struct {
	Users *Users
}

// user_export.go calls auth.CurrentUser which only sees session users, so put the JWT user there or it panics on nil
func withActingUser(r *http.Request) *http.Request {
	return auth.WithCurrentUser(r, APIUserFromContext(r))
}

// ServeStatus handles GET /api/users/{username}/export/status.
func (a *APIUserExport) ServeStatus(w http.ResponseWriter, r *http.Request) {
	a.Users.ServeUserExportStatus(w, withActingUser(r))
}

// runs opencli user-backup --account <username> in the background, poll ServeStatus for progress and the archive
func (a *APIUserExport) ServeCreate(w http.ResponseWriter, r *http.Request) {
	a.Users.ServeUserExportCreate(w, withActingUser(r))
}

// ServeDownload handles GET /api/users/{username}/export/download/{filename...}.
func (a *APIUserExport) ServeDownload(w http.ResponseWriter, r *http.Request) {
	a.Users.ServeUserExportDownload(w, withActingUser(r))
}

// ServeDelete handles POST /api/users/{username}/export/delete (JSON body {"filename": "..."}).
func (a *APIUserExport) ServeDelete(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Filename string `json:"filename"`
	}
	if !apiDecodeJSONBody(r, &body) {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
		return
	}
	// ServeUserExportDelete reads filename from the form, filling Form and PostForm makes its ParseForm a no-op, same trick as ServeSwapAction
	values := map[string][]string{"filename": {body.Filename}}
	r.Form = values
	r.PostForm = values

	a.Users.ServeUserExportDelete(w, withActingUser(r))
}
