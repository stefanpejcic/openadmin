package handlers

import (
	"encoding/json"
	"net/http"

	"openadmin/internal/admindb"
	"openadmin/internal/auth"
)

// APIWelcome bundles the /api/ and /api/whoami handlers.
type APIWelcome struct {
	DB        *admindb.DB
	SecretKey string
	Limiter   *auth.PerIPLimiter
}

// ServeWelcome handles GET/POST /api/.
func (a *APIWelcome) ServeWelcome(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, map[string]string{"message": "API is working!"})
		return
	}

	if !a.Limiter.Allow(clientIP(r)) {
		writeJSONError(w, http.StatusTooManyRequests, "Too many login attempts. Please try again later.")
		return
	}

	var body struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Code     string `json:"code"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON body")
		return
	}

	user, err := a.DB.UserByUsername(body.Username)
	if err != nil || !auth.CheckPasswordHash(user.PasswordHash, body.Password) {
		writeJSONError(w, http.StatusUnauthorized, "Invalid credentials")
		return
	}
	if !user.IsActive {
		writeJSONError(w, http.StatusForbidden, "User is not active")
		return
	}
	if !apiTOTPOK(w, user, body.Code) {
		return
	}

	token, err := createAPIToken(user.Username, a.SecretKey)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Could not issue token")
		return
	}
	writeJSON(w, map[string]string{"access_token": token})
}

// returns the JWT identity without touching admindb, so it still answers for a deleted user
func (a *APIWelcome) ServeWhoami(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]string{"logged_in_as": APIUsernameFromContext(r)})
}
