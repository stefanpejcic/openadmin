// This file implements the shared plumbing for the JSON REST API under
// /api/*: JWT issuance/validation, the three role-gating middlewares used
// by every endpoint, and the "is the API even reachable right now" gate.
package handlers

import (
	"context"
	"database/sql"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"openadmin/internal/activity"
	"openadmin/internal/admindb"
	"openadmin/internal/config"
	"openadmin/internal/paneldb"
)

// APIJWTExpiry is how long an issued access token stays valid.
const APIJWTExpiry = 15 * time.Minute

// only the subject (username) is used after validation
type apiJWTClaims struct {
	jwt.RegisteredClaims
}

// createAPIToken signs an HS256 JWT for username valid for APIJWTExpiry
func createAPIToken(username, secretKey string) (string, error) {
	now := time.Now()
	claims := apiJWTClaims{
		RegisteredClaims: jwt.RegisteredClaims{
			Subject:   username,
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now),
			ExpiresAt: jwt.NewNumericDate(now.Add(APIJWTExpiry)),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString([]byte(secretKey))
}

// parseAPIToken validates the bearer token and returns its username
func parseAPIToken(r *http.Request, secretKey string) (string, bool) {
	authHeader := r.Header.Get("Authorization")
	tokenString, ok := strings.CutPrefix(authHeader, "Bearer ")
	if !ok || tokenString == "" {
		return "", false
	}

	claims := &apiJWTClaims{}
	token, err := jwt.ParseWithClaims(tokenString, claims, func(t *jwt.Token) (interface{}, error) {
		return []byte(secretKey), nil
	}, jwt.WithValidMethods([]string{"HS256"}))
	if err != nil || !token.Valid || claims.Subject == "" {
		return "", false
	}
	return claims.Subject, true
}

// APIAuth holds what /api handlers and their role middleware need
type APIAuth struct {
	DB        *admindb.DB
	MySQL     *sql.DB
	SecretKey string
}

// actingAPIUser is the active user behind the bearer token, nil if the token is bad or the user is gone
func (a *APIAuth) actingAPIUser(r *http.Request) *admindb.User {
	username, ok := parseAPIToken(r, a.SecretKey)
	if !ok {
		return nil
	}
	user, err := a.DB.UserByUsername(username)
	// a token issued before a suspension stops working right away
	if err != nil || !user.IsActive {
		return nil
	}
	return user
}

// ActingAPIUserOr404 does the role middleware lookup inline with the same 404 body, for routes that only need a valid token
func (a *APIAuth) ActingAPIUserOr404(w http.ResponseWriter, r *http.Request) (*admindb.User, bool) {
	user := a.actingAPIUser(r)
	if user == nil {
		writeJSONError(w, http.StatusNotFound, "User not found")
		return nil, false
	}
	return user, true
}

type apiUserContextKey struct{}
type apiUsernameContextKey struct{}

// withAPIUser puts the resolved user on the context so handlers don't parse the token again
func withAPIUser(r *http.Request, user *admindb.User) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), apiUserContextKey{}, user))
}

// withAPIUsername puts the raw JWT subject on the context, set even when the user row is gone
func withAPIUsername(r *http.Request, username string) *http.Request {
	activity.SetActor(r.Context(), username)
	return r.WithContext(context.WithValue(r.Context(), apiUsernameContextKey{}, username))
}

// APIUserFromContext is never nil under the role middlewares, under plain RequireAPIToken it's nil if the user was deleted, use APIUsernameFromContext then
func APIUserFromContext(r *http.Request) *admindb.User {
	user, _ := r.Context().Value(apiUserContextKey{}).(*admindb.User)
	return user
}

// APIUsernameFromContext is the JWT subject, always set once a RequireAPI middleware ran
func APIUsernameFromContext(r *http.Request) string {
	username, _ := r.Context().Value(apiUsernameContextKey{}).(string)
	return username
}

// RequireAPIToken only checks the token, no user lookup or role check, routes like /api/whoami work for a deleted user like they did in Python, handlers that need the user call ActingAPIUserOr404
func (a *APIAuth) RequireAPIToken(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		username, ok := parseAPIToken(r, a.SecretKey)
		if !ok {
			writeJSONError(w, http.StatusUnauthorized, "Missing or invalid token")
			return
		}
		user, _ := a.DB.UserByUsername(username)
		if user != nil && !user.IsActive {
			writeJSONError(w, http.StatusForbidden, "User is not active")
			return
		}
		next(w, withAPIUser(withAPIUsername(r, username), user))
	}
}

// RequireAPIAdmin lets admin and user roles through and blocks resellers
func (a *APIAuth) RequireAPIAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := a.actingAPIUser(r)
		if user == nil {
			writeJSONError(w, http.StatusNotFound, "User not found")
			return
		}
		if user.Role == "reseller" {
			writeJSONError(w, http.StatusForbidden, "Forbidden: administrator role required")
			return
		}
		next(w, withAPIUser(withAPIUsername(r, user.Username), user))
	}
}

// RequireAPIAdminOrReseller lets resellers in too, the handler must scope what they see with scopeFor
func (a *APIAuth) RequireAPIAdminOrReseller(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := a.actingAPIUser(r)
		if user == nil {
			writeJSONError(w, http.StatusNotFound, "User not found")
			return
		}
		next(w, withAPIUser(withAPIUsername(r, user.Username), user))
	}
}

// RequireAPISuperAdmin is role admin only, for reboot, root password and impersonation
func (a *APIAuth) RequireAPISuperAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := a.actingAPIUser(r)
		if user == nil || user.Role != "admin" {
			writeJSONError(w, http.StatusForbidden, "Only the Super Admin can perform this action.")
			return
		}
		next(w, withAPIUser(withAPIUsername(r, user.Username), user))
	}
}

// RequireAPIOwnerOrAdmin passes admin and user, a reseller has to own the account in {pathParam}
func (a *APIAuth) RequireAPIOwnerOrAdmin(pathParam string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user := a.actingAPIUser(r)
		if user == nil {
			writeJSONError(w, http.StatusNotFound, "User not found")
			return
		}
		target := r.PathValue(pathParam)
		// admins skip the owner lookup, and PathValue decodes %2F, so a name can't be a path
		if strings.ContainsAny(target, "/\\") || strings.Contains(target, "..") {
			writeJSONError(w, http.StatusBadRequest, "Invalid username")
			return
		}
		if target != "" && !paneldb.CheckIfOwnerForUser(a.MySQL, target, user.Username, user.Role) {
			writeJSONError(w, http.StatusForbidden, "Forbidden: you do not own this account")
			return
		}
		next(w, withAPIUser(withAPIUsername(r, user.Username), user))
	}
}

// apiFeatureEnabled needs any license key and [PANEL] api=on, otherwise every /api route acts unregistered, read fresh so toggling needs no restart
func apiFeatureEnabled() bool {
	licenseKey := config.Load(config.OpenpanelConfigPath).Get("LICENSE", "key", "")
	return licenseKey != "" && apiEnabled()
}

// RequireAPIFeatureEnabled returns the "API access is disabled" body instead of running next while the API is off
func RequireAPIFeatureEnabled(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !apiFeatureEnabled() {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			json.NewEncoder(w).Encode(map[string]string{
				"error": "API access is disabled! To enable api access OpenAdmin > Settings",
			})
			return
		}
		next(w, r)
	}
}
