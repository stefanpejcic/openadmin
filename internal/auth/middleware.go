package auth

import (
	"crypto/hmac"
	"net/http"
	"net/url"
	"strings"

	"openadmin/internal/server"
)

// Options bundles the config-driven knobs the middleware needs, injected explicitly instead of a global config singleton so it's easy to test and see at the call site
type Options struct {
	// terminates a session if the client's IP changes mid-session
	ValidateSessionIP bool
}

// WriteGuard answers a request itself and returns true when it may not go on, main sets it
var WriteGuard func(w http.ResponseWriter, r *http.Request) bool

// Guarded runs WriteGuard before a handler, after the login check
func Guarded(w http.ResponseWriter, r *http.Request, next http.HandlerFunc) {
	if WriteGuard == nil || !WriteGuard(w, r) {
		next(w, r)
	}
}

// RequireLogin redirects anonymous requests to /login?next=<relative path>. A relative path keeps the redirect same-origin so there's no need for a separate same-domain guard.
func RequireLogin(mgr *Manager, opts Options, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !IsAuthenticated(r) {
			redirectToLogin(w, r)
			return
		}
		Guarded(w, r, next)
	}
}

// RequireAdmin is RequireLogin plus a 403 for the "reseller" role
func RequireAdmin(mgr *Manager, opts Options, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !IsAuthenticated(r) {
			redirectToLogin(w, r)
			return
		}
		if CurrentUser(r).Role == "reseller" {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		Guarded(w, r, next)
	}
}

// RedirectToLogin sends an anonymous visitor to /login, for handlers outside RequireLogin like the 404 page
func RedirectToLogin(w http.ResponseWriter, r *http.Request) { redirectToLogin(w, r) }

func redirectToLogin(w http.ResponseWriter, r *http.Request) {
	next := r.URL.RequestURI()
	http.Redirect(w, r, "/login?next="+url.QueryEscape(next), http.StatusSeeOther)
}

// ValidateSessionIPMiddleware logs out a session that comes from another IP than it started from.
func ValidateSessionIPMiddleware(mgr *Manager, opts Options) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !opts.ValidateSessionIP || shouldSkipIPValidation(r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}
			if IsAuthenticated(r) {
				currentIP := server.GetClientIP(r)
				sessionIP, ok := SessionUserIP(mgr, r)
				if ok && sessionIP != "" && sessionIP != currentIP {
					_ = LogoutUser(w, r, mgr)
					AddFlash(w, r, mgr, "Your session has expired due to an IP address change. Please log in again.", "danger")
					http.Redirect(w, r, "/login", http.StatusSeeOther)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func shouldSkipIPValidation(path string) bool {
	switch {
	case path == "/login", path == "/send_email":
		return true
	case len(path) >= 4 && path[:4] == "/api":
		return true
	case len(path) >= 8 && path[:8] == "/static/":
		return true
	default:
		return false
	}
}

// BasicAuthMiddleware asks for a password before the login page, /api, /send_email and /imav have their own auth and are skipped.
func BasicAuthMiddleware(enabled bool, username, password string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		if !enabled {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if shouldSkipBasicAuth(r.URL.Path) {
				next.ServeHTTP(w, r)
				return
			}
			gotUser, gotPass, ok := r.BasicAuth()
			if !ok || !hmac.Equal([]byte(gotUser), []byte(username)) || !hmac.Equal([]byte(gotPass), []byte(password)) {
				w.Header().Set("WWW-Authenticate", `Basic realm="OpenAdmin"`)
				http.Error(w, "Unauthorized", http.StatusUnauthorized)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

func shouldSkipBasicAuth(path string) bool {
	switch {
	case path == "/send_email":
		return true
	case strings.HasPrefix(path, "/imav/"):
		return true
	case strings.HasPrefix(path, "/api/"):
		return true
	default:
		return false
	}
}
