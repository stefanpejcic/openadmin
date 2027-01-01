package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"runtime/debug"
	"strings"
	"time"

	"openadmin/internal/auth"
	"openadmin/internal/config"
	"openadmin/internal/webtemplates"
)

// log dirs to create, ErrorLogPath and appendLogLine live in login.go
var ErrorLogDirs = []string{"/var/log/openpanel/admin", "/var/log/openpanel/user"}

// EnsureErrorLogDirs creates the dirs, safe to call again
func EnsureErrorLogDirs() {
	for _, dir := range ErrorLogDirs {
		os.MkdirAll(dir, 0755)
	}
}

// logError appends to ErrorLogPath, no rotation since nothing needs it small
func logError(format string, args ...interface{}) {
	appendLogLine(ErrorLogPath, fmt.Sprintf("%s - "+format, append([]interface{}{time.Now()}, args...)...))
}

// apiEnabled is [PANEL] api=on in openpanel.config, read fresh not cached
func apiEnabled() bool { return apiEnabledIn(config.Load(config.OpenpanelConfigPath)) }

func apiEnabledIn(c config.Data) bool {
	return strings.EqualFold(c.Get("PANEL", "api", "off"), "on")
}

func renderErrorPage(w http.ResponseWriter, r *http.Request, errorMessage string, errorCode int) {
	// the error page has the whole panel menu and hostname, anonymous visitors get the login page like any other route instead
	if !auth.IsAuthenticated(r) {
		if errorCode == http.StatusNotFound {
			auth.RedirectToLogin(w, r)
			return
		}
		http.Error(w, errorMessage, errorCode)
		return
	}
	w.WriteHeader(errorCode)
	title := "Something went wrong"
	switch errorCode {
	case http.StatusNotFound:
		title = "Page not found"
		if errorMessage == title {
			errorMessage = "The address is wrong, or the page was moved."
		}
	case http.StatusForbidden:
		title = "No access"
		if errorMessage == "Forbidden" {
			errorMessage = "Your account isn't allowed to open this. Ask the main administrator of the server."
		}
	}
	webtemplates.Render(w, "system_error.html", mergeChrome(map[string]interface{}{
		"ErrorMessage": errorMessage,
		"ErrorCode":    errorCode,
		"Title":        title,
		"NotFound":     errorCode < http.StatusInternalServerError,
	}, r, title))
}

// NotFoundHandler replaces Go's plain text 404, JSON for /api/ when the API is on and an HTML page for the rest
func NotFoundHandler(mux *http.ServeMux) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, pattern := mux.Handler(r); pattern != "" {
			mux.ServeHTTP(w, r)
			return
		}

		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			if apiEnabled() {
				json.NewEncoder(w).Encode(map[string]string{
					"error": "This api route does not exist. Please check the documentation: https://openpanel.com/docs/admin/api/",
				})
			} else {
				json.NewEncoder(w).Encode(map[string]string{
					"error": "API access is disabled! To enable api access OpenAdmin > Settings",
				})
			}
			return
		}

		renderErrorPage(w, r, "Page not found", http.StatusNotFound)
	})
}

// plainError holds back the text of http.Error, so a person who opened the page gets it with the menu around
type plainError struct {
	http.ResponseWriter
	code int
	text strings.Builder
	sent bool
}

func (p *plainError) WriteHeader(code int) {
	if p.code != 0 {
		return
	}
	if !p.sent && code >= 400 && strings.HasPrefix(p.Header().Get("Content-Type"), "text/plain") {
		p.code = code
		return
	}
	p.sent = true
	p.ResponseWriter.WriteHeader(code)
}

func (p *plainError) Write(b []byte) (int, error) {
	if p.code != 0 {
		return p.text.Write(b)
	}
	p.sent = true
	return p.ResponseWriter.Write(b)
}

func (p *plainError) Flush() {
	if f, ok := p.ResponseWriter.(http.Flusher); ok && p.code == 0 {
		p.sent = true
		f.Flush()
	}
}

func (p *plainError) Unwrap() http.ResponseWriter { return p.ResponseWriter }

// ErrorPageMiddleware shows plain text errors as a page of the panel when the browser opened the address itself
func ErrorPageMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Sec-Fetch-Mode") != "navigate" || r.Header.Get("Sec-Fetch-Dest") != "document" || !auth.IsAuthenticated(r) {
			next.ServeHTTP(w, r)
			return
		}
		p := &plainError{ResponseWriter: w}
		next.ServeHTTP(p, r)
		if p.code == 0 {
			return
		}
		w.Header().Del("Content-Type")
		w.Header().Del("Content-Length")
		renderErrorPage(w, r, strings.TrimSpace(p.text.String()), p.code)
	})
}

// RecoverMiddleware logs a panic and renders the HTML error page, JSON bodies are only for errors we return on purpose
func RecoverMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				// a handler aborting a half sent response wants the connection dropped, not an error page appended
				if rec == http.ErrAbortHandler {
					panic(rec)
				}
				logError("Unhandled exception: %v\n%s", rec, debug.Stack())
				message := fmt.Sprintf("%v", rec)
				if message == "" {
					message = "An unexpected error occurred"
				}
				renderErrorPage(w, r, message, http.StatusInternalServerError)
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// JSON 400 instead of gorilla/csrf's plain text 403
func CSRFErrorHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]string{
			"error":   "CSRF error",
			"message": "CSRF token missing or incorrect.",
		})
	})
}
