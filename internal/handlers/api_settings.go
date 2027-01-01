package handlers

import (
	"net/http"
	"os"
	"os/exec"
	"strings"

	"github.com/gorilla/csrf"

	"openadmin/internal/apidocs"
	"openadmin/internal/auth"
	"openadmin/internal/config"
	"openadmin/internal/webtemplates"
)

// APISettings bundles the /settings/api* handlers.
type APISettings struct {
	Sessions  *auth.Manager
	SecretKey string
}

// APILogPath is where API requests/responses get logged.
var APILogPath = "/var/log/openpanel/admin/api.log"

// plain text endpoint list from api_endpoints.json, curl examples use the scheme and host of this request
func (a *APISettings) ServeAPIEndpointsList(w http.ResponseWriter, r *http.Request) {
	scheme := r.Header.Get("X-Forwarded-Proto")
	if scheme == "" {
		if r.TLS != nil {
			scheme = "https"
		} else {
			scheme = "http"
		}
	}
	host := r.Header.Get("X-Forwarded-Host")
	if host == "" {
		host = r.Host
	}

	w.Header().Set("Content-Type", "text/plain")
	render := apidocs.Text
	if IsReseller(r) {
		render = apidocs.ResellerText
	}
	text, err := render(scheme + "://" + host)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		w.Write([]byte("Unable to build the endpoints list: " + err.Error()))
		return
	}
	w.Write([]byte(text))
}

// ServeResellerSpec handles GET /settings/api/openapi.yaml, the reference without the endpoints a reseller can't call
func (a *APISettings) ServeResellerSpec(w http.ResponseWriter, r *http.Request) {
	spec, err := apidocs.ResellerSpec()
	if err != nil {
		http.Error(w, "Unable to build the API reference.", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/yaml")
	_, _ = w.Write(spec)
}

type apiSettingsPageData struct {
	webtemplates.Chrome
	CSRFToken        string
	Flashes          []auth.Flash
	BasicAuthEnabled string
	APIStatus        string
	Token            string
}

// ServeAPISettings handles GET/POST /settings/api and /settings/api/.
func (a *APISettings) ServeAPISettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if denyReseller(w, r) {
			return
		}
		r.ParseForm()
		action := strings.ToLower(r.PostFormValue("action"))
		if action != "on" && action != "off" {
			writeJSONError(w, http.StatusBadRequest, "Invalid action.")
			return
		}

		out, err := exec.Command("opencli", "config", "update", "api", action).CombinedOutput()
		if err != nil {
			cmdRepr := "['opencli', 'config', 'update', 'api', '" + action + "']"
			auth.AddFlash(w, r, a.Sessions, "Error executing opencli: '"+cmdRepr+"': "+string(out), "error")
		} else if strings.Contains(string(out), "Updated api to") {
			notifySentinel(r, "admin_api", "OpenAdmin API is "+action, "API access for the administrator-level panel is now: "+action+".")

			// no restart needed since openpanel.config is read fresh, restarting admin here used to kill this very POST mid response
			http.Redirect(w, r, "/settings/api", http.StatusSeeOther)
			return
		} else {
			auth.AddFlash(w, r, a.Sessions, "API could not be updated.", "warning")
		}
	}

	if r.URL.Query().Get("view") == "api_log" {
		if denyReseller(w, r) {
			return
		}
		content, err := os.ReadFile(APILogPath)
		w.Header().Set("Content-Type", "text/plain")
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			w.Write([]byte("Unable to read the api log file: " + err.Error()))
			return
		}
		w.Write(content)
		return
	}

	cfg := config.Load(config.OpenpanelConfigPath)
	basicAuthEnabled := "off"
	if cfg.Get("PANEL", "basic_auth", "no") == "yes" {
		basicAuthEnabled = "on"
	}
	apiStatus := cfg.Get("PANEL", "api", "on")

	// mint a token for the logged-in admin so Swagger's Try it out works without a separate login
	var token string
	if basicAuthEnabled == "off" && apiStatus == "on" {
		if u := auth.CurrentUser(r); u != nil {
			token, _ = createAPIToken(u.Username, a.SecretKey)
		}
	}

	webtemplates.Render(w, "settings_api.html", apiSettingsPageData{
		Chrome:           buildChrome(r, "API"),
		CSRFToken:        csrf.Token(r),
		Flashes:          auth.PopFlashes(w, r, a.Sessions),
		BasicAuthEnabled: basicAuthEnabled,
		APIStatus:        apiStatus,
		Token:            token,
	})
}
