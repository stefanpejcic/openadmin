// Small adapters for /api routes that reuse an HTML page's handler through APIUI.
package handlers

import (
	"net/http"
	"os"
	"strconv"

	"openadmin/internal/config"
)

// APIUI is apiUI for main.go
func APIUI(next http.HandlerFunc) http.HandlerFunc { return apiUI(next) }

// WithPathValue sets a path value the page's route had and the API route doesn't, like {action}
func WithPathValue(key, value string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.SetPathValue(key, value)
		next(w, r)
	}
}

// WithPathAlias copies one path value to the name the page's handler reads
func WithPathAlias(from, to string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.SetPathValue(to, r.PathValue(from))
		next(w, r)
	}
}

// WithQuery adds a query parameter, mostly output=json for pages that answer JSON with it
func WithQuery(key, value string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		q.Set(key, value)
		r.URL.RawQuery = q.Encode()
		next(w, r)
	}
}

// WithFormAlias lets the API take a clearer field name than the page's form, the page's own name still works
func WithFormAlias(from, to string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		if v, ok := r.PostForm[from]; ok && r.PostForm.Get(to) == "" {
			r.PostForm[to] = v
			r.Form[to] = v
		}
		next(w, r)
	}
}

// APIUserPermissions turns {"features": [...]} into the one checkbox per feature form the permissions tab posts
func APIUserPermissions(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		features, ok := r.PostForm["features"]
		if !ok {
			writeJSONError(w, http.StatusBadRequest, "features is required, a list of feature names.")
			return
		}
		r.PostForm = map[string][]string{}
		r.Form = map[string][]string{}
		for _, f := range features {
			if f != "" {
				r.PostForm[f] = []string{"on"}
				r.Form[f] = []string{"on"}
			}
		}
		next(w, r)
	}
}

// openpanelSettingsKeys are the openpanel.config keys the OpenPanel settings page saves
func openpanelSettingsKeys() []string {
	keys := append([]string{}, openpanelIntFields...)
	keys = append(keys, "password_breach_check")
	return append(keys, openpanelStringFields...)
}

// ServeAPIOpenpanelSettings handles GET /api/settings/openpanel
func (o *OpenpanelSettings) ServeAPIOpenpanelSettings(w http.ResponseWriter, r *http.Request) {
	cfg := config.Load(OpenpanelSettingsConfigPath)
	out := map[string]interface{}{}
	for _, key := range openpanelSettingsKeys() {
		v := cfg.Get(openpanelSectionForKey(key), key, "")
		if n, err := strconv.Atoi(v); err == nil && isOpenpanelIntField(key) {
			out[key] = n
			continue
		}
		out[key] = v
	}
	writeJSON(w, out)
}

func isOpenpanelIntField(key string) bool {
	for _, k := range openpanelIntFields {
		if k == key {
			return true
		}
	}
	return false
}

// APIOpenpanelSettingsPatch fills the keys a request leaves out with their saved values, the page always posts all of them
func APIOpenpanelSettingsPatch(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		cfg := config.Load(OpenpanelSettingsConfigPath)
		for _, key := range openpanelSettingsKeys() {
			if _, sent := r.PostForm[key]; sent {
				continue
			}
			const unset = "\x00"
			saved := cfg.Get(openpanelSectionForKey(key), key, unset)
			// a string key that was never saved stays unsent, the page skips it then instead of failing on ""
			if saved == unset && !isOpenpanelIntField(key) && key != "password_breach_check" {
				continue
			}
			if saved == unset {
				saved = ""
			}
			v := []string{saved}
			if key == "password_breach_check" && v[0] == "" {
				v[0] = "no"
			}
			// the page saves "none" as an empty value, send it back the way the page would
			if key == "captcha_provider" && v[0] == "" {
				v[0] = "none"
			}
			r.PostForm[key] = v
			r.Form[key] = v
		}
		next(w, r)
	}
}

// ServeAPIFTPSettings handles GET /api/services/ftp/settings, the page only renders it as HTML
func (f *FTP) ServeAPIFTPSettings(w http.ResponseWriter, r *http.Request) {
	raw, err := os.ReadFile(FTPConfPath)
	if err != nil {
		writeJSONError(w, http.StatusNotFound, "FTP configuration not found.")
		return
	}
	writeJSON(w, map[string]interface{}{"status": checkFTPServerStatus(), "config_content": string(raw)})
}
