// the only top-level files served without a login

package handlers

import (
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
)

// static files come from GeneralOverrideDir if the admin put one there, else the bundled StaticDir, config files from GeneralConfigDir, admin-only ones only exist in the override dir
var (
	GeneralStaticFiles    = map[string]bool{"robots.txt": true, "security.txt": true}
	GeneralConfigFiles    = map[string]bool{"shortcuts.json": true}
	GeneralAdminOnlyFiles = map[string]bool{"custom.css": true}

	GeneralConfigDir   = "/etc/openpanel/openadmin/config"
	GeneralOverrideDir = "/usr/local/admin"
)

// GeneralStatic serves /{filename}, no auth since these are public
type GeneralStatic struct {
	// bundled defaults, embedded staticassets in production and a MapFS in tests
	Static fs.FS
}

// ServeFile handles GET /{filename}.
func (g *GeneralStatic) ServeFile(w http.ResponseWriter, r *http.Request) {
	filename := r.PathValue("filename")

	switch {
	case GeneralStaticFiles[filename]:
		if overridePath := filepath.Join(GeneralOverrideDir, filename); isRegularFile(overridePath) {
			http.ServeFile(w, r, overridePath)
			return
		}
		http.ServeFileFS(w, r, g.Static, filename)
	case GeneralConfigFiles[filename]:
		http.ServeFile(w, r, filepath.Join(GeneralConfigDir, filename))
	case GeneralAdminOnlyFiles[filename]:
		path := filepath.Join(GeneralOverrideDir, filename)
		if !isRegularFile(path) {
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, path)
	default:
		// a missing file like /robots.txt stays plain, an address without an extension was meant to be a page
		if filepath.Ext(filename) != "" {
			http.NotFound(w, r)
			return
		}
		renderErrorPage(w, r, "Page not found", http.StatusNotFound)
	}
}

// isRegularFile is true for an existing regular file, not a dir
func isRegularFile(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
