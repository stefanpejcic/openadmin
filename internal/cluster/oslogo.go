package cluster

import (
	"embed"
	"net/http"
	"os"
	"strings"
)

// served by the master, a server on an older version doesn't have them
//
//go:embed oslogo/*.png
var osLogos embed.FS

var osLogoNames = []struct{ prefix, file string }{
	{"Ubuntu", "ubuntu"}, {"Debian", "debian"}, {"AlmaLinux", "almalinux"}, {"Rocky Linux", "rockylinux"}, {"CentOS", "centos"},
}

// OSLogo is the address of the picture for an os-release name, empty for a system we have none for
func OSLogo(name string) string {
	for _, l := range osLogoNames {
		if strings.HasPrefix(name, l.prefix) {
			return "/_cluster/os/" + l.file + ".png"
		}
	}
	return ""
}

func (m *Manager) handleOSLogo(w http.ResponseWriter, r *http.Request) {
	raw, err := osLogos.ReadFile("oslogo/" + r.PathValue("file"))
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "public, max-age=604800")
	_, _ = w.Write(raw)
}

// localOS is PRETTY_NAME from /etc/os-release
func localOS() string {
	raw, _ := os.ReadFile("/etc/os-release")
	for _, line := range strings.Split(string(raw), "\n") {
		if name, ok := strings.CutPrefix(line, "PRETTY_NAME="); ok {
			return strings.Trim(strings.TrimSpace(name), `"`)
		}
	}
	return ""
}

// Logo is used by the servers table
func (h NodeHealth) Logo() string { return OSLogo(h.OS) }
