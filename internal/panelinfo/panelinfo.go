// Package panelinfo answers questions about the OpenPanel (port 2083) side of the install.
package panelinfo

import (
	"bufio"
	"os"
	"regexp"
	"strconv"
	"strings"

	"openadmin/internal/bootstrap"
)

// vars so tests can use scratch files
var (
	CaddyfilePath = "/etc/openpanel/caddy/Caddyfile"
	EnvPath       = "/root/.env"
	NoPortPath    = "/etc/openpanel/no_port"
)

const defaultPort = "2083"

var (
	domainLineRe = regexp.MustCompile(`^([\w.-]+)\s*\{`)
	portLineRe   = regexp.MustCompile(`^PORT="([0-9]+)"`)
)

// URL is where OpenPanel answers now, read fresh since the domain and port change without an OpenAdmin restart
func URL(publicIP string) string {
	host := Domain()
	if host == "" {
		host = publicIP
	}
	// without a cert the panel only speaks http
	if _, ok := bootstrap.CheckSSLExists(host); ok {
		return "https://" + host + ":" + Port()
	}
	return "http://" + publicIP + ":" + Port()
}

// Port is the same lookup as opencli port, 2083 when it's missing or bad
func Port() string {
	if _, err := os.Stat(NoPortPath); err == nil {
		return "443"
	}
	data, err := os.ReadFile(EnvPath)
	if err != nil {
		return defaultPort
	}
	for _, line := range strings.Split(string(data), "\n") {
		if m := portLineRe.FindStringSubmatch(line); m != nil {
			if n, err := strconv.Atoi(m[1]); err == nil && n > 0 && n <= 65535 {
				return m[1]
			}
			return defaultPort
		}
	}
	return defaultPort
}

// Domain is the separate user panel domain if there is one, else the hostname, empty when the panels are on the IP
func Domain() string {
	domain := blockDomain("USERPANEL DOMAIN")
	if domain == "" {
		domain = blockDomain("HOSTNAME DOMAIN")
	}
	// placeholder from the default Caddyfile
	if domain == "example.net" {
		return ""
	}
	return domain
}

func blockDomain(name string) string {
	f, err := os.Open(CaddyfilePath)
	if err != nil {
		return ""
	}
	defer f.Close()

	inBlock := false
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		switch {
		case strings.Contains(line, "# START "+name+" #"):
			inBlock = true
		case strings.Contains(line, "# END "+name+" #"):
			return ""
		case inBlock:
			if m := domainLineRe.FindStringSubmatch(line); m != nil {
				return m[1]
			}
		}
	}
	return ""
}
