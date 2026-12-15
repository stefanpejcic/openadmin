// This file implements the domains-list PHP-version editor: GET/POST
// /php/{value}, where value is either a username (the default PHP version
// new domains get, via `opencli php-default`) or a domain (that domain's
// own PHP version override, via `opencli php-domain`) -- distinguished by
// isDomain, the same way the rest of this codebase tells the two apart,
// since a domain always contains a dot and a username never does. Also
// implements GET /php/{username}/available, which lists that user's
// PHP-FPM versions as declared by their docker-compose.yml, cached for an
// hour since that file rarely changes.
package handlers

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// swapped in tests, nonzero exit isn't an error since php-domain prints ERROR for LiteSpeed and still exits 0, so always look at the text
var phpDomainVersionGetRun = func(domain string) (string, error) {
	out, err := exec.Command("opencli", "php-domain", domain).CombinedOutput()
	if _, isExit := err.(*exec.ExitError); isExit {
		return string(out), nil
	}
	return string(out), err
}

var phpDomainVersionSetRun = func(domain, version string) (string, error) {
	out, err := exec.Command("opencli", "php-domain", domain, "--update", version).CombinedOutput()
	if _, isExit := err.(*exec.ExitError); isExit {
		return string(out), nil
	}
	return string(out), err
}

// parses "Domain '<domain>' (owned by user: <owner>) uses PHP version: <version>"
var domainPHPVersionRE = regexp.MustCompile(`^Domain '.+' \(owned by user: (.+)\) uses PHP version: (.+)$`)

// version from "Default PHP version for user '<username>' is: <version>", "" for anything else
func parseDefaultPHPVersionOutput(username, output string) string {
	output = strings.TrimSpace(output)
	prefix := "Default PHP version for user '" + username + "' is: "
	if strings.HasPrefix(output, prefix) {
		return strings.TrimPrefix(output, prefix)
	}
	return ""
}

// defaultPHPVersionFor is "" when unknown so /users/<username> just hides the field
func defaultPHPVersionFor(username string) string {
	output, err := phpDefaultVersionGetRun(username)
	if err != nil {
		return ""
	}
	return parseDefaultPHPVersionOutput(username, output)
}

// ServePHPVersion handles GET/POST /php/{value}.
func (p *PHP) ServePHPVersion(w http.ResponseWriter, r *http.Request) {
	value := r.PathValue("value")
	scope := scopeFor(r, p.MySQL)
	if (isDomain(value) && !scope.AllowsDomain(value)) || (!isDomain(value) && !scope.AllowsUser(value)) {
		writeJSONError(w, http.StatusForbidden, "Forbidden")
		return
	}
	if isDomain(value) {
		p.servePHPVersionForDomain(w, r, value)
		return
	}
	p.servePHPVersionForUser(w, r, value)
}

func (p *PHP) servePHPVersionForUser(w http.ResponseWriter, r *http.Request, username string) {
	if r.Method == http.MethodPost {
		version := strings.TrimSpace(r.FormValue("version"))
		if version == "" {
			writeJSONError(w, http.StatusBadRequest, "version is required")
			return
		}
		if err := phpDefaultVersionSetRun(username, version); err != nil {
			writeJSONStatus(w, http.StatusInternalServerError, map[string]interface{}{
				"error":   "Failed to update default PHP version",
				"details": err.Error(),
			})
			return
		}
		writeJSON(w, map[string]string{"username": username, "version": version})
		return
	}

	output, err := phpDefaultVersionGetRun(username)
	if err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]interface{}{
			"error":   "Failed to retrieve default PHP version",
			"details": err.Error(),
		})
		return
	}
	if version := parseDefaultPHPVersionOutput(username, output); version != "" {
		writeJSON(w, map[string]string{"username": username, "version": version})
		return
	}
	writeJSONError(w, http.StatusBadRequest, firstLine(strings.TrimSpace(output)))
}

func (p *PHP) servePHPVersionForDomain(w http.ResponseWriter, r *http.Request, domain string) {
	if r.Method == http.MethodPost {
		version := strings.TrimSpace(r.FormValue("version"))
		if version == "" {
			writeJSONError(w, http.StatusBadRequest, "version is required")
			return
		}
		// opencli takes any version string, so check it against what the owner actually has
		if owner, ok := p.domainOwnerLacksPHP(domain, version); ok {
			writeJSONError(w, http.StatusBadRequest, "PHP "+version+" is not available for user "+owner+".")
			return
		}
		output, err := phpDomainVersionSetRun(domain, version)
		if err != nil {
			writeJSONStatus(w, http.StatusInternalServerError, map[string]interface{}{
				"error":   "Failed to update PHP version",
				"details": err.Error(),
			})
			return
		}
		trimmed := strings.TrimSpace(output)
		if strings.HasPrefix(trimmed, "Updated PHP version") {
			writeJSON(w, map[string]string{"domain": domain, "version": version})
			return
		}
		writeJSONError(w, http.StatusBadRequest, firstLine(trimmed))
		return
	}

	output, err := phpDomainVersionGetRun(domain)
	if err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]interface{}{
			"error":   "Failed to retrieve PHP version",
			"details": err.Error(),
		})
		return
	}
	trimmed := strings.TrimSpace(output)
	if m := domainPHPVersionRE.FindStringSubmatch(trimmed); m != nil {
		writeJSON(w, map[string]string{"domain": domain, "owner": m[1], "version": m[2]})
		return
	}
	writeJSONError(w, http.StatusBadRequest, firstLine(trimmed))
}

// php-fpm-8.2 style service names
var phpFPMServiceRE = regexp.MustCompile(`^php-fpm-(\d+\.\d+)$`)

// reads php-fpm-<version> services straight from the context's docker-compose.yml, sorted, swapped in tests
var availablePHPVersionsRun = func(context string) ([]string, error) {
	data, err := os.ReadFile(filepath.Join("/home", context, "docker-compose.yml"))
	if err != nil {
		return nil, err
	}
	return parsePHPFPMServiceVersions(data)
}

// php-fpm-<version> services from the top-level services map, sorted, split out so it's testable on bytes
func parsePHPFPMServiceVersions(data []byte) ([]string, error) {
	var parsed struct {
		Services map[string]interface{} `yaml:"services"`
	}
	if err := yaml.Unmarshal(data, &parsed); err != nil {
		return nil, err
	}
	versions := make([]string, 0, len(parsed.Services))
	for name := range parsed.Services {
		if m := phpFPMServiceRE.FindStringSubmatch(name); m != nil {
			versions = append(versions, m[1])
		}
	}
	sort.Strings(versions)
	return versions, nil
}

type phpAvailableVersionsCacheEntry struct {
	versions []string
	err      error
	expires  time.Time
}

var (
	phpAvailableVersionsCacheMu sync.Mutex
	phpAvailableVersionsCache   = map[string]phpAvailableVersionsCacheEntry{}
	phpAvailableVersionsTTL     = time.Hour
)

// cached per context, the compose file only changes with the webserver/PHP setup so no need to parse it every time
func cachedAvailablePHPVersions(context string) ([]string, error) {
	phpAvailableVersionsCacheMu.Lock()
	if entry, ok := phpAvailableVersionsCache[context]; ok && time.Now().Before(entry.expires) {
		phpAvailableVersionsCacheMu.Unlock()
		return entry.versions, entry.err
	}
	phpAvailableVersionsCacheMu.Unlock()

	versions, err := availablePHPVersionsRun(context)

	phpAvailableVersionsCacheMu.Lock()
	phpAvailableVersionsCache[context] = phpAvailableVersionsCacheEntry{versions: versions, err: err, expires: time.Now().Add(phpAvailableVersionsTTL)}
	phpAvailableVersionsCacheMu.Unlock()

	return versions, err
}

// domainOwnerLacksPHP reports true only when the owner's version list was read and version isn't in it
func (p *PHP) domainOwnerLacksPHP(domain, version string) (string, bool) {
	if p.MySQL == nil {
		return "", false
	}
	out, err := phpDomainVersionGetRun(domain)
	if err != nil {
		return "", false
	}
	m := domainPHPVersionRE.FindStringSubmatch(strings.TrimSpace(out))
	if m == nil {
		return "", false
	}
	context, err := queryContextByUsername(p.MySQL, m[1])
	if err != nil || context == "" {
		return "", false
	}
	versions, err := cachedAvailablePHPVersions(context)
	if err != nil || len(versions) == 0 {
		return "", false
	}
	for _, v := range versions {
		if v == version {
			return "", false
		}
	}
	return m[1], true
}

// ServePHPAvailableVersions handles GET /php/{username}/available.
func (p *PHP) ServePHPAvailableVersions(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	if !scopeFor(r, p.MySQL).AllowsUser(username) {
		writeJSONError(w, http.StatusForbidden, "Forbidden")
		return
	}
	context, err := queryContextByUsername(p.MySQL, username)
	if err != nil || context == "" {
		writeJSONError(w, http.StatusNotFound, "User not found")
		return
	}
	versions, err := cachedAvailablePHPVersions(context)
	if err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]interface{}{
			"error":   "Failed to read available PHP versions",
			"details": err.Error(),
		})
		return
	}
	writeJSON(w, map[string]interface{}{"username": username, "versions": versions})
}
