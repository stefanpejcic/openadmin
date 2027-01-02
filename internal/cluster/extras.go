package cluster

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
)

const (
	GroupPlans   = "plans"
	GroupHosting = "hosting"
	GroupLimits  = "limits"

	extrasName = "extras.json"
)

// Extra is a kind of setting that isn't an ini value or a whole file, main adds them since they need more than this package has
type Extra struct {
	// keys start with it, like "plan:"
	Prefix, Group string
	Read          func() map[string]string
	// Fit drops or changes what the master has and this server can't use, nil takes everything
	Fit func(local, remote map[string]string)
	// Apply gets only what changes, keys without the prefix in all of them
	Apply func(values map[string]string) error
	// Remove takes back what a sync added, nil when that isn't possible or needed
	Remove func(names []string) error
}

// Extras are applied in this order and after the files, a plan needs its feature set first
var Extras []Extra

var (
	// these are edited by the admin but updates change them too, so they only sync between servers with the same version
	versionedGlobs = []string{
		"/etc/openpanel/php/options.txt",
		"/etc/openpanel/php/ini/*.ini",
		"/etc/openpanel/nginx/default_page.html",
		"/etc/openpanel/caddy/templates/suspended_user.html",
		"/etc/openpanel/caddy/templates/suspended_domain.html",
		"/etc/openpanel/caddy/templates/domain.conf",
		"/etc/openpanel/nginx/vhosts/1.1/docker_nginx_domain.conf",
		"/etc/openpanel/nginx/vhosts/1.1/docker_openresty_domain.conf",
		"/etc/openpanel/nginx/vhosts/1.1/docker_apache_domain.conf",
		"/etc/openpanel/varnish/default.vcl",
	}
	hostingGlobs = []string{"/etc/openpanel/caddy/templates/suspended/*.html"}
)

func matchesAny(globs []string, path string) bool {
	return slices.ContainsFunc(globs, func(g string) bool { ok, _ := filepath.Match(g, path); return ok })
}

func extraOf(key string) (Extra, string, bool) {
	for _, e := range Extras {
		if name, ok := strings.CutPrefix(key, e.Prefix); ok && name != "" && !strings.ContainsFunc(name, unicode.IsControl) {
			return e, name, true
		}
	}
	return Extra{}, "", false
}

// part is the values of one extra without its prefix
func (e Extra) part(values map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range values {
		if name, ok := strings.CutPrefix(k, e.Prefix); ok {
			out[name] = v
		}
	}
	return out
}

func readExtras(values map[string]string) {
	for _, e := range Extras {
		for name, v := range e.Read() {
			values[e.Prefix+name] = v
		}
	}
}

// fit drops what came from the master and can't be used here
func fit(local, remote map[string]string, sameVersion bool) {
	for k := range remote {
		path, isFile := strings.CutPrefix(k, filePrefix)
		if !isFile || !matchesAny(versionedGlobs, path) {
			continue
		}
		// an ini file is what makes a PHP version show up, so only the ones that are here change
		if _, here := local[k]; !sameVersion || !here {
			delete(remote, k)
		}
	}
	for _, e := range Extras {
		if e.Fit == nil {
			continue
		}
		mine, theirs := e.part(local), e.part(remote)
		e.Fit(mine, theirs)
		for k := range remote {
			if name, ok := strings.CutPrefix(k, e.Prefix); ok {
				if v, keep := theirs[name]; keep {
					remote[k] = v
				} else {
					delete(remote, k)
				}
			}
		}
	}
}

// fitRev also changes when the version of this server does, templates skipped before can sync then
func (m *Manager) fitRev(s *Snapshot) string {
	rev := followRev(s.Rev)
	if s.Version != "" && s.Version != m.Version {
		rev += "-not-" + m.Version
	}
	return rev
}

// extrasError is a sync where a part after the files failed
type extrasError struct {
	errs   []error
	failed int
}

func (e extrasError) Error() string { return errors.Join(e.errs...).Error() }

func applyExtras(changes []Change) error {
	var out extrasError
	for _, e := range Extras {
		values := map[string]string{}
		for _, c := range changes {
			if x, name, ok := extraOf(c.Key); ok && x.Prefix == e.Prefix {
				values[name] = c.New
			}
		}
		if len(values) == 0 {
			continue
		}
		if err := e.Apply(values); err != nil {
			out.errs = append(out.errs, err)
			out.failed += min(len(values), errCount(err))
		}
	}
	if len(out.errs) > 0 {
		return out
	}
	return nil
}

// errCount is how many settings an error is about, joined errors are one each
func errCount(err error) int {
	if j, ok := err.(interface{ Unwrap() []error }); ok {
		return len(j.Unwrap())
	}
	return 1
}

// undoExtras puts back the values from before a sync and removes what it added
func undoExtras(dir string) error {
	raw, err := os.ReadFile(filepath.Join(dir, extrasName))
	if err != nil {
		return nil //nolint:nilerr // this sync didn't change any
	}
	var old map[string]string
	if err := json.Unmarshal(raw, &old); err != nil {
		return err
	}
	var errs []error
	for _, e := range Extras {
		back, added := map[string]string{}, []string{}
		for name, v := range e.part(old) {
			if v == "" && e.Remove != nil {
				added = append(added, name)
			} else {
				back[name] = v
			}
		}
		if len(back) > 0 {
			errs = append(errs, e.Apply(back))
		}
		if len(added) > 0 {
			slices.Sort(added)
			errs = append(errs, e.Remove(added))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("other settings are restored, but %w", err)
	}
	return nil
}
