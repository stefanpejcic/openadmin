// This file reads the OpenPanel Rule Set for WordPress plugins that `opencli waf ruleset` downloads.
package handlers

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// WAFPatchesDir holds manifest.json and wordpress/wordpress.conf, which is renamed to .conf.disabled while patches are off
var WAFPatchesDir = "/etc/openpanel/caddy/virtual-patching/"

const wafPatchesInclude = "Include /etc/openpanel/caddy/virtual-patching/wordpress/*.conf"

type wafPatch struct {
	CVE    string
	Plugin string
	Rules  []string
}

type wafPatches struct {
	State   string
	Version string
	Domains int
	List    []wafPatch
}

func wafPatchesFile() string { return filepath.Join(WAFPatchesDir, "wordpress", "wordpress.conf") }

// wafPatchesState is on, off or missing when they were never downloaded
func wafPatchesState() string {
	if _, err := os.Stat(wafPatchesFile()); err == nil {
		return "on"
	}
	if _, err := os.Stat(wafPatchesFile() + ".disabled"); err == nil {
		return "off"
	}
	return "missing"
}

var (
	wafPatchContinuedRE = regexp.MustCompile(`\\\r?\n[ \t]*`)
	wafPatchIDRE        = regexp.MustCompile(`\bid:(\d+)`)
	wafPatchCVERE       = regexp.MustCompile(`tag:'(CVE-\d{4}-\d+)'`)
	wafPatchPluginRE    = regexp.MustCompile(`tag:'wp-([a-z0-9_-]+)'`)
)

// wafParsePatches groups the rules by CVE, the id is often on a continued line so those are joined first
func wafParsePatches(conf string) []wafPatch {
	var out []wafPatch
	at := map[string]int{}
	for _, l := range strings.Split(wafPatchContinuedRE.ReplaceAllString(conf, ""), "\n") {
		id, cve := firstSubmatchOr(wafPatchIDRE, l), firstSubmatchOr(wafPatchCVERE, l)
		if strings.HasPrefix(l, "#") || id == "" || cve == "" {
			continue
		}
		i, ok := at[cve]
		if !ok {
			i = len(out)
			at[cve] = i
			out = append(out, wafPatch{CVE: cve, Plugin: firstSubmatchOr(wafPatchPluginRE, l)})
		}
		out[i].Rules = append(out[i].Rules, id)
	}
	return out
}

func wafReadPatches(domains []string) wafPatches {
	p := wafPatches{State: wafPatchesState()}
	if p.State != "on" {
		return p
	}
	if b, err := os.ReadFile(wafPatchesFile()); err == nil {
		p.List = wafParsePatches(string(b))
	}
	if b, err := os.ReadFile(filepath.Join(WAFPatchesDir, "manifest.json")); err == nil {
		var m struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(b, &m) == nil {
			p.Version = m.Version
		}
	}
	for _, d := range domains {
		if b, err := os.ReadFile(wafDomainConfPath(d)); err == nil && strings.Contains(string(b), wafPatchesInclude) {
			p.Domains++
		}
	}
	return p
}
