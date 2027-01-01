// This file implements the /root/.env CPU/RAM/service-limit editor.
package handlers

import (
	"database/sql"
	"math"
	"net/http"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/safefile"
	"openadmin/internal/webtemplates"
)

// Limits bundles the /services/limits handler.
type Limits struct {
	Sessions *auth.Manager
	// panel DB, only used for the user and domain counts behind the recommendations
	MySQL *sql.DB
}

// global env with CPU, RAM and service limits
var GlobalEnvPath = "/root/.env"

func envKeyExcluded(key string) bool {
	if key == "VERSION" || key == "PORT" {
		return true
	}
	if strings.HasSuffix(key, "_PORT") && key != "PROXY_HTTP_PORT" {
		return true
	}
	return strings.HasSuffix(key, "_PW") || strings.HasSuffix(key, "_PASSWORD") || strings.HasSuffix(key, "_USER")
}

// readEnvGroups groups /root/.env by the part of the key before the first underscore, nil if there's no file
func readEnvGroups() map[string]map[string]string {
	raw, err := os.ReadFile(GlobalEnvPath)
	if err != nil {
		return nil
	}

	groups := map[string]map[string]string{"DEFAULTS": {}}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") || !strings.Contains(trimmed, "=") {
			continue
		}
		parts := strings.SplitN(trimmed, "=", 2)
		key := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])
		value = strings.Trim(value, `"`)
		value = strings.Trim(value, `'`)

		if envKeyExcluded(key) {
			continue
		}

		prefix, suffix := key, ""
		if idx := strings.Index(key, "_"); idx != -1 {
			prefix, suffix = key[:idx], key[idx+1:]
		}
		if groups[prefix] == nil {
			groups[prefix] = map[string]string{}
		}
		groups[prefix][suffix] = value
	}
	return groups
}

type limitsRow struct {
	// group_key + "_" + subkey, a key without underscore like VARNISH becomes VARNISH_ and never saves, old UI bug kept since fixing it changes the form names
	FieldName string
	Label     string
	Value     string
	// set for *_TIMEZONE keys so they render as a dropdown like /server/timezone
	Timezones []string
	Advice    limitAdvice
	// docker hub repo whose tag this row picks, the page turns it into a select
	TagRepo string
}

// Num is the limit in cores or GB, "0" without one
func (r limitsRow) Num() string {
	if strings.HasSuffix(r.Label, "RAM") {
		return fmtLimit(math.Round(parseRAMLimitGB(r.Value)*1000) / 1000)
	}
	return fmtLimit(parseCPULimit(r.Value))
}

// Unit is what the number counts
func (r limitsRow) Unit() string {
	switch {
	case strings.HasSuffix(r.Label, "RAM"):
		return "GB"
	case r.Num() == "1":
		return "core"
	}
	return "cores"
}

// Suggested is the nearest value inside the recommended range, "" when the limit is fine
func (r limitsRow) Suggested() string {
	v, _ := strconv.ParseFloat(r.Num(), 64)
	switch {
	case r.Advice.Low > 0 && v > 0 && v < r.Advice.Low:
		return fmtLimit(r.Advice.Low)
	case r.Advice.High > 0 && v > r.Advice.High:
		return fmtLimit(r.Advice.High)
	}
	return ""
}

type limitsGroup struct {
	Name string
	Rows []limitsRow
	// the container the group's keys feed, for the live usage line
	Container string
}

// buildLimitsView sorts groups for the template and drops DEFAULTS and PHP_FPM, the JSON endpoint returns them raw
func buildLimitsView(groups map[string]map[string]string) []limitsGroup {
	keys := make([]string, 0, len(groups))
	for k := range groups {
		if k == "DEFAULTS" || k == "PHP_FPM" {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var zones []string
	view := make([]limitsGroup, 0, len(keys))
	for _, k := range keys {
		sub := groups[k]
		subkeys := make([]string, 0, len(sub))
		for sk := range sub {
			subkeys = append(subkeys, sk)
		}
		sort.Strings(subkeys)

		rows := make([]limitsRow, 0, len(subkeys))
		for _, sk := range subkeys {
			row := limitsRow{FieldName: k + "_" + sk, Label: sk, Value: sub[sk]}
			if strings.HasSuffix(sk, "TIMEZONE") {
				if zones == nil {
					zones = AllTimezones()
				}
				row.Timezones = zones
				// keep a value that isn't in the zoneinfo list selectable instead of silently swapping it
				if row.Value != "" && !slices.Contains(zones, row.Value) {
					row.Timezones = append([]string{row.Value}, zones...)
				}
			}
			rows = append(rows, row)
		}
		view = append(view, limitsGroup{Name: k, Rows: rows})
	}
	return view
}

// ServeLimits handles GET/POST /services/limits.
func (l *Limits) ServeLimits(w http.ResponseWriter, r *http.Request) {
	var recreate []string
	if r.Method == http.MethodPost {
		raw, err := os.ReadFile(GlobalEnvPath)
		if err != nil {
			auth.AddFlash(w, r, l.Sessions, "Environment file not found.", "error")
			http.Redirect(w, r, r.URL.String(), http.StatusSeeOther)
			return
		}
		r.ParseForm()

		// SplitAfter keeps each \n, drop the trailing "" so untouched lines are written back byte for byte
		rawLines := strings.SplitAfter(string(raw), "\n")
		if n := len(rawLines); n > 0 && rawLines[n-1] == "" {
			rawLines = rawLines[:n-1]
		}

		newLines := make([]string, 0, len(rawLines))
		changed := map[string]string{}
		for _, line := range rawLines {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") || !strings.Contains(line, "=") {
				newLines = append(newLines, line)
				continue
			}

			parts := strings.SplitN(line, "=", 2)
			key := strings.TrimSpace(parts[0])

			if _, ok := r.PostForm[key]; ok {
				newValue := strings.TrimSpace(r.PostFormValue(key))
				if strings.HasSuffix(key, "_RAM") && newValue != "0" {
					newValue += "G"
				}
				oldValue := strings.Trim(strings.TrimSpace(parts[1]), `"'`)
				if !strings.EqualFold(oldValue, newValue) {
					changed[key] = newValue
				}
				newLines = append(newLines, key+`="`+newValue+"\"\n")
			} else {
				newLines = append(newLines, line)
			}
		}

		if err := safefile.Write(GlobalEnvPath, []byte(strings.Join(newLines, "")), 0644); err != nil {
			auth.AddFlash(w, r, l.Sessions, "Failed to update limits: "+err.Error(), "error")
		} else {
			res := applyLimitsLive(changed)
			kind := "success"
			if len(res.Failed) > 0 {
				kind = "error"
			}
			auth.AddFlash(w, r, l.Sessions, limitsMessage(res), kind)
			recreate = res.Recreate
		}
	}

	groups := readEnvGroups()

	if r.URL.Query().Get("output") == "json" {
		writeJSON(w, groups)
		return
	}

	host := limitsHostRun(l.MySQL)
	view := adviseLimits(buildLimitsView(groups), groups, host)
	var containers map[string]string
	if raw, err := os.ReadFile(LimitsComposePath); err == nil {
		containers = groupContainers(string(raw))
		repos := composeImageRepos(string(raw))
		shown := map[string]bool{}
		for gi := range view {
			// BIND and BIND9 feed the same container, its usage shows once
			if c := containers[view[gi].Name]; c != "" && !shown[c] {
				shown[c] = true
				view[gi].Container = c
			}
			for ri := range view[gi].Rows {
				if repo, ok := repos[view[gi].Rows[ri].FieldName]; ok {
					if _, hub := hubRepoPath(repo); hub && !imageVersionsOff() {
						view[gi].Rows[ri].TagRepo = repo
					}
				}
			}
		}
	}

	webtemplates.Render(w, "services_limits.html", mergeChrome(map[string]interface{}{
		"Groups":      view,
		"Cores":       host.Cores,
		"RAMGB":       math.Round(host.RAMGB*10) / 10,
		"Services":    limitsServiceRows(view, containers),
		"CSRFToken":   csrf.Token(r),
		"Recreate":    recreate,
		"Suggestions": limitsSuggestions(host.Modules, time.Now()),
		"Flashes":     auth.PopFlashes(w, r, l.Sessions),
	}, r, "Service limits"))
}

// limitsSvcRow is one container on the page, its CPU and RAM get the usage rings and the rest goes in the expanded row
type limitsSvcRow struct {
	Container string
	Groups    []string
	CPU, RAM  *limitsRow
	Other     []limitsRow
}

// limitsServiceRows folds the .env groups into one row per container, BIND and BIND9 both belong to openpanel_dns
func limitsServiceRows(view []limitsGroup, containers map[string]string) []limitsSvcRow {
	var rows []limitsSvcRow
	index := map[string]int{}
	for _, g := range view {
		key := containers[g.Name]
		if key == "" {
			key = "group:" + g.Name
		}
		i, ok := index[key]
		if !ok {
			row := limitsSvcRow{}
			if !strings.HasPrefix(key, "group:") {
				row.Container = key
			}
			rows = append(rows, row)
			i = len(rows) - 1
			index[key] = i
		}
		r := &rows[i]
		r.Groups = append(r.Groups, g.Name)
		for _, f := range g.Rows {
			switch {
			case r.CPU == nil && (strings.HasSuffix(f.Label, "CPU") || strings.HasSuffix(f.Label, "CPUS")):
				r.CPU = &f
			case r.RAM == nil && strings.HasSuffix(f.Label, "RAM"):
				r.RAM = &f
			default:
				r.Other = append(r.Other, f)
			}
		}
	}
	return rows
}
