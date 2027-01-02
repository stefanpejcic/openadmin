package handlers

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"openadmin/internal/cluster"
	"openadmin/internal/paneldb"
	"openadmin/internal/safefile"
)

// ClusterExtras are the settings a cluster sync takes from the database, the .env files and opencli
func ClusterExtras(db *sql.DB) []cluster.Extra {
	return []cluster.Extra{
		{Prefix: "default:", Group: cluster.GroupHosting, Read: readDefaultsSync, Fit: fitDefaults, Apply: applyDefaultsSync},
		{Prefix: "php_rules:", Group: cluster.GroupHosting, Read: readPHPRulesSync, Fit: fitPHPRules, Apply: applyPHPRulesSync},
		{Prefix: "locale:", Group: cluster.GroupHosting, Read: readLocalesSync, Apply: applyLocalesSync},
		{Prefix: "limit:", Group: cluster.GroupLimits, Read: readLimitsSync, Fit: fitLimits, Apply: applyLimitsSync},
		{Prefix: "plan:", Group: cluster.GroupPlans, Read: func() map[string]string { return readPlansSync(db) },
			Apply: func(v map[string]string) error { return applyPlansSync(db, v) }, Remove: removePlansSync},
	}
}

// envLine is an active KEY=value line, the value without its quotes
func envLine(line string) (key, value string, ok bool) {
	t := strings.TrimSpace(line)
	if t == "" || strings.HasPrefix(t, "#") {
		return "", "", false
	}
	key, value, ok = strings.Cut(t, "=")
	return strings.TrimSpace(key), strings.Trim(strings.TrimSpace(value), `"'`), ok
}

// setEnv changes the values of keys that are in the file, every other line stays byte for byte
func setEnv(raw string, values map[string]string) string {
	lines := strings.SplitAfter(raw, "\n")
	for i, line := range lines {
		if key, _, ok := envLine(line); ok {
			if v, change := values[key]; change {
				lines[i] = key + `="` + v + "\"\n"
			}
		}
	}
	return strings.Join(lines, "")
}

// the file is sourced by a shell and read by compose, so nothing that means something there
func safeEnvValue(v string) bool { return !strings.ContainsAny(v, "\"'`$\\\r\n") }

// not in .env under these names, the page shows them as choices
const (
	defaultVarnish   = "VARNISH"
	defaultMySQL     = "MYSQL_TYPE"
	defaultAutostart = "AUTOSTART"
)

func readDefaultsSync() map[string]string {
	raw, err := os.ReadFile(DefaultsEnvPath)
	if err != nil {
		return nil
	}
	out := map[string]string{defaultVarnish: "off", defaultAutostart: strings.Join(dedupeSorted(getActiveServices()), ",")}
	for _, line := range strings.Split(string(raw), "\n") {
		key, v, ok := envLine(line)
		switch {
		case !ok:
		case key == "PROXY_HTTP_PORT":
			out[defaultVarnish] = "on"
		case !defaultsEnvKeyExcluded(key) && safeEnvValue(v):
			out[key] = v
		}
	}
	if compose, err := os.ReadFile(DefaultsComposeFilePath); err == nil && out[defaultMySQL] == "mysql" && defaultsUsesPercona(string(compose)) {
		out[defaultMySQL] = "percona"
	}
	return out
}

// fitDefaults leaves out what this server's template doesn't have
func fitDefaults(local, remote map[string]string) {
	for k, v := range remote {
		if _, here := local[k]; !here || !safeEnvValue(v) {
			delete(remote, k)
		}
	}
	if ws, ok := remote["WEB_SERVER"]; ok && !containsWebserver(availableWebservers(DefaultsComposeFilePath), ws) {
		delete(remote, "WEB_SERVER")
	}
	if list, ok := remote[defaultAutostart]; ok {
		have := getAvailableServices()
		remote[defaultAutostart] = strings.Join(slices.DeleteFunc(splitNonEmpty(list), func(s string) bool { return !slices.Contains(have, s) }), ",")
	}
}

func splitNonEmpty(list string) []string {
	return strings.FieldsFunc(list, func(r rune) bool { return r == ',' })
}

func applyDefaultsSync(values map[string]string) error {
	raw, err := os.ReadFile(DefaultsEnvPath)
	if err != nil {
		return fmt.Errorf("user defaults failed: %w", err)
	}
	compose, err := os.ReadFile(DefaultsComposeFilePath)
	if err != nil {
		return fmt.Errorf("user defaults failed: %w", err)
	}
	env, template := map[string]string{}, string(compose)
	for k, v := range values {
		if k != defaultVarnish && k != defaultAutostart && !defaultsEnvKeyExcluded(k) && safeEnvValue(v) {
			env[k] = v
		}
	}
	if sqlType, ok := values[defaultMySQL]; ok {
		template = setDefaultsComposePercona(template, sqlType == "percona")
		if sqlType == "percona" {
			env[defaultMySQL] = "mysql"
		}
	}
	text := setEnv(string(raw), env)
	if v, ok := values[defaultVarnish]; ok {
		lines := strings.SplitAfter(text, "\n")
		for i, line := range lines {
			if bare := strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(line), "#")); strings.HasPrefix(bare, "PROXY_HTTP_PORT=") {
				lines[i] = map[bool]string{true: "", false: "#"}[v == "on"] + bare + "\n"
			}
		}
		text = strings.Join(lines, "")
		template = rewriteDefaultsComposeVarnishPort(template, v == "on")
	}
	errs := []error{}
	if text != string(raw) {
		errs = append(errs, safefile.Write(DefaultsEnvPath, []byte(text), 0644))
	}
	if template != string(compose) {
		errs = append(errs, safefile.Write(DefaultsComposeFilePath, []byte(template), 0644))
	}
	if list, ok := values[defaultAutostart]; ok {
		content := ""
		for _, s := range splitNonEmpty(list) {
			content += s + "\n"
		}
		errs = append(errs, safefile.Write(DefaultsAutostartServicesPath, []byte(content), 0644))
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("user defaults failed: %w", err)
	}
	return nil
}

func readPHPRulesSync() map[string]string {
	rules := loadSnuffleupagusRules()
	if strings.TrimSpace(rules.Server) == "" {
		return nil
	}
	return map[string]string{"server": rules.Server}
}

func fitPHPRules(_, remote map[string]string) {
	if !loadSnuffleupagusRules().Present {
		clear(remote)
	}
}

func applyPHPRulesSync(values map[string]string) error {
	content, ok := values["server"]
	if !ok {
		return nil
	}
	bad, _, err := saveSnuffleupagusRules(content)
	if err == nil && bad != "" {
		err = errors.New(firstLine(bad))
	}
	if err != nil {
		return fmt.Errorf("snuffleupagus rules failed: %w", err)
	}
	return nil
}

var localeDirNameRe = regexp.MustCompile(`^[a-z]{2,3}$`)

// readLocalesSync has the installed languages and which one is the default
func readLocalesSync() map[string]string {
	out := map[string]string{"default": readDefaultLocale()}
	dirs, _ := os.ReadDir(TranslationsDir)
	for _, d := range dirs {
		if d.IsDir() && localeDirNameRe.MatchString(d.Name()) {
			out[d.Name()] = "installed"
		}
	}
	return out
}

// clusterNotify is a var so tests don't run opencli
var clusterNotify = func(title, message string) { cluster.Notify(title, message, "warning") }

// installing downloads from GitHub, the sync doesn't wait for it
var localesInBackground = func(f func()) { go f() }

func applyLocalesSync(values map[string]string) error {
	var add []string
	for name, v := range values {
		if name != "default" && v == "installed" && localeDirNameRe.MatchString(name) {
			add = append(add, name)
		}
	}
	slices.Sort(add)
	def := values["default"]
	if len(add) == 0 {
		return setSyncedLocale(def)
	}
	localesInBackground(func() {
		res := batchLocales("Installed", "These languages aren't on GitHub any more.", false, func(row localeRow) bool { return slices.Contains(add, localeBase(row.Locale)) })
		if !res.OK {
			clusterNotify("Languages from the master not installed", res.Message)
		}
		if err := setSyncedLocale(def); err != nil {
			clusterNotify("Default language from the master not set", err.Error())
		}
	})
	return nil
}

func setSyncedLocale(base string) error {
	if base == "" {
		return nil
	}
	if !localeDirNameRe.MatchString(base) {
		return errors.New("default language failed: invalid name")
	}
	if res := setDefaultLocale(base + "-" + base); !res.OK {
		return errors.New("default language failed: " + res.Message)
	}
	return nil
}

var limitValueRe = regexp.MustCompile(`^(\d+(\.\d+)?)([kKmMgG][bB]?)?$`)

// readLimitsSync has only CPU and RAM, image versions and the rest of /root/.env belong to one server
func readLimitsSync() map[string]string {
	raw, err := os.ReadFile(GlobalEnvPath)
	if err != nil {
		return nil
	}
	out := map[string]string{}
	for _, line := range strings.Split(string(raw), "\n") {
		if key, v, ok := envLine(line); ok && isLimitKey(key) && !envKeyExcluded(key) && limitValueRe.MatchString(v) {
			out[key] = v
		}
	}
	return out
}

var hostCores = runtime.NumCPU

// fitLimits keeps CPU limits within this server's cores, podman refuses to start a container with more
func fitLimits(local, remote map[string]string) {
	cores := hostCores()
	for k, v := range remote {
		if _, here := local[k]; !here || !limitValueRe.MatchString(v) {
			delete(remote, k)
			continue
		}
		if n, err := strconv.ParseFloat(v, 64); err == nil && !strings.HasSuffix(k, "_RAM") && n > float64(cores) {
			remote[k] = strconv.Itoa(cores)
		}
	}
}

func applyLimitsSync(values map[string]string) error {
	raw, err := os.ReadFile(GlobalEnvPath)
	if err != nil {
		return fmt.Errorf("service limits failed: %w", err)
	}
	maps.DeleteFunc(values, func(k, v string) bool { return !isLimitKey(k) || !limitValueRe.MatchString(v) })
	if err := safefile.Write(GlobalEnvPath, []byte(setEnv(string(raw), values)), 0644); err != nil {
		return fmt.Errorf("service limits failed: %w", err)
	}
	res := applyLimitsLive(values)
	var failed []string
	for _, f := range res.Failed {
		failed = append(failed, f.Container+" ("+f.Error+")")
	}
	if len(failed) > 0 {
		return errors.New("limits saved, but not applied to " + strings.Join(failed, " and ") + ", restart them")
	}
	if len(res.Recreate) > 0 {
		return errors.New("limits saved, restart " + strings.Join(res.Recreate, " and ") + " to apply them")
	}
	return nil
}

// planSyncFields is every limit in the order it's shown, with the name opencli plan-create and plan-edit take
var planSyncFields = [][2]string{
	{"description", "description"}, {"disk_limit", "disk"}, {"inodes_limit", "inodes"}, {"domains_limit", "domains"}, {"websites_limit", "websites"},
	{"email_limit", "emails"}, {"max_email_quota", "max_email_quota"}, {"max_hourly_email", "max_hourly_email"}, {"ftp_limit", "ftp"}, {"db_limit", "databases"},
	{"cpu", "cpu"}, {"ram", "ram"}, {"bandwidth", "bandwidth"}, {"feature_set", "feature_set"},
}

var planValueEscape = strings.NewReplacer("%", "%25", ",", "%2C", "=", "%3D", "\n", "%0A", "\r", "%0D")

func planText(row paneldb.RowMap) string {
	var parts []string
	for _, f := range planSyncFields {
		v := ""
		switch t := row[f[0]].(type) {
		case nil:
		case []byte:
			v = string(t)
		default:
			v = fmt.Sprint(t)
		}
		switch f[0] {
		case "disk_limit":
			v = strings.TrimSuffix(v, " GB")
		case "ram":
			v = strings.TrimSuffix(v, "g")
		}
		parts = append(parts, f[1]+"="+planValueEscape.Replace(v))
	}
	return strings.Join(parts, ",")
}

// planArgs turns planText back into arguments of opencli
func planArgs(text string) ([]string, error) {
	got := map[string]string{}
	for _, part := range strings.Split(text, ",") {
		k, v, ok := strings.Cut(part, "=")
		plain, err := url.PathUnescape(v)
		if !ok || err != nil {
			return nil, errors.New("unreadable")
		}
		got[k] = plain
	}
	var args []string
	for _, f := range planSyncFields {
		v, ok := got[f[1]]
		if !ok {
			return nil, errors.New("no " + f[1])
		}
		args = append(args, f[1]+"="+v)
	}
	return args, nil
}

func readPlansSync(db *sql.DB) map[string]string {
	if db == nil {
		return nil
	}
	rows, err := paneldb.GetAllPlans(db, nil)
	if err != nil {
		log.Printf("cluster sync: read plans: %v", err)
		return nil
	}
	// a plan made by a reseller goes with that reseller, who isn't on the other servers
	own := map[int]bool{}
	files, _ := filepath.Glob(filepath.Join(paneldb.ResellerConfigDir, "*.json"))
	for _, f := range files {
		for _, id := range paneldb.OwnPlansForReseller(strings.TrimSuffix(filepath.Base(f), ".json")) {
			own[id] = true
		}
	}
	out := map[string]string{}
	for _, row := range rows {
		name := sqlText(row["name"])
		id, _ := strconv.Atoi(sqlText(row["id"]))
		if name != "" && !own[id] {
			out[name] = planText(row)
		}
	}
	return out
}

func sqlText(v any) string {
	if b, ok := v.([]byte); ok {
		return string(b)
	}
	return fmt.Sprint(v)
}

var planSyncRun = func(args ...string) (bool, string) {
	return runOpenCLI("opencli failed", append([]string{"opencli"}, args...)...)
}

// applyPlansSync creates and changes plans, one that isn't on the master stays as it is
func applyPlansSync(db *sql.DB, values map[string]string) error {
	var errs []error
	for _, name := range slices.Sorted(maps.Keys(values)) {
		args, err := planArgs(values[name])
		if err != nil {
			errs = append(errs, fmt.Errorf("plan %s failed: %w", name, err))
			continue
		}
		args = append([]string{"name=" + name}, args...)
		id, err := paneldb.GetPlanIDByName(db, name)
		switch {
		case err == nil:
			// accounts that are on the plan keep their disk, CPU and RAM until somebody applies it to them
			args = append([]string{"plan-edit", "id=" + id, "--no-apply"}, args...)
		case errors.Is(err, sql.ErrNoRows):
			args = append([]string{"plan-create"}, args...)
		default:
			errs = append(errs, fmt.Errorf("plan %s failed: %w", name, err))
			continue
		}
		if ok, out := planSyncRun(args...); !ok {
			errs = append(errs, fmt.Errorf("plan %s failed: %s", name, strings.TrimSuffix(out, ".")))
		}
	}
	dropOpenpanelFeaturesCache()
	return errors.Join(errs...)
}

// removePlansSync takes back plans a sync made, opencli keeps the ones that got accounts since
func removePlansSync(names []string) error {
	var errs []error
	for _, name := range names {
		if ok, out := planSyncRun("plan-delete", name, "--json"); !ok {
			var reply struct{ Error string }
			if json.Unmarshal([]byte(out), &reply) == nil && reply.Error != "" {
				out = reply.Error
			}
			errs = append(errs, fmt.Errorf("plan %s stays: %s", name, strings.TrimSuffix(out, ".")))
		}
	}
	return errors.Join(errs...)
}
