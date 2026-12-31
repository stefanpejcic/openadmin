package handlers

import (
	"encoding/json"
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"openadmin/internal/auth"
	"openadmin/internal/safefile"
)

var (
	// LimitsSuggestionsDir keeps the memory readings, and a <name>.dismissed for every suggestion that was closed
	LimitsSuggestionsDir = "/etc/openpanel/openadmin/config/limits_suggestions"

	limitsCgroupRoot = "/sys/fs/cgroup"
	limitsServerRAM  = func() int64 { return int64(readMemInfo()["MemTotal"]) }
)

const (
	memoryReadEvery = 10 * time.Minute
	pmaHighPct      = 80
	// GOGC=50 took 40% off caddy under load, below this it's not worth a restart
	caddyHighMin = 300 << 20
	caddyHighPct = 5
	// an hour in total on one day, so a single big import doesn't count
	memoryHighReadings = 6
	memoryHighDays     = 3
	memoryKeepDays     = 7
)

// memoryLog counts per day how many readings were at High bytes or more
type memoryLog struct {
	High int64          `json:"high"`
	Days map[string]int `json:"days"`
}

func suggestionFile(name string) string { return filepath.Join(LimitsSuggestionsDir, name) }

func readMemoryLog(name string) memoryLog {
	var l memoryLog
	if raw, err := os.ReadFile(suggestionFile(name + ".json")); err == nil {
		json.Unmarshal(raw, &l)
	}
	if l.Days == nil {
		l.Days = map[string]int{}
	}
	return l
}

func memoryOldestDay(now time.Time) string {
	return now.AddDate(0, 0, 1-memoryKeepDays).Format(time.DateOnly)
}

// add takes one reading in and says if the file has to be saved
func (l *memoryLog) add(used, high int64, now time.Time) bool {
	changed := false
	// after the limit is changed the old days say nothing about the new one
	if l.High != high {
		l.High, l.Days, changed = high, map[string]int{}, true
	}
	for day := range l.Days {
		if day < memoryOldestDay(now) {
			delete(l.Days, day)
			changed = true
		}
	}
	if used >= high {
		l.Days[now.Format(time.DateOnly)]++
		changed = true
	}
	return changed
}

// highDays is how many of the last days had an hour or more of high readings
func (l memoryLog) highDays(now time.Time) int {
	n := 0
	for day, readings := range l.Days {
		if day >= memoryOldestDay(now) && readings >= memoryHighReadings {
			n++
		}
	}
	return n
}

func suggestionDismissed(name string) bool {
	_, err := os.Stat(suggestionFile(name + ".dismissed"))
	return !os.IsNotExist(err)
}

func dismissSuggestion(name string) error {
	if err := os.MkdirAll(LimitsSuggestionsDir, 0o755); err != nil {
		return err
	}
	os.Remove(suggestionFile(name + ".json"))
	return os.WriteFile(suggestionFile(name+".dismissed"), nil, 0o644)
}

// gavranPossible: only with phpMyAdmin on, Gavran off but in the compose file, and not closed before
func gavranPossible(modules []string) bool {
	if !hasModule(modules, "phpmyadmin") || hasModule(modules, "gavran") || suggestionDismissed("gavran") {
		return false
	}
	raw, err := os.ReadFile(ModulesDockerComposePath)
	return err == nil && composeHasService(raw, "gavran")
}

// caddyGOGCPossible: only while it's at the default, and in a compose file we know where to add it in
func caddyGOGCPossible() bool {
	if suggestionDismissed("caddy") {
		return false
	}
	env, err := os.ReadFile(GlobalEnvPath)
	if err != nil {
		return false
	}
	if v, ok := dotenvValue(string(env), "CADDY_GOGC"); ok && v != "100" {
		return false
	}
	compose, err := os.ReadFile(LimitsComposePath)
	if err != nil {
		return false
	}
	_, ok := composeWithCaddyGOGC(string(compose))
	return ok
}

// dotenvValue finds a key in an .env file, the last one wins like in podman-compose
func dotenvValue(env, key string) (string, bool) {
	val, found := "", false
	for _, line := range strings.Split(env, "\n") {
		if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == key {
			val, found = strings.Trim(strings.TrimSpace(v), `"'`), true
		}
	}
	return val, found
}

// envWith sets a key, a new one goes after the other keys of its group
func envWith(env, key, val string) string {
	lines := strings.Split(strings.TrimRight(env, "\n"), "\n")
	row, group := key+`="`+val+`"`, key[:strings.Index(key, "_")+1]
	at, found := len(lines), false
	for i, line := range lines {
		k, _, ok := strings.Cut(line, "=")
		if k = strings.TrimSpace(k); !ok {
			continue
		}
		if k == key {
			lines[i], found = row, true
		} else if strings.HasPrefix(k, group) {
			at = i + 1
		}
	}
	if !found {
		lines = slices.Insert(lines, at, row)
	}
	return strings.Join(lines, "\n") + "\n"
}

var caddyAdminLineRe = regexp.MustCompile(`^(\s*- )CADDY_ADMIN=`)

// composeWithCaddyGOGC adds GOGC next to caddy's CADDY_ADMIN, false when an admin wrote that part differently
func composeWithCaddyGOGC(compose string) (string, bool) {
	lines := strings.Split(compose, "\n")
	service, at, row := "", -1, ""
	for i, line := range lines {
		if m := composeServiceRe.FindStringSubmatch(line); m != nil {
			service = m[1]
		}
		if service != "caddy" || strings.HasPrefix(strings.TrimSpace(line), "#") {
			continue
		}
		if strings.Contains(line, "GOGC") {
			return compose, strings.Contains(line, "GOGC=${CADDY_GOGC")
		}
		if m := caddyAdminLineRe.FindStringSubmatch(line); m != nil {
			at, row = i+1, m[1]+"GOGC=${CADDY_GOGC:-100}"
		}
	}
	if at == -1 {
		return compose, false
	}
	return strings.Join(slices.Insert(lines, at, row), "\n"), true
}

// limitsSuggestion is one note above the table on Service limits, with a link or a button that applies it
type limitsSuggestion struct {
	Name, Title, Text, Link, Action, Button string
}

func limitsSuggestions(modules []string, now time.Time) []limitsSuggestion {
	var out []limitsSuggestion
	if caddyGOGCPossible() {
		l := readMemoryLog("caddy")
		if days := l.highDays(now); days >= memoryHighDays {
			out = append(out, limitsSuggestion{
				Name:   "caddy",
				Title:  "Caddy can run with less memory",
				Text:   fmt.Sprintf("It held over %d MB for an hour or more on %d of the last 7 days. Freeing memory more often (GOGC=50) takes about 40%% off that on a busy server, for up to 25%% more CPU time in Caddy. Caddy restarts to apply it, so all websites are down for a few seconds.", l.High>>20, days),
				Action: "/services/limits/caddy-gogc", Button: "Apply and restart Caddy",
			})
		}
	}
	if gavranPossible(modules) {
		l := readMemoryLog("gavran")
		if days := l.highDays(now); days >= memoryHighDays {
			limit := fmtLimit(math.Round(float64(l.High)*1000/pmaHighPct/(1<<30))/10) + " GB"
			out = append(out, limitsSuggestion{
				Name:  "gavran",
				Title: "phpMyAdmin is often close to its memory limit",
				Text:  fmt.Sprintf("It used over %d%% of its %s for an hour or more on %d of the last 7 days. Gavran is a lighter database client and works next to phpMyAdmin, so you can turn it on and let users try it first. If they need phpMyAdmin, raise its memory limit below.", pmaHighPct, limit, days),
				Link:  "/settings/modules?q=gavran", Button: "Open Modules",
			})
		}
	}
	return out
}

// containerMemory is what a container really holds, without the file cache the kernel can drop, limit is 0 without one
func containerMemory(name string) (used, limit int64, err error) {
	cgroup, err := limitsPodmanOut("inspect", "--type", "container", "--format", "{{.State.CgroupPath}}", name)
	if cgroup = strings.TrimSpace(cgroup); err != nil || cgroup == "" {
		return 0, 0, fmt.Errorf("%s isn't running", name)
	}
	dir := filepath.Join(limitsCgroupRoot, cgroup)
	raw, err := os.ReadFile(filepath.Join(dir, "memory.current"))
	if err != nil {
		return 0, 0, err
	}
	if used, err = strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64); err != nil {
		return 0, 0, err
	}
	if raw, err = os.ReadFile(filepath.Join(dir, "memory.max")); err != nil {
		return 0, 0, err
	}
	limit, _ = strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64) // "max" stays 0
	if raw, err = os.ReadFile(filepath.Join(dir, "memory.stat")); err != nil {
		return 0, 0, err
	}
	for _, line := range strings.Split(string(raw), "\n") {
		key, val, _ := strings.Cut(line, " ")
		if key == "active_file" || key == "inactive_file" {
			n, _ := strconv.ParseInt(val, 10, 64)
			used -= n
		}
	}
	return used, limit, nil
}

func addMemoryReading(name string, used, high int64, now time.Time) error {
	l := readMemoryLog(name)
	if !l.add(used, high, now) {
		return nil
	}
	raw, err := json.Marshal(l)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(LimitsSuggestionsDir, 0o755); err != nil {
		return err
	}
	return safefile.Write(suggestionFile(name+".json"), raw, 0o644)
}

// readSuggestionMemory takes one reading of each container, only while its suggestion could still show
func readSuggestionMemory(now time.Time) error {
	if caddyGOGCPossible() {
		if used, _, err := containerMemory("caddy"); err == nil {
			high := max(caddyHighMin, limitsServerRAM()*caddyHighPct/100)
			if err := addMemoryReading("caddy", used, high, now); err != nil {
				return err
			}
		}
	}
	if gavranPossible(modulesEnabledList(ModulesConfigFilePath)) {
		if used, limit, err := containerMemory("phpmyadmin"); err == nil && limit > 0 {
			return addMemoryReading("gavran", used, limit*pmaHighPct/100, now)
		}
	}
	return nil
}

// LimitsSuggestionsLoop reads the memory of caddy and phpMyAdmin every 10 minutes
func LimitsSuggestionsLoop() {
	for {
		time.Sleep(memoryReadEvery)
		if err := readSuggestionMemory(time.Now()); err != nil {
			log.Printf("limits suggestions: %v", err)
		}
	}
}

// ServeSuggestionDismiss handles POST /services/limits/dismiss
func (l *Limits) ServeSuggestionDismiss(w http.ResponseWriter, r *http.Request) {
	name := r.FormValue("name")
	if name != "caddy" && name != "gavran" {
		writeJSONError(w, http.StatusBadRequest, "Unknown suggestion.")
		return
	}
	if err := dismissSuggestion(name); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Could not save that: "+err.Error())
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// ServeCaddyGOGC handles POST /services/limits/caddy-gogc
func (l *Limits) ServeCaddyGOGC(w http.ResponseWriter, r *http.Request) {
	if err := applyCaddyGOGC(); err != nil {
		auth.AddFlash(w, r, l.Sessions, "Could not lower the memory of Caddy: "+err.Error(), "error")
	} else {
		auth.AddFlash(w, r, l.Sessions, "Caddy restarted with GOGC=50. To undo it, set GOGC to 100 in the settings of caddy below.", "success")
	}
	http.Redirect(w, r, "/services/limits", http.StatusSeeOther)
}

// applyCaddyGOGC puts both files back and starts the old caddy again when the new one doesn't come up
func applyCaddyGOGC() error {
	env, err := os.ReadFile(GlobalEnvPath)
	if err != nil {
		return err
	}
	compose, err := os.ReadFile(LimitsComposePath)
	if err != nil {
		return err
	}
	newCompose, ok := composeWithCaddyGOGC(string(compose))
	if !ok {
		return fmt.Errorf("add GOGC=50 to the environment of caddy in %s yourself, that part was changed by hand", LimitsComposePath)
	}
	restore := func() {
		safefile.Write(LimitsComposePath, compose, 0o644)
		safefile.Write(GlobalEnvPath, env, 0o644)
	}
	if err = safefile.Write(LimitsComposePath, []byte(newCompose), 0o644); err == nil {
		err = safefile.Write(GlobalEnvPath, []byte(envWith(string(env), "CADDY_GOGC", "50")), 0o644)
	}
	if err != nil {
		restore()
		return err
	}
	caddy := limitTarget{service: "caddy", container: "caddy"}
	out, _, err := limitsRecreateRun(caddy)
	if err == nil && !limitsContainerRunning("caddy") {
		err = fmt.Errorf("it didn't start")
	}
	if err != nil {
		restore()
		if _, _, back := limitsRecreateRun(caddy); back != nil {
			return fmt.Errorf("%v %s, and the old one didn't start again: %v", err, strings.TrimSpace(out), back)
		}
		return fmt.Errorf("%v %s, Caddy runs with the old settings again", err, strings.TrimSpace(out))
	}
	// setting it back to 100 later is the admin's choice, don't suggest it again
	if err := dismissSuggestion("caddy"); err != nil {
		log.Printf("limits suggestions: %v", err)
	}
	return nil
}
