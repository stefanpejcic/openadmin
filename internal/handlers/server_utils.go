package handlers

import (
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/config"
	"openadmin/internal/webtemplates"
)

// timezone, root password and cache drop pages, the runners below are vars so tests never run passwd, drop_caches or swapoff for real
type ServerUtils struct {
	Sessions *auth.Manager
}

var (
	timedatectlRun = func(args ...string) (stdout, stderr string, err error) {
		return runCaptured("timedatectl", args...)
	}
	passwdRun = func(stdin string, args ...string) (stdout, stderr string, err error) {
		return runCapturedWithStdin(stdin, "passwd", args...)
	}
	dropCacheRun = func() error {
		return exec.Command("sh", "-c", "sync; echo 3 > /proc/sys/vm/drop_caches").Run()
	}
	swapCycleRun = func() error {
		return exec.Command("sh", "-c", "swapoff -a && swapon -a").Start() // fire-and-forget, matches subprocess.Popen
	}
)

func runCaptured(name string, args ...string) (stdout, stderr string, err error) {
	cmd := exec.Command(name, args...)
	outBuf, errBuf := &strings.Builder{}, &strings.Builder{}
	cmd.Stdout, cmd.Stderr = outBuf, errBuf
	err = cmd.Run()
	return strings.TrimSpace(outBuf.String()), strings.TrimSpace(errBuf.String()), err
}

func runCapturedWithStdin(stdin, name string, args ...string) (stdout, stderr string, err error) {
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	outBuf, errBuf := &strings.Builder{}, &strings.Builder{}
	cmd.Stdout, cmd.Stderr = outBuf, errBuf
	err = cmd.Run()
	return strings.TrimSpace(outBuf.String()), strings.TrimSpace(errBuf.String()), err
}

// --- timezone ---

// var so tests use a small list instead of walking /usr/share/zoneinfo
var AllTimezones = loadSystemTimezones

const zoneinfoRoot = "/usr/share/zoneinfo"

var zoneinfoExcluded = map[string]bool{
	"posixrules": true, "Factory": true, "localtime": true,
}

func loadSystemTimezones() []string {
	var zones []string
	_ = filepath.WalkDir(zoneinfoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(zoneinfoRoot, path)
		if err != nil {
			return nil
		}
		base := filepath.Base(rel)
		if zoneinfoExcluded[base] || strings.HasPrefix(base, ".") || strings.ToUpper(base) == base {
			return nil
		}
		zones = append(zones, rel)
		return nil
	})
	sort.Strings(zones)
	return zones
}

func currentTimezone() (string, error) {
	out, _, err := timedatectlRun("show", "--property=Timezone", "--value")
	if err == nil && out != "" {
		return out, nil
	}
	link, linkErr := os.Readlink("/etc/localtime")
	if linkErr != nil {
		return "", linkErr
	}
	if idx := strings.Index(link, "zoneinfo/"); idx != -1 {
		return link[idx+len("zoneinfo/"):], nil
	}
	return link, nil
}

type timezonePageData struct {
	webtemplates.Chrome
	AvailableTimezones []string
	CurrentTimezone    string
	CurrentTime        string // local time and UTC offset in the current zone, empty if the zone can't be loaded
	Selected           string
	FieldError         string
	Error              string
	CSRFToken          string
	Flashes            []auth.Flash
}

// localTimeIn returns "21:17 (UTC+04:00)" for zone, or "" when the zone isn't installed
func localTimeIn(zone string) string {
	loc, err := time.LoadLocation(zone)
	if err != nil {
		return ""
	}
	now := time.Now().In(loc)
	return now.Format("15:04") + " (UTC" + now.Format("-07:00") + ")"
}

// mirrors server_timezone_settings()
func (s *ServerUtils) ServeTimezone(w http.ResponseWriter, r *http.Request) {
	zones := AllTimezones()
	current, err := currentTimezone()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Error reading current timezone from the server: "+err.Error())
		return
	}

	data := timezonePageData{
		Chrome:             buildChrome(r, "Timezone"),
		AvailableTimezones: zones,
		CurrentTimezone:    current,
		CurrentTime:        localTimeIn(current),
		Selected:           current,
		CSRFToken:          csrf.Token(r),
	}

	if r.Method == http.MethodPost {
		selected := r.FormValue("timezone")
		if !containsString(zones, selected) {
			data.FieldError = "Pick a timezone from the list. \"" + selected + "\" isn't one this server knows."
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusBadRequest)
			if err := webtemplates.Render(w, "timezone.html", data); err != nil {
				log.Printf("render timezone.html: %v", err)
			}
			return
		}
		if _, stderr, err := timedatectlRun("set-timezone", selected); err != nil {
			data.Selected = selected
			data.Error = "Couldn't change the timezone to " + selected + ": " + strings.TrimSpace(stderr) + ". Check that timedatectl works on the host, then try again."
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusInternalServerError)
			if err := webtemplates.Render(w, "timezone.html", data); err != nil {
				log.Printf("render timezone.html: %v", err)
			}
			return
		}
		_ = auth.AddFlash(w, r, s.Sessions, "Timezone changed to "+selected+". Restart admin and cron (systemctl restart admin cron) so they use it too.", "success")
		http.Redirect(w, r, "/server/timezone", http.StatusSeeOther)
		return
	}

	data.Flashes = auth.PopFlashes(w, r, s.Sessions)
	if err := webtemplates.Render(w, "timezone.html", data); err != nil {
		log.Printf("render timezone.html: %v", err)
	}
}

func containsString(list []string, v string) bool {
	for _, item := range list {
		if item == v {
			return true
		}
	}
	return false
}

// --- root password ---

type rootPasswordPageData struct {
	webtemplates.Chrome
	CSRFToken string
	Flashes   []auth.Flash
}

// mirrors root_password(), admin role only on top of the route gate
func (s *ServerUtils) ServeRootPassword(w http.ResponseWriter, r *http.Request) {
	currentUser := auth.CurrentUser(r)
	if currentUser.Role != "admin" {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	if r.Method == http.MethodPost {
		s.handleRootPasswordPost(w, r)
		return
	}

	webtemplates.Render(w, "root_password.html", rootPasswordPageData{
		Chrome:    buildChrome(r, "Root password"),
		CSRFToken: csrf.Token(r),
		Flashes:   auth.PopFlashes(w, r, s.Sessions),
	})
}

func (s *ServerUtils) handleRootPasswordPost(w http.ResponseWriter, r *http.Request) {
	password := r.FormValue("password")
	if len(password) < 6 || len(password) > 30 || strings.Contains(password, "'") {
		_ = auth.AddFlash(w, r, s.Sessions, "Use a password of 6 to 30 characters, without apostrophes.", "error")
		http.Redirect(w, r, "/server/root-password", http.StatusSeeOther)
		return
	}

	if _, stderr, err := passwdRun(password+"\n"+password+"\n", "root"); err != nil {
		_ = auth.AddFlash(w, r, s.Sessions, "Couldn't change the root password: "+strings.TrimSpace(stderr), "error")
		http.Redirect(w, r, "/server/root-password", http.StatusSeeOther)
		return
	}

	verifyOut, _, err := passwdRun("", "--status", "root")
	if err == nil && strings.Contains(verifyOut, "P") {
		_ = auth.AddFlash(w, r, s.Sessions, "Root password changed. Use it for SSH and the server console from now on.", "success")
	} else {
		_ = auth.AddFlash(w, r, s.Sessions, "Password change verification failed. Run passwd -S root on the server to check whether the new password was set.", "error")
	}
	http.Redirect(w, r, "/server/root-password", http.StatusSeeOther)
}

// --- drop RAM / swap ---

// mirrors drop_memory_cache()
func (s *ServerUtils) HandleDropMemoryCache(w http.ResponseWriter, r *http.Request) {
	if err := dropCacheRun(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Failed to drop cache.")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write([]byte(`{"status":"success","message":"Cache dropped successfully."}`))
}

// mirrors drop_swap_cache()
func (s *ServerUtils) HandleDropSwapCache(w http.ResponseWriter, r *http.Request) {
	if err := swapCycleRun(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Failed to clear swap.")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusAccepted)
	w.Write([]byte(`{"status":"success","message":"Swap clearing started in background."}`))
}

// --- demo mode ---

var demoModeRun = func() error {
	return exec.Command("opencli", "config", "update", "demo_mode", "on").Start() // fire-and-forget, matches subprocess.Popen
}

type demoModePageData struct {
	webtemplates.Chrome
	DemoMode  string
	CSRFToken string
	Flashes   []auth.Flash
}

// mirrors enable_demo_mode()
func (s *ServerUtils) ServeDemoMode(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if err := demoModeRun(); err != nil {
			auth.AddFlash(w, r, s.Sessions, "Failed to enable demo mode: "+err.Error(), "error")
		} else {
			auth.AddFlash(w, r, s.Sessions, "Demo mode is enabled. Restart OpenPanel and OpenAdmin services to apply.", "info")
		}
	}

	webtemplates.Render(w, "demo_mode.html", demoModePageData{
		Chrome:    buildChrome(r, "Demo mode"),
		DemoMode:  config.Openpanel().Get("PANEL", "demo_mode", "off"),
		CSRFToken: csrf.Token(r),
		Flashes:   auth.PopFlashes(w, r, s.Sessions),
	})
}
