package handlers

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"openadmin/internal/auth"
	"openadmin/internal/cluster"
	"openadmin/internal/config"
	"openadmin/internal/safefile"
	"openadmin/internal/webtemplates"
)

// the update to 2.2.0 leaves NewLookOfferPath on servers that had another look, it gets one notification and is renamed, so nothing asks twice
var (
	NewLookOfferPath = "/etc/openpanel/openadmin/config/new_look.offer"
	NewLookStatePath = "/etc/openpanel/openadmin/config/new_look.json"
)

const newLookSource = "new_look"

// newLookState remembers what to go back to
type newLookState struct {
	Theme string `json:"theme"`
}

// newLookItem is one of the three choices, State is on, off, run or no when this server can't have it
type newLookItem struct {
	Key, State string
	Why        string // why not, or why the last try failed
	Old        string // what it replaces
}

func newLookFollows() bool {
	return ClusterManager != nil && ClusterManager.State().Role == cluster.RoleSlave
}

// newLookItems looks at the server itself, so what was changed on another page is right here too
func newLookItems() []newLookItem {
	mods, jobs, follows := modulesEnabledList(ModulesConfigFilePath), setupJobList(), newLookFollows()
	items := []newLookItem{newLookTheme(follows), newLookWebmail(mods), newLookGavran(mods, follows)}
	for i := range items {
		switch j := jobs["new_look_"+items[i].Key]; {
		case j.State == "run":
			items[i].State, items[i].Why = "run", ""
		case j.State == "bad" && items[i].State != "no":
			items[i].Why = j.Text
		}
	}
	return items
}

func newLookTheme(follows bool) newLookItem {
	it := newLookItem{Key: "theme", State: "off", Old: newLookThemeName(newLookOldTheme())}
	switch now := config.Load(ModulesConfigFilePath).Get("PANEL", "template", ""); {
	case now == builtinPanelTheme.Folder:
		it.State = "on"
	case follows:
		it.State, it.Why = "no", "This server takes its theme from the master. Choose it there."
	default:
		it.Old = newLookThemeName(now)
	}
	return it
}

func newLookThemeName(folder string) string {
	if t, ok := readPanelTheme(folder); ok && folder != "" {
		return t.Name
	}
	return "Bootstrap"
}

// newLookOldTheme is the theme from before, "" is Bootstrap and also what's used when it was uninstalled since
func newLookOldTheme() string {
	var st newLookState
	if raw, err := os.ReadFile(NewLookStatePath); err == nil {
		_ = json.Unmarshal(raw, &st)
	}
	if st.Theme == builtinPanelTheme.Folder || !validPanelThemeFolder(st.Theme) {
		return ""
	}
	return st.Theme
}

func newLookWebmail(mods []string) newLookItem {
	it := newLookItem{Key: "webmail", State: "no", Old: "Roundcube"}
	if runningWebmailClient() == "golub" {
		it.State = "on"
		return it
	}
	compose, _ := os.ReadFile(EmailsMailComposeFile)
	switch {
	case licenseType() != "Enterprise":
		it.Why = "Email accounts need the Enterprise edition."
	case !mailserverInstalled():
		it.Why = "There is no mail server here. When you install one under Emails, it comes with Golub."
	case !hasModule(mods, "webmail"):
		it.Why = "Webmail is off in Settings > Modules."
	case checkMailserverStatus() != "running":
		it.Why = "The mail server isn't running. Start it first."
	case !composeHasService(compose, "golub"):
		it.Why = "The mail server files are older than Golub. Run opencli update first."
	default:
		it.State = "off"
	}
	return it
}

func newLookGavran(mods []string, follows bool) newLookItem {
	it := newLookItem{Key: "gavran", State: "off", Old: "phpMyAdmin"}
	compose, _ := os.ReadFile(ModulesDockerComposePath)
	switch {
	case hasModule(mods, "gavran"):
		it.State = "on"
	case follows:
		it.State, it.Why = "no", "This server takes its modules from the master. Turn Gavran on there."
	case !composeHasService(compose, "gavran"):
		it.State, it.Why = "no", "The service files are older than Gavran. Run opencli update first."
	}
	return it
}

func newLookOpen(items []newLookItem) bool {
	return slices.ContainsFunc(items, func(it newLookItem) bool { return it.State == "off" })
}

// NewLookLoop turns the offer the update left into one notification
func NewLookLoop() {
	for {
		time.Sleep(time.Minute)
		if err := newLookOffer(time.Now()); err != nil {
			log.Printf("new look: %v", err)
		}
	}
}

func newLookOffer(now time.Time) error {
	if !fileExists(NewLookOfferPath) {
		return nil
	}
	open := newLookOpen(newLookItems()) && !newLookFollows()
	// first the rename: a notification that is missed is better than one every minute
	if err := os.Rename(NewLookOfferPath, NewLookOfferPath+"ed"); err != nil || !open {
		return err
	}
	line, err := json.Marshal(Notification{ID: fmt.Sprintf("new-look-%d", now.Unix()), Time: now.Format(notificationTimeFormat), Status: "unread", Severity: "info",
		Category: "update", Source: newLookSource, Title: "A new look for your server",
		Message: "OpenAdmin has a new design and the apps your users open can have it too: the Graphite theme for OpenPanel, Golub for webmail and Gavran for databases. Nothing changed for your users, you choose what to turn on."})
	if err != nil {
		return err
	}
	defer lockNotifications(NotificationsLogPath)()
	lines, err := readNotificationLines(NotificationsLogPath)
	if err != nil {
		return err
	}
	return writeNotificationLines(NotificationsLogPath, append(lines, string(line)))
}

// newLookSeen marks the notification read, whoever opened the page knows about it
func newLookSeen() {
	all, err := readNotifications()
	unread := func(n Notification) bool { return n.Source == newLookSource && n.Status != "read" }
	if err != nil || !slices.ContainsFunc(all, unread) {
		return
	}
	defer lockNotifications(NotificationsLogPath)()
	lines, err := readNotificationLines(NotificationsLogPath)
	if err != nil {
		return
	}
	for i, l := range lines {
		if unread(parseNotification(l)) {
			lines[i] = markNotificationLineRead(l)
		}
	}
	_ = writeNotificationLines(NotificationsLogPath, lines)
}

// ServeNewLook handles GET /settings/new-look
func (m *Modules) ServeNewLook(w http.ResponseWriter, r *http.Request) {
	newLookSeen()
	items := newLookItems()
	data := map[string]interface{}{"PhpMyAdmin": hasModule(modulesEnabledList(ModulesConfigFilePath), "phpmyadmin"), "Follows": newLookFollows()}
	running := false
	for _, it := range items {
		data[it.Key] = it
		running = running || it.State == "run"
	}
	data["Running"] = running
	if err := webtemplates.Render(w, "new_look.html", mergeChrome(data, r, "New design")); err != nil {
		log.Printf("render new_look.html: %v", err)
	}
}

// ServeNewLookStatus handles GET /settings/new-look/status, the page asks it while something is being switched
func (m *Modules) ServeNewLookStatus(w http.ResponseWriter, _ *http.Request) {
	jobs, running := setupJobList(), false
	for _, k := range []string{"webmail", "gavran"} {
		running = running || jobs["new_look_"+k].State == "run"
	}
	writeJSON(w, map[string]bool{"running": running})
}

// ServeNewLookApply handles POST /settings/new-look, item is theme, webmail or gavran and to is on or off
func (m *Modules) ServeNewLookApply(w http.ResponseWriter, r *http.Request) {
	defer http.Redirect(w, r, "/settings/new-look", http.StatusSeeOther)
	key, on := r.PostFormValue("item"), r.PostFormValue("to") == "on"
	items := newLookItems()
	i := slices.IndexFunc(items, func(it newLookItem) bool { return it.Key == key })
	want := map[bool]string{true: "off", false: "on"}[on]
	if i < 0 || items[i].State != want || key != "webmail" && newLookFollows() {
		_ = auth.AddFlash(w, r, m.Sessions, "Nothing was changed, the page was out of date or this server can't do that.", "info")
		return
	}
	switch key {
	case "theme":
		if err := newLookSetTheme(on); err != nil {
			_ = auth.AddFlash(w, r, m.Sessions, "Error: the theme was not changed: "+err.Error(), "error")
			return
		}
		if on {
			_ = auth.AddFlash(w, r, m.Sessions, "OpenPanel now uses Graphite.", "success")
		} else {
			_ = auth.AddFlash(w, r, m.Sessions, "OpenPanel now uses "+newLookThemeName(newLookOldTheme())+".", "success")
		}
	case "webmail":
		client := "roundcube"
		if on {
			client = "golub"
		}
		startSetupJob("new_look_webmail", func() (string, error) {
			if out, err := emailsWebmailSwitchRun(client); err != nil {
				return "", errors.New(strings.TrimPrefix(lastLine(out), "Error: "))
			}
			return "", nil
		})
	case "gavran":
		only := r.PostFormValue("only") == "1"
		startSetupJob("new_look_gavran", func() (string, error) {
			if on {
				return "", newLookGavranOn(only)
			}
			return "", newLookGavranOff()
		})
	}
}

func newLookLogged(item, to string) string {
	what := map[string]string{"theme": "the Graphite theme", "webmail": "Golub for webmail", "gavran": "Gavran"}[item]
	if what == "" || to != "on" && to != "off" {
		return "Changed the new design"
	}
	return "Turned " + to + " " + what
}

func newLookSetTheme(on bool) error {
	next := newLookOldTheme()
	if on {
		raw, err := json.Marshal(newLookState{Theme: config.Load(ModulesConfigFilePath).Get("PANEL", "template", "")})
		if err != nil {
			return err
		}
		if err := safefile.Write(NewLookStatePath, raw, 0o644); err != nil {
			return err
		}
		next = builtinPanelTheme.Folder
	}
	if _, err := setIniValues(ModulesConfigFilePath, map[string]map[string]string{"PANEL": {"template": next}}); err != nil {
		return err
	}
	setupReloadPanel()
	return nil
}

// newLookWait is how long a container gets to come up, swapped in tests
var newLookWait = time.Second

// newLookGavranOn has Gavran running before anybody gets a link to it
func newLookGavranOn(only bool) error {
	gavranMu.Lock()
	defer gavranMu.Unlock()
	// nobody uses one that runs while the module is off, and it may be an old version
	if out, err := gavranRun("podman", "rm", "-f", "--ignore", "gavran"); err != nil {
		return fmt.Errorf("the old container could not be removed: %s", lastLine(out))
	}
	// without internet the image that is here already is used
	if out, err := gavranRun("podman-compose", "pull", "gavran"); err != nil {
		log.Printf("new look: pulling gavran: %s", lastLine(out))
	}
	if err := applyGavran(true); err != nil {
		return fmt.Errorf("Gavran was not turned on, %w", err) //nolint:staticcheck // a name
	}
	if !newLookRuns("gavran") {
		_, _ = gavranRun("podman", "rm", "-f", "--ignore", "gavran")
		return errors.New("Gavran did not start, so nothing was changed") //nolint:staticcheck // a name
	}
	if err := featuresAddNextTo("phpmyadmin", "gavran"); err != nil {
		return err
	}
	var off []string
	if only {
		off = []string{"phpmyadmin"}
	}
	if _, err := setupModules([]string{"gavran"}, off); err != nil {
		return err
	}
	dropOpenpanelFeaturesCache()
	if only {
		setNotificationServiceMonitored("phpmyadmin", false)
		return applyPhpMyAdmin(false)
	}
	return nil
}

// newLookGavranOff starts phpMyAdmin first, feature sets keep gavran, it's hidden while the module is off
func newLookGavranOff() error {
	gavranMu.Lock()
	defer gavranMu.Unlock()
	if err := applyPhpMyAdmin(true); err != nil {
		return fmt.Errorf("Gavran stays on, phpMyAdmin: %w", err) //nolint:staticcheck // a name
	}
	if _, err := setupModules([]string{"phpmyadmin"}, []string{"gavran"}); err != nil {
		return err
	}
	setNotificationServiceMonitored("phpmyadmin", true)
	return applyGavran(false)
}

// newLookRuns asks twice, a container that quits right away looks fine the first time
func newLookRuns(name string) bool {
	for range 2 {
		time.Sleep(3 * newLookWait)
		if out, err := gavranRun("podman", "inspect", "--type", "container", "--format", "{{.State.Running}} {{.RestartCount}}", name); err != nil || strings.TrimSpace(out) != "true 0" {
			return false
		}
	}
	return true
}

// featuresAddNextTo adds a feature to every feature set that has another one, resellers' sets too
func featuresAddNextTo(have, add string) error {
	files, _ := filepath.Glob(filepath.Join(FeaturesDir, "*.txt"))
	own, _ := filepath.Glob(filepath.Join(FeaturesDir, "*", "*.txt"))
	for _, f := range append(files, own...) {
		raw, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		lines := strings.Fields(string(raw))
		if !slices.Contains(lines, have) || slices.Contains(lines, add) {
			continue
		}
		text := strings.TrimRight(string(raw), "\r\n") + "\n" + add + "\n"
		if err := safefile.Write(f, []byte(text), 0o644); err != nil {
			return err
		}
	}
	return nil
}
