package handlers

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openadmin/internal/auth"
	"openadmin/internal/cluster"
	"openadmin/internal/config"
)

// newLookEnv is a server with a mail server, Roundcube and phpMyAdmin
func newLookEnv(t *testing.T, edition string) (*setupEnv, *string) {
	t.Helper()
	e := newSetupEnv(t, edition)
	e.write("docker-compose.yml", "services:\n  gavran:\n    image: x\n  phpmyadmin:\n    image: x\n")
	swapSetup(t, &NewLookOfferPath, e.path("new_look.offer"))
	swapSetup(t, &NewLookStatePath, e.path("new_look.json"))
	swapSetup(t, &NotificationsLogPath, e.write("notifications.log", ""))
	swapSetup(t, &newLookWait, 0)
	swapSetup(t, &invalidateOpenpanelUserFeaturesCacheRun, func() bool { return true })
	swapSetup(t, &EmailsMailComposeFile, e.write("compose.yml", "services:\n  mailserver:\n    image: x\n  roundcube:\n    image: x\n  golub:\n    image: x\n"))
	swapSetup(t, &emailsPodmanPsRun, func(...string) (string, error) { return emailsMailserverContainerName + "\n", nil })
	resetMailserverStatus()
	t.Cleanup(resetMailserverStatus)
	client := "roundcube"
	swapSetup(t, &runningWebmailClient, func() string { return client })
	swapSetup(t, &emailsWebmailSwitchRun, func(to string) (string, error) { client = to; return "", nil })
	swapSetup(t, &gavranRun, func(name string, args ...string) (string, error) {
		cmd := name + " " + strings.Join(args, " ")
		if err := e.run(cmd); err != nil {
			return "Error: " + err.Error(), err
		}
		if strings.Contains(cmd, "RestartCount") {
			return "true 0\n", nil
		}
		if strings.Contains(cmd, "inspect") {
			return "", errors.New("no such container")
		}
		return "", nil
	})
	_, _ = setupModules([]string{"emails", "webmail"}, nil)
	return e, &client
}

func newLookPost(t *testing.T, form url.Values) {
	t.Helper()
	m := &Modules{Sessions: auth.NewManager("test-secret", false)}
	r := httptest.NewRequest("POST", "/settings/new-look", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	m.ServeNewLookApply(w, r)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("got %d", w.Code)
	}
	setupJobs.wg.Wait()
}

func newLookStates() string {
	var out []string
	for _, it := range newLookItems() {
		out = append(out, it.Key+"="+it.State)
	}
	return strings.Join(out, " ")
}

func TestNewLookOfferIsShownOnce(t *testing.T) {
	e, _ := newLookEnv(t, "Enterprise")
	if err := newLookOffer(time.Now()); err != nil || e.read("notifications.log") != "" {
		t.Fatalf("a server without an offer gets nothing: %v %s", err, e.read("notifications.log"))
	}
	e.write("new_look.offer", "")
	for range 3 {
		if err := newLookOffer(time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	all, _ := parseNotificationLines(NotificationsLogPath)
	if len(all) != 1 || all[0].Source != newLookSource || all[0].Status != "unread" || !fileExists(NewLookOfferPath+"ed") || fileExists(NewLookOfferPath) {
		t.Fatalf("want one notification: %+v", all)
	}
	v := newNotifView(all[0], "")
	if len(v.Actions) != 1 || v.Actions[0].Href != "/settings/new-look" || v.Small || v.Object() == "" {
		t.Fatalf("the notification has to lead to the page: %+v", v)
	}
	newLookSeen()
	if all, _ = parseNotificationLines(NotificationsLogPath); all[0].Status != "read" {
		t.Fatalf("opening the page marks it read: %+v", all[0])
	}
}

func TestNewLookNothingToOffer(t *testing.T) {
	for name, set := range map[string]func(*setupEnv, *string){
		"all in use": func(_ *setupEnv, client *string) {
			*client = "golub"
			_, _ = setupModules([]string{"gavran"}, nil)
			_, _ = setIniValues(config.OpenpanelConfigPath, map[string]map[string]string{"PANEL": {"template": "graphite"}})
		},
		"slave": func(e *setupEnv, _ *string) {
			swapSetup(t, &ClusterManager, newLookSlave(e))
		},
	} {
		t.Run(name, func(t *testing.T) {
			e, client := newLookEnv(t, "Enterprise")
			old := ClusterManager
			defer func() { ClusterManager = old }()
			set(e, client)
			e.write("new_look.offer", "")
			if err := newLookOffer(time.Now()); err != nil || e.read("notifications.log") != "" || fileExists(NewLookOfferPath) {
				t.Fatalf("no notification: %v %q", err, e.read("notifications.log"))
			}
		})
	}
}

func newLookSlave(e *setupEnv) *cluster.Manager {
	swapSetup(e.T, &cluster.Dir, e.dir)
	e.write("cluster.json", `{"role":"slave","mode":"follow"}`)
	return &cluster.Manager{}
}

func TestNewLookBlocked(t *testing.T) {
	_, _ = newLookEnv(t, "Community")
	if got := newLookStates(); got != "theme=off webmail=no gavran=off" {
		t.Fatal("Community: " + got)
	}
	e, _ := newLookEnv(t, "Enterprise")
	if got := newLookStates(); got != "theme=off webmail=off gavran=off" {
		t.Fatal("Enterprise: " + got)
	}
	_ = os.Remove(EmailsMailComposeFile)
	resetMailserverStatus()
	e.write("docker-compose.yml", "services:\n  openpanel:\n    image: x\n")
	if got := newLookStates(); got != "theme=off webmail=no gavran=no" {
		t.Fatal("no mail server, old compose file: " + got)
	}
	newLookPost(t, url.Values{"item": {"webmail"}, "to": {"on"}})
	if len(setupJobList()) != 0 {
		t.Fatal("what's not offered can't be started")
	}
	old := ClusterManager
	defer func() { ClusterManager = old }()
	ClusterManager = newLookSlave(e)
	if got := newLookStates(); !strings.HasPrefix(got, "theme=no") || !strings.HasSuffix(got, "gavran=no") {
		t.Fatal("slave: " + got)
	}
}

func TestNewLookThemeAndBack(t *testing.T) {
	e, _ := newLookEnv(t, "Community")
	swapSetup(t, &PanelThemesDir, e.path("themes"))
	e.write("themes/modern/readme.txt", "Theme Name: modern\n")
	_, _ = setIniValues(config.OpenpanelConfigPath, map[string]map[string]string{"PANEL": {"template": "modern"}})
	newLookPost(t, url.Values{"item": {"theme"}, "to": {"on"}})
	if e.ini("PANEL", "template") != "graphite" || newLookItems()[0].Old != "modern" {
		t.Fatalf("theme %q, goes back to %+v", e.ini("PANEL", "template"), newLookItems()[0])
	}
	newLookPost(t, url.Values{"item": {"theme"}, "to": {"off"}})
	if e.ini("PANEL", "template") != "modern" {
		t.Fatalf("back to %q", e.ini("PANEL", "template"))
	}
	newLookPost(t, url.Values{"item": {"theme"}, "to": {"on"}})
	_ = os.RemoveAll(filepath.Join(PanelThemesDir, "modern"))
	newLookPost(t, url.Values{"item": {"theme"}, "to": {"off"}})
	if e.ini("PANEL", "template") != "" {
		t.Fatalf("the old theme is gone, want Bootstrap, got %q", e.ini("PANEL", "template"))
	}
}

func TestNewLookWebmail(t *testing.T) {
	_, client := newLookEnv(t, "Enterprise")
	newLookPost(t, url.Values{"item": {"webmail"}, "to": {"on"}})
	if *client != "golub" || newLookItems()[1].State != "on" {
		t.Fatalf("%s %+v", *client, newLookItems()[1])
	}
	newLookPost(t, url.Values{"item": {"webmail"}, "to": {"off"}})
	if *client != "roundcube" {
		t.Fatal(*client)
	}
	emailsWebmailSwitchRun = func(string) (string, error) {
		return "Downloading\nError: no internet. The webmail client was not changed.\n", errors.New("exit 1")
	}
	newLookPost(t, url.Values{"item": {"webmail"}, "to": {"on"}})
	if it := newLookItems()[1]; it.State != "off" || it.Why != "no internet. The webmail client was not changed." {
		t.Fatalf("%+v", it)
	}
}

func TestNewLookGavran(t *testing.T) {
	e, _ := newLookEnv(t, "Community")
	e.write("features/basic.txt", "php\nphpmyadmin")
	e.write("features/reseller1/own.txt", "phpmyadmin\ngavran\n")
	e.write("features/reseller1/other.txt", "phpmyadmin\n")
	e.write("features/dns.txt", "dns\n")
	newLookPost(t, url.Values{"item": {"gavran"}, "to": {"on"}})
	mods := modulesEnabledList(ModulesConfigFilePath)
	if !hasModule(mods, "gavran") || !hasModule(mods, "phpmyadmin") {
		t.Fatalf("phpMyAdmin stays unless asked: %v", mods)
	}
	for name, want := range map[string]string{"basic": "php\nphpmyadmin\ngavran\n", "reseller1/own": "phpmyadmin\ngavran\n", "reseller1/other": "phpmyadmin\ngavran\n", "dns": "dns\n"} {
		if got := e.read("features/" + name + ".txt"); got != want {
			t.Errorf("%s: %q, want %q", name, got, want)
		}
	}
	newLookPost(t, url.Values{"item": {"gavran"}, "to": {"off"}})
	if hasModule(modulesEnabledList(ModulesConfigFilePath), "gavran") {
		t.Fatal("still on")
	}
	newLookPost(t, url.Values{"item": {"gavran"}, "to": {"on"}, "only": {"1"}})
	if mods = modulesEnabledList(ModulesConfigFilePath); hasModule(mods, "phpmyadmin") || !hasModule(mods, "gavran") {
		t.Fatalf("only Gavran was asked for: %v", mods)
	}
	newLookPost(t, url.Values{"item": {"gavran"}, "to": {"off"}})
	if mods = modulesEnabledList(ModulesConfigFilePath); !hasModule(mods, "phpmyadmin") || hasModule(mods, "gavran") {
		t.Fatalf("phpMyAdmin is back: %v", mods)
	}
}

func TestNewLookGavranThatDoesNotStartChangesNothing(t *testing.T) {
	e, _ := newLookEnv(t, "Community")
	e.write("features/basic.txt", "phpmyadmin\n")
	run := gavranRun
	gavranRun = func(name string, args ...string) (string, error) {
		if name == "podman-compose" {
			return "Error: no internet", errors.New("exit 1")
		}
		return run(name, args...)
	}
	newLookPost(t, url.Values{"item": {"gavran"}, "to": {"on"}, "only": {"1"}})
	it := newLookItems()[2]
	if it.State != "off" || !strings.Contains(it.Why, "no internet") || e.read("features/basic.txt") != "phpmyadmin\n" || !hasModule(modulesEnabledList(ModulesConfigFilePath), "phpmyadmin") {
		t.Fatalf("%+v %q", it, e.read("features/basic.txt"))
	}
}

func TestServeNewLookPage(t *testing.T) {
	e, client := newLookEnv(t, "Enterprise")
	m := &Modules{Sessions: auth.NewManager("test-secret", false)}
	page := func() string {
		w := httptest.NewRecorder()
		m.ServeNewLook(w, httptest.NewRequest("GET", "/settings/new-look", nil))
		if w.Code != 200 || !strings.Contains(w.Body.String(), "</html>") {
			t.Fatalf("%d %s", w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	html := page()
	for _, want := range []string{"Use Graphite", "Use Golub", "Turn on Gavran", "Turn phpMyAdmin off", "Roundcube is in use"} {
		if !strings.Contains(html, want) {
			t.Errorf("missing %q", want)
		}
	}
	*client = "golub"
	_, _ = setupModules([]string{"gavran"}, []string{"phpmyadmin"})
	_, _ = setIniValues(config.OpenpanelConfigPath, map[string]map[string]string{"PANEL": {"template": "graphite"}})
	html = page()
	for _, want := range []string{"Go back to Bootstrap", "Go back to Roundcube", "Go back to phpMyAdmin"} {
		if !strings.Contains(html, want) {
			t.Errorf("missing %q", want)
		}
	}
	if strings.Contains(html, "Use Golub") {
		t.Error("what's in use is not offered")
	}
	_ = e
}
