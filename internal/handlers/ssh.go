package handlers

import (
	"bufio"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/safefile"
	"openadmin/internal/webtemplates"
)

// SSH bundles the /server/ssh and /server/ssh/config handlers.
type SSH struct {
	Sessions *auth.Manager
}

// vars so tests can use scratch files, the authorized_keys path is resolved once at init
var (
	SSHDConfigPath        = "/etc/ssh/sshd_config"
	SSHAuthorizedKeysPath = sshDefaultAuthorizedKeysPath()
)

func sshDefaultAuthorizedKeysPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "/root"
	}
	return home + "/.ssh/authorized_keys"
}

func isValidSSHPort(port string) bool {
	n, err := strconv.Atoi(port)
	if err != nil {
		return false
	}
	return n >= 22 && n <= 10000
}

func isValidSSHAuthParam(param string) bool {
	return param == "yes" || param == "no"
}

const sshRootLoginError = `Invalid value for permit_root_login. It must be "yes", "no" or "prohibit-password".`

func isValidSSHRootLogin(param string) bool {
	return isValidSSHAuthParam(param) || param == "prohibit-password" || param == "forced-commands-only"
}

// sshUnit picks the SSH service's unit name: Debian/Ubuntu call it ssh, EL distros sshd
func sshUnit() string {
	for _, unit := range []string{"ssh", "sshd"} {
		if exec.Command("systemctl", "cat", unit).Run() == nil {
			return unit
		}
	}
	return "ssh"
}

// swapped in tests so systemctl never runs
var sshStatusRun = func() string {
	out, _ := exec.Command("systemctl", "is-active", sshUnit()).Output()
	return strings.TrimSpace(string(out))
}

// runs systemctl and ignores the result, the caller always flashes success, kept that way
var sshExecuteActionRun = func(action string) {
	_ = exec.Command("systemctl", action, sshUnit()).Run()
}

var sshSystemctlRun = func(args ...string) error {
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	if msg := strings.TrimSpace(string(out)); err != nil && msg != "" {
		return errors.New(msg)
	}
	return err
}

// newer Ubuntu has ssh.socket holding the port, it takes a new one only after a daemon-reload and its own restart
var sshRestartServiceRun = func() error {
	// after 5 starts in 10 seconds systemd stops SSH for good, a few quick saves are enough for that
	_ = sshSystemctlRun("reset-failed", sshUnit(), "ssh.socket")
	if sshSystemctlRun("is-active", "--quiet", "ssh.socket") == nil {
		if err := sshSystemctlRun("daemon-reload"); err != nil {
			return err
		}
		if err := sshSystemctlRun("restart", "ssh.socket"); err != nil {
			return err
		}
	}
	return sshSystemctlRun("restart", sshUnit())
}

type sshSettings struct {
	Port            string
	PasswordAuth    string
	PubkeyAuth      string
	PermitRootLogin string
}

func sshDefaultSettings() sshSettings {
	return sshSettings{Port: "22", PasswordAuth: "yes", PubkeyAuth: "no", PermitRootLogin: "yes"}
}

// sshParseSettings lets the last matching line win, commented or not
func sshParseSettings(raw string) sshSettings {
	settings := sshDefaultSettings()
	scanner := bufio.NewScanner(strings.NewReader(raw))
	for scanner.Scan() {
		stripped := strings.TrimSpace(scanner.Text())
		fields := strings.Fields(stripped)
		switch {
		case strings.HasPrefix(stripped, "#Port"):
			settings.Port = "22"
		case strings.HasPrefix(stripped, "Port"):
			if len(fields) > 1 {
				settings.Port = fields[1]
			}
		case strings.HasPrefix(stripped, "#PasswordAuthentication"):
			settings.PasswordAuth = "no"
		case strings.HasPrefix(stripped, "PasswordAuthentication"):
			if len(fields) > 1 {
				settings.PasswordAuth = fields[1]
			}
		case strings.HasPrefix(stripped, "#PubkeyAuthentication"):
			settings.PubkeyAuth = "no"
		case strings.HasPrefix(stripped, "PubkeyAuthentication"):
			if len(fields) > 1 {
				settings.PubkeyAuth = fields[1]
			}
		case strings.HasPrefix(stripped, "#PermitRootLogin"):
			settings.PermitRootLogin = "no"
		case strings.HasPrefix(stripped, "PermitRootLogin"):
			if len(fields) > 1 {
				settings.PermitRootLogin = fields[1]
			}
		}
	}
	return settings
}

func sshReadConfig() (string, error) {
	raw, err := os.ReadFile(SSHDConfigPath)
	if err != nil {
		return "", err
	}
	return string(raw), nil
}

type errSSHRefused struct{ reason error }

func (e errSSHRefused) Error() string {
	return "sshd refused the new config, nothing was changed: " + e.reason.Error()
}

// sshApply saves the file and the settings together, so what the file says is also what sshd uses
func sshApply(edited *string, want sshSettings) error {
	b, err := os.ReadFile(SSHDConfigPath)
	if err != nil && edited == nil {
		return err
	}
	before := string(b)
	old := strings.ReplaceAll(before, "\r\n", "\n")
	text := old
	if edited != nil {
		text = strings.ReplaceAll(*edited, "\r\n", "\n")
	}
	dropIn, dropInErr := os.ReadFile(SSHDDropInPath)
	pinned := map[string]string{}
	for _, d := range sshDirectives {
		pinned[d.name] = sshDirective(string(dropIn), d.name)
		inFile, value := sshDirective(text, d.name), *d.field(&want)
		switch {
		case inFile != sshDirective(old, d.name):
			// changed by hand in the file, a removed line goes back to the default
			pinned[d.name] = inFile
		case value != "":
			if inFile != value {
				text = sshSetDirective(text, d.name, value)
			}
			pinned[d.name] = value
		default:
			continue
		}
		// sshd listens on every Port it finds, so a second one in the drop-in would keep the old port open
		if d.name == "Port" {
			pinned[d.name] = ""
		}
	}

	if err := safefile.Write(SSHDConfigPath, []byte(text), 0644); err != nil {
		return err
	}
	putBack := func() {
		restoreFile(SSHDConfigPath, []byte(before), b != nil)
		restoreFile(SSHDDropInPath, dropIn, dropInErr == nil)
	}
	if content := sshDropInContent(pinned); sshUsesDropIns(text) && (dropInErr == nil || strings.Count(content, "\n") > 1) {
		if err := safefile.Write(SSHDDropInPath, []byte(content), 0644); err != nil {
			putBack()
			return err
		}
	}
	if err := sshValidateRun(); err != nil {
		putBack()
		return errSSHRefused{err}
	}
	if err := sshRestartServiceRun(); err != nil {
		putBack()
		if back := sshRestartServiceRun(); back != nil {
			return fmt.Errorf("SSH didn't start with the new settings (%v), and it didn't start with the old ones either: %w", err, back)
		}
		return fmt.Errorf("SSH didn't start with the new settings, the old ones are back: %w", err)
	}
	return nil
}

// writes the whole sshd_config from the client and restarts sshd
var sshUpdateConfigRun = func(newConfig string) error {
	return sshApply(&newConfig, sshSettings{})
}

// changes only the directives that were sent, an API call with just port must not blank the others and lock SSH out
var sshUpdateSettingsRun = func(newSettings sshSettings) error {
	return sshApply(nil, newSettings)
}

// sshConfigVersion tells if the file changed since the page was opened, the host is in it because a save can go to the other servers too
func sshConfigVersion(config string) string {
	host, _ := os.Hostname()
	return fmt.Sprintf("%.8x-%x", sha256.Sum256([]byte(host)), sha256.Sum256([]byte(config)))
}

func sshConfigChanged(opened string) bool {
	config, _ := sshReadConfig()
	now := sshConfigVersion(config)
	return opened != "" && opened != now && strings.SplitN(opened, "-", 2)[0] == strings.SplitN(now, "-", 2)[0]
}

type sshAuthorizedKey struct {
	Comment string `json:"comment"`
	Key     string `json:"key"`
}

// a # line is the comment for the next key, a comment with no key after it is dropped
func sshGetAuthorizedKeys() []sshAuthorizedKey {
	f, err := os.Open(SSHAuthorizedKeysPath)
	if err != nil {
		return []sshAuthorizedKey{}
	}
	defer f.Close()

	keys := []sshAuthorizedKey{}
	pendingComment := ""
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			pendingComment = strings.TrimSpace(line[1:])
			continue
		}
		keys = append(keys, sshAuthorizedKey{Comment: pendingComment, Key: line})
		pendingComment = ""
	}
	return keys
}

var sshAddAuthorizedKeyRun = func(newKey string) error {
	f, err := os.OpenFile(SSHAuthorizedKeysPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(newKey + "\n")
	return err
}

var sshRemoveAuthorizedKeyRun = func(keyToRemove string) error {
	raw, err := os.ReadFile(SSHAuthorizedKeysPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}

	var out strings.Builder
	scanner := bufio.NewScanner(strings.NewReader(string(raw)))
	trimmedTarget := strings.TrimSpace(keyToRemove)
	for scanner.Scan() {
		line := scanner.Text()
		stripped := strings.TrimSpace(line)
		if stripped == "" || strings.HasPrefix(stripped, "#") || stripped != trimmedTarget {
			out.WriteString(line + "\n")
		}
	}
	return safefile.Write(SSHAuthorizedKeysPath, []byte(out.String()), 0600)
}

// ServeSSH handles GET/POST /server/ssh.
func (s *SSH) ServeSSH(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		r.ParseForm()
		action := r.PostFormValue("action")
		newConfig := r.PostFormValue("config")
		newKey := r.PostFormValue("new_key")
		keyToRemove := r.PostFormValue("key_to_remove")
		port := r.PostFormValue("port")
		passwordAuth := r.PostFormValue("password_auth")
		pubkeyAuth := r.PostFormValue("pubkey_auth")
		permitRootLogin := r.PostFormValue("permit_root_login")

		if port != "" && !isValidSSHPort(port) {
			writeJSONError(w, http.StatusBadRequest, "Invalid SSH port. It must be a number between 22 and 10000.")
			return
		}
		if passwordAuth != "" && !isValidSSHAuthParam(passwordAuth) {
			writeJSONError(w, http.StatusBadRequest, `Invalid value for password_auth. It must be "yes", "no".`)
			return
		}
		if pubkeyAuth != "" && !isValidSSHAuthParam(pubkeyAuth) {
			writeJSONError(w, http.StatusBadRequest, `Invalid value for pubkey_auth. It must be "yes" or "no".`)
			return
		}
		if permitRootLogin != "" && !isValidSSHRootLogin(permitRootLogin) {
			writeJSONError(w, http.StatusBadRequest, sshRootLoginError)
			return
		}

		// if chain on purpose, a request with action and config or settings does all of them
		if action != "" {
			sshExecuteActionRun(action)
			auth.AddFlash(w, r, s.Sessions, "SSH service has been "+action+"ed.", "success")
		}

		if newConfig != "" {
			if err := sshUpdateConfigRun(newConfig); err != nil {
				auth.AddFlash(w, r, s.Sessions, "Failed to update SSH configuration: "+err.Error(), "error")
			} else {
				auth.AddFlash(w, r, s.Sessions, "SSH configuration updated and service restarted.", "success")
			}
			http.Redirect(w, r, "/server/ssh#advanced", http.StatusSeeOther)
			return
		}

		if newKey != "" {
			if err := sshAddAuthorizedKeyRun(newKey); err != nil {
				auth.AddFlash(w, r, s.Sessions, "Failed to add SSH key: "+err.Error(), "error")
			} else {
				auth.AddFlash(w, r, s.Sessions, "New SSH key added.", "success")
			}
			http.Redirect(w, r, "/server/ssh#keys", http.StatusSeeOther)
			return
		}

		if keyToRemove != "" {
			if err := sshRemoveAuthorizedKeyRun(keyToRemove); err != nil {
				auth.AddFlash(w, r, s.Sessions, "Failed to remove SSH key: "+err.Error(), "error")
			} else {
				auth.AddFlash(w, r, s.Sessions, "SSH key removed.", "success")
			}
			http.Redirect(w, r, "/server/ssh#keys", http.StatusSeeOther)
			return
		}

		if port != "" || passwordAuth != "" || pubkeyAuth != "" || permitRootLogin != "" {
			if err := sshUpdateSettingsRun(sshSettings{
				Port:            port,
				PasswordAuth:    passwordAuth,
				PubkeyAuth:      pubkeyAuth,
				PermitRootLogin: permitRootLogin,
			}); err != nil {
				auth.AddFlash(w, r, s.Sessions, "Failed to update SSH settings: "+err.Error(), "error")
			} else {
				auth.AddFlash(w, r, s.Sessions, "SSH settings updated.", "success")
			}
			http.Redirect(w, r, "/server/ssh", http.StatusSeeOther)
			return
		}

		http.Redirect(w, r, "/server/ssh", http.StatusSeeOther)
		return
	}

	status := sshStatusRun()
	config, err := sshReadConfig()
	if err != nil {
		config = ""
	}
	keys := sshGetAuthorizedKeys()
	settings := sshDefaultSettings()
	if config != "" {
		settings = sshCurrentSettings(config)
	}

	if r.URL.Query().Get("output") == "json" {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]interface{}{
			"status":            status,
			"config":            config,
			"keys":              keys,
			"port":              settings.Port,
			"password_auth":     settings.PasswordAuth,
			"pubkey_auth":       settings.PubkeyAuth,
			"permit_root_login": settings.PermitRootLogin,
		})
		return
	}

	s.render(w, r, http.StatusOK, config, settings, nil)
}

// render shows the page, extra is what a refused save adds to it
func (s *SSH) render(w http.ResponseWriter, r *http.Request, code int, config string, settings sshSettings, extra map[string]interface{}) {
	onDisk, _ := sshReadConfig()
	data := map[string]interface{}{
		"Status":          sshStatusRun(),
		"Config":          config,
		"ConfigVersion":   sshConfigVersion(onDisk),
		"Keys":            sshGetAuthorizedKeys(),
		"Port":            settings.Port,
		"PasswordAuth":    settings.PasswordAuth,
		"PubkeyAuth":      settings.PubkeyAuth,
		"PermitRootLogin": settings.PermitRootLogin,
		"KeysOn":          sshCurrentSettings(onDisk).PubkeyAuth == "yes",
		"CSRFToken":       csrf.Token(r),
		"Flashes":         auth.PopFlashes(w, r, s.Sessions),
	}
	for k, v := range extra {
		data[k] = v
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	_ = webtemplates.Render(w, "server_ssh.html", mergeChrome(data, r, "SSH"))
}

// ServeSSHFullConfig handles GET/POST /server/ssh/config.
func (s *SSH) ServeSSHFullConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		newConfig := r.PostFormValue("config")
		if newConfig != "" {
			want := sshSettings{Port: r.PostFormValue("port"), PasswordAuth: r.PostFormValue("password_auth"), PubkeyAuth: r.PostFormValue("pubkey_auth"), PermitRootLogin: r.PostFormValue("permit_root_login")}
			// a wrong value in a field is dropped, the file is checked by sshd itself
			if !isValidSSHPort(want.Port) {
				want.Port = ""
			}
			for v, ok := range map[*string]func(string) bool{&want.PasswordAuth: isValidSSHAuthParam, &want.PubkeyAuth: isValidSSHAuthParam, &want.PermitRootLogin: isValidSSHRootLogin} {
				if !ok(*v) {
					*v = ""
				}
			}
			// what was typed stays on the page, only the notice is added
			again := func(code int, extra map[string]interface{}) {
				raw, _ := sshReadConfig()
				shown := sshCurrentSettings(raw)
				for _, d := range sshDirectives {
					if v := *d.field(&want); v != "" {
						*d.field(&shown) = v
					}
				}
				s.render(w, r, code, newConfig, shown, extra)
			}
			if sshConfigChanged(r.PostFormValue("config_version")) {
				again(http.StatusConflict, map[string]interface{}{"Conflict": true})
				return
			}
			if err := sshApply(&newConfig, want); err != nil {
				msg := err.Error()
				refused, ok := err.(errSSHRefused)
				if ok {
					msg = refused.reason.Error()
				}
				again(http.StatusUnprocessableEntity, map[string]interface{}{"ConfigError": msg, "Refused": ok})
				return
			}
			_ = auth.AddFlash(w, r, s.Sessions, "SSH configuration updated and service restarted.", "success")
		}
		http.Redirect(w, r, "/server/ssh#advanced", http.StatusSeeOther)
		return
	}

	config, err := sshReadConfig()
	if err != nil {
		config = ""
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"config": config})
}
