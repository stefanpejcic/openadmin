package handlers

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/podman"
)

const rspamdGUIPrefix = "/emails/rspamd/gui"

var (
	// the mail server publishes Rspamd's web interface on localhost only
	rspamdAddr = "http://127.0.0.1:11334"
	// copied into the container on every start, so the password survives updates of the mail server
	rspamdControllerFile = "/usr/local/mail/openmail/docker-data/dms/config/rspamd/override.d/worker-controller.inc"

	rspamdPasswordMu sync.Mutex
	rspamdPasswordRe = regexp.MustCompile(`(?m)^[ \t]*(enable_password|password)[ \t]*=[ \t]*"([^"]*)"`)
	rspamdClient     = &http.Client{Timeout: 2 * time.Second}
)

// rspamdApplyPasswordRun loads the password into a mail server that is already running
var rspamdApplyPasswordRun = func() error {
	cmd, err := podman.Command("default", "exec", emailsMailserverContainerName, "sh", "-c",
		"cp /tmp/docker-mailserver/rspamd/override.d/worker-controller.inc /etc/rspamd/override.d/ && supervisorctl restart rspamd")
	if err != nil {
		return err
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func rspamdEnabled(env map[string]string) bool {
	return strings.Trim(env["ENABLE_RSPAMD"], `"' `) == "1"
}

func rspamdAlive() bool {
	resp, err := rspamdClient.Get(rspamdAddr + "/ping")
	if err != nil {
		return false
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64))
	return strings.TrimSpace(string(body)) == "pong"
}

// readRspamdPassword returns the password OpenAdmin can log in with, set is also true for one saved as a hash, Rspamd's own form asks for that one
func readRspamdPassword() (password string, set bool, err error) {
	raw, err := os.ReadFile(rspamdControllerFile)
	if os.IsNotExist(err) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	for _, m := range rspamdPasswordRe.FindAllStringSubmatch(string(raw), -1) {
		set = true
		if strings.HasPrefix(m[2], "$") {
			// a hashed enable_password still limits what the plain one can do, so let the form ask
			if m[1] == "enable_password" {
				return "", true, nil
			}
			continue
		}
		if password == "" || m[1] == "enable_password" {
			password = m[2]
		}
	}
	return password, set, nil
}

// ensureRspamdPassword makes a password if there is none, without it nobody can log in to the web interface
func ensureRspamdPassword() (created bool, err error) {
	rspamdPasswordMu.Lock()
	defer rspamdPasswordMu.Unlock()
	if _, set, err := readRspamdPassword(); err != nil || set {
		return false, err
	}
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return false, err
	}
	if err := os.MkdirAll(filepath.Dir(rspamdControllerFile), 0o755); err != nil {
		return false, err
	}
	f, err := os.OpenFile(rspamdControllerFile, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return false, err
	}
	_, err = f.WriteString("\n# OpenAdmin logs in to the Rspamd web interface with it\npassword = \"" + hex.EncodeToString(b) + "\";\n")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err == nil, err
}

// setRspamd switches the spam filter. Rspamd checks SPF and DMARC and scans with ClamAV itself, so the services that do the
// same go off with it and come back when it's turned off. OpenDKIM stays, it signs the outgoing mail.
func setRspamd(on bool) error {
	if on {
		if _, err := ensureRspamdPassword(); err != nil {
			return err
		}
		return updateEnvVariables(map[string]string{
			"ENABLE_RSPAMD": "1", "RSPAMD_LEARN": "1",
			"ENABLE_AMAVIS": "0", "ENABLE_SPAMASSASSIN": "0", "ENABLE_OPENDMARC": "0", "ENABLE_POLICYD_SPF": "0",
		})
	}
	return updateEnvVariables(map[string]string{
		"ENABLE_RSPAMD": "0", "RSPAMD_LEARN": "0",
		"ENABLE_AMAVIS": "1", "ENABLE_OPENDMARC": "1", "ENABLE_POLICYD_SPF": "1",
	})
}

// rspamdRestartTime is how long a restart of the mail server can take, stopping it alone takes up to a minute
const rspamdRestartTime = 3 * time.Minute

var rspamdContainerEnvRun = func() (string, error) {
	cmd, err := podman.Command("default", "inspect", emailsMailserverContainerName, "--format", "{{range .Config.Env}}{{println .}}{{end}}")
	if err != nil {
		return "", err
	}
	out, err := cmd.Output()
	return string(out), err
}

// rspamdNotApplied is whether the mail server runs without the change that turned Rspamd on. A container keeps the settings it
// was made with, so after an interrupted restart Rspamd would never start.
func rspamdNotApplied() bool {
	st, err := os.Stat(EmailsMailserverEnvFile)
	if err != nil || time.Since(st.ModTime()) < rspamdRestartTime {
		return false
	}
	out, err := rspamdContainerEnvRun()
	return err == nil && strings.Contains(out, "ENABLE_RSPAMD=") && !strings.Contains(out, "ENABLE_RSPAMD=1")
}

// rspamdState is not_installed, unknown, stopped, off, no_accounts, not_applied, starting or on
func rspamdState() string {
	if s := checkMailserverStatus(); s != "running" && s != "stopped" {
		return s
	}
	env, err := parseEnvFile()
	switch {
	case err != nil:
		return "unknown"
	case !rspamdEnabled(env):
		return "off"
	case rspamdAlive():
		return "on"
	case checkMailserverStatus() == "stopped":
		return "stopped"
	case emailAccountsCount() == 0:
		// the mail server waits for the first mailbox before it starts anything
		return "no_accounts"
	case rspamdNotApplied():
		return "not_applied"
	}
	return "starting"
}

// ServeRspamd handles GET/POST /emails/rspamd.
func (e *Emails) ServeRspamd(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		action := r.PostFormValue("action")
		if action != "enable" && action != "disable" {
			http.Error(w, "Invalid action", http.StatusBadRequest)
			return
		}
		if err := setRspamd(action == "enable"); err != nil {
			_ = auth.AddFlash(w, r, e.Sessions, "Could not change Rspamd: "+err.Error(), "error")
		} else {
			emailsRestartMailserverRun()
			resetMailserverStatus()
			if action == "disable" {
				_ = auth.AddFlash(w, r, e.Sessions, "Rspamd is off. The mail server restarts in the background to apply it.", "success")
			}
		}
		http.Redirect(w, r, "/emails/rspamd", http.StatusSeeOther)
		return
	}

	state := rspamdState()
	if state == "on" && loadRspamdPassword() {
		state = "starting"
	}
	renderGzip(w, r, "emails_rspamd.html", mergeChrome(map[string]interface{}{
		"State":     state,
		"CSRFToken": csrf.Token(r),
		"Flashes":   auth.PopFlashes(w, r, e.Sessions),
	}, r, "Rspamd"))
}

// ServeRspamdStatus handles GET /emails/rspamd/status, the page asks it while Rspamd starts.
func (e *Emails) ServeRspamdStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]string{"state": rspamdState()})
}

// goes into the head of the interface: a small logo while it loads instead of one over the whole page, OpenAdmin's font and
// background, and no buttons for the login and the theme, OpenAdmin takes care of those
const rspamdGUIHead = `<script>document.documentElement.setAttribute('data-bs-theme', localStorage.getItem('theme') === 'dark' ? 'dark' : 'light')</script>
<style>
body{font-family:var(--op-font)}
:root{--op-font:Geist,ui-sans-serif,system-ui,sans-serif}
html[data-bs-theme=dark],html[data-bs-theme=dark] body{--bs-body-bg:#000;background:#000}
#preloader{position:fixed;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:1rem;padding-bottom:20vh}
#preloader.d-none{display:none!important}
#preloader>.row{position:static!important;width:auto!important;height:auto!important;order:1}
#preloader>.row img{height:96px!important}
#loading{position:static!important;order:2;margin:0!important;animation:none;color:#6b7280!important;font-size:.875rem}
#loading strong{font-weight:400;margin-left:.5rem!important}
#loading .spinner-border{width:1rem;height:1rem;border-width:.15em}
#disconnect,#theme-toggle{display:none!important}
.navbar-brand>img{height:36px}
</style>
`

// the interface sends its own headers and no CSRF token, so main.go leaves it out of the CSRF check and this decides instead
var rspamdOrigin = http.NewCrossOriginProtection()

// loadRspamdPassword makes the password if it's missing and loads it, true when Rspamd restarts because of that
func loadRspamdPassword() bool {
	created, err := ensureRspamdPassword()
	if err == nil && created {
		err = rspamdApplyPasswordRun()
	}
	if err != nil {
		log.Printf("rspamd password: %v", err)
	}
	return created
}

// RspamdOn is whether this server has Rspamd running, the cluster asks it. The master shows its interface without anyone opening
// the page here first, so the password is made here too.
func RspamdOn() bool { return rspamdState() == "on" && !loadRspamdPassword() }

// rspamdCluster is what the interface gets as its list of servers, nil when there is only this one
func rspamdCluster() map[string]map[string]string {
	if ClusterManager == nil || !ClusterManager.IsMaster() {
		return nil
	}
	others := ClusterManager.RspamdServers()
	if len(others) == 0 {
		return nil
	}
	self := ClusterManager.Hostname
	if self == "" {
		self = "This server"
	}
	out := map[string]map[string]string{self: {"host": self, "url": rspamdGUIPrefix + "/"}}
	for _, s := range others {
		name := s.Name
		if _, taken := out[name]; taken {
			name += " (2)"
		}
		out[name] = map[string]string{"host": s.Name, "url": s.Path}
	}
	return out
}

// ServeRspamdGUI handles GET/POST /emails/rspamd/gui/, a proxy to the web interface that logs in for the admin.
func (e *Emails) ServeRspamdGUI(w http.ResponseWriter, r *http.Request) {
	// some GET requests change things too, like clearing the history
	site := r.Header.Get("Sec-Fetch-Site")
	if err := rspamdOrigin.Check(r); err != nil || (site != "" && site != "same-origin" && site != "none") {
		http.Error(w, "Cross-site request refused", http.StatusForbidden)
		return
	}
	if r.URL.Path == rspamdGUIPrefix+"/neighbours" {
		if servers := rspamdCluster(); servers != nil {
			writeJSON(w, servers)
			return
		}
	}
	password, _, err := readRspamdPassword()
	if err != nil {
		log.Printf("rspamd password: %v", err)
	}
	target, err := url.Parse(rspamdAddr)
	if err != nil {
		http.Error(w, "Bad gateway", http.StatusBadGateway)
		return
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Path = strings.TrimPrefix(pr.In.URL.Path, rspamdGUIPrefix)
			pr.Out.URL.RawPath = ""
			pr.SetURL(target)
			// the admin session is not Rspamd's business, and the File ones make it read files on the server
			for _, h := range []string{"Cookie", "Authorization", "Accept-Encoding", "File", "Path", "Shm", "Shm-Offset", "Shm-Length"} {
				pr.Out.Header.Del(h)
			}
			if password != "" {
				pr.Out.Header.Set("Password", password)
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Set-Cookie")
			resp.Header.Set("Content-Security-Policy", terminalCSP)
			if !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
				return nil
			}
			page, err := io.ReadAll(resp.Body)
			if err != nil {
				return err
			}
			_ = resp.Body.Close()
			head := rspamdGUIHead
			if rspamdCluster() == nil {
				head += "<style>#selSrv{display:none!important}</style>\n"
			}
			page = bytes.Replace(page, []byte("</head>"), []byte(head+"</head>"), 1)
			resp.Body = io.NopCloser(bytes.NewReader(page))
			resp.ContentLength = int64(len(page))
			resp.Header.Set("Content-Length", strconv.Itoa(len(page)))
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("rspamd gui: %v", err)
			http.Error(w, "Rspamd is not running", http.StatusBadGateway)
		},
	}
	proxy.ServeHTTP(w, r)
}
