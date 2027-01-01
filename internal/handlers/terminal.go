package handlers

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"github.com/creack/pty"
	"github.com/gorilla/websocket"

	"openadmin/internal/auth"
	"openadmin/internal/podman"
	"openadmin/internal/webtemplates"
)

// Terminal bundles the /terminal and /ws/terminal handlers.
type Terminal struct {
	Sessions *auth.Manager
	MySQL    *sql.DB
}

// idle time with no input or output before the websocket closes, var so tests can shrink it
var terminalCommandTimeout = 300 * time.Second

var TerminalDisableFlagPath = "/root/disable_openadmin_terminal_ui"

// start dir for host and container sessions, var so tests can use a dir a non-root user can cd into
var TerminalPTYCwd = "/root"

// terminalDisableWatch is how often a live session rechecks the disable flag, a var so tests can speed it up
var terminalDisableWatch = 5 * time.Second

// watchTerminalDisabled closes a live session once the disable flag file shows up, the returned func stops the watcher
func watchTerminalDisabled(conn *websocket.Conn) func() {
	done := make(chan struct{})
	exited := make(chan struct{})
	go func() {
		defer close(exited)
		ticker := time.NewTicker(terminalDisableWatch)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				if _, err := os.Stat(TerminalDisableFlagPath); err == nil {
					_ = conn.Close()
					return
				}
			}
		}
	}()
	return func() {
		close(done)
		<-exited
	}
}

// same-origin only, all self-hosted, no framing, Alpine still needs unsafe-inline/eval so it's not a full XSS wall but an injected tag can't load from or connect to another host
const terminalCSP = "default-src 'self'; " +
	"script-src 'self' 'unsafe-inline' 'unsafe-eval'; " +
	"style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data:; " +
	"font-src 'self'; " +
	"connect-src 'self'; " +
	"base-uri 'self'; " +
	"object-src 'none'; " +
	"frame-ancestors 'self'"

func terminalSetCSP(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", terminalCSP)
}

// terminalNameRe guards the username/container path segments before they reach podman exec, so a value like "-flag" can't be read as an option
var terminalNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// terminalDisabled is for the websockets and the password check, the pages use terminalOffPage
func (t *Terminal) terminalDisabled(w http.ResponseWriter, r *http.Request) bool {
	if _, err := os.Stat(TerminalDisableFlagPath); err == nil {
		http.Error(w, "Web Terminal access is disabled.", http.StatusForbidden)
		return true
	}
	return false
}

// terminalOffPage shows why there is no terminal, false when it's on
func (t *Terminal) terminalOffPage(w http.ResponseWriter, r *http.Request) bool {
	if _, err := os.Stat(TerminalDisableFlagPath); err != nil {
		return false
	}
	raw, _ := os.ReadFile(TerminalDisableFlagPath)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	_ = webtemplates.Render(w, "terminal_off.html", mergeChrome(map[string]interface{}{
		"Reason":   terminalOffReason(raw),
		"FlagPath": TerminalDisableFlagPath,
	}, r, "Web Terminal"))
	return true
}

// terminalOffReason is the text in the flag file, whoever turned the terminal off can write there why
func terminalOffReason(raw []byte) string {
	reason := []rune(strings.Join(strings.Fields(strings.ToValidUTF8(string(raw), "")), " "))
	if len(reason) > 300 {
		reason = append(reason[:300], '…')
	}
	return string(reason)
}

// RequireAdmin in main.go already keeps resellers out, admin and user roles are panel staff, not customers, so nothing more to check
func (t *Terminal) ServeHostTerminalPage(w http.ResponseWriter, r *http.Request) {
	if t.terminalOffPage(w, r) {
		return
	}
	terminalSetCSP(w)
	webtemplates.Render(w, "settings_terminal.html", mergeChrome(map[string]interface{}{
		"TerminalType":    "root",
		"TerminalTimeout": int(terminalCommandTimeout.Seconds()),
		"InitialCommand":  terminalInitialCommand(r),
		"AutoRun":         sameOriginNavigation(r),
		"WebSessions":     openWebTerminals("host"),
		"SSHNotice":       newSSHNotice(openSSHPeers(sshSessionsRun())),
	}, r, "Web Terminal"))
}

// same access rule as ServeHostTerminalPage
func (t *Terminal) ServeUserTerminalPage(w http.ResponseWriter, r *http.Request) {
	if t.terminalOffPage(w, r) {
		return
	}
	terminalSetCSP(w)
	webtemplates.Render(w, "settings_terminal.html", mergeChrome(map[string]interface{}{
		"TerminalType":    "users",
		"TerminalTimeout": int(terminalCommandTimeout.Seconds()),
		"InitialCommand":  terminalInitialCommand(r),
		"AutoRun":         sameOriginNavigation(r),
		"Username":        r.PathValue("username"),
		"ContainerName":   r.PathValue("container_name"),
		"WebSessions":     openWebTerminals(r.PathValue("username") + "/" + r.PathValue("container_name")),
	}, r, "Docker Terminal"))
}

// terminalInitialCommand is the ?cmd= the page types into the shell once it's up, one line only
func terminalInitialCommand(r *http.Request) string {
	cmd := strings.Map(func(c rune) rune {
		if c < 0x20 || c == 0x7f {
			return -1
		}
		return c
	}, r.URL.Query().Get("cmd"))
	if len(cmd) > 2000 {
		return ""
	}
	return strings.TrimSpace(cmd)
}

// sameOriginNavigation tells if the admin got here by a link inside OpenAdmin, a ?cmd= from anywhere else is only typed, not run
func sameOriginNavigation(r *http.Request) bool {
	// a ?cmd= carried across the login redirect must never auto-run: the admin just logged in, they didn't necessarily mean to run it
	if ref, err := url.Parse(r.Referer()); err == nil && ref.Host == r.Host && strings.HasPrefix(ref.Path, "/login") {
		return false
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" {
		return site == "same-origin"
	}
	ref, err := url.Parse(r.Referer())
	return err == nil && ref.Host != "" && ref.Host == r.Host
}

var terminalUpgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	// CheckOrigin stays gorilla's default, Origin must match Host, SameSite=Lax doesn't cover another port or a sibling subdomain, no Origin (non-browser) is allowed
}

type terminalInitMessage struct {
	Type  string `json:"type"`
	Shell string `json:"shell"`
	Rows  int    `json:"rows"`
	Cols  int    `json:"cols"`
}

func terminalNormalizeShell(shell string) string {
	if shell == "bash" || shell == "sh" {
		return shell
	}
	return "sh"
}

// terminalReadInit waits up to 10s for the init JSON {"type":"init","shell":"bash","rows":24,"cols":80}
func terminalReadInit(conn *websocket.Conn) (terminalInitMessage, bool) {
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	_, data, err := conn.ReadMessage()
	if err != nil {
		return terminalInitMessage{}, false
	}
	var init terminalInitMessage
	if json.Unmarshal(data, &init) != nil {
		return terminalInitMessage{}, false
	}
	init.Shell = terminalNormalizeShell(init.Shell)
	if init.Rows <= 0 {
		init.Rows = 24
	}
	if init.Cols <= 0 {
		init.Cols = 80
	}
	return init, true
}

// runPTYSession runs argv on a PTY, PTY output goes out as text frames, incoming resize JSON or keystrokes go in
func runPTYSession(conn *websocket.Conn, argv []string, rows, cols int, extraEnv []string, cwd string) {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = cwd
	cmd.Env = append(append(os.Environ(), "TERM=xterm-256color", "COLORTERM=truecolor"), extraEnv...)

	ptmx, err := pty.Start(cmd)
	if err != nil {
		return
	}
	_ = pty.Setsize(ptmx, &pty.Winsize{Rows: uint16(rows), Cols: uint16(cols)})

	// cap a single inbound frame so one giant message can't balloon memory
	conn.SetReadLimit(1 << 20)

	// any activity extends the idle deadline, output too, so a long command that keeps printing isn't killed
	bump := func() { _ = conn.SetReadDeadline(time.Now().Add(terminalCommandTimeout)) }
	bump()

	readerDone := make(chan struct{})
	go func() {
		defer close(readerDone)
		buf := make([]byte, 4096)
		for {
			n, err := ptmx.Read(buf)
			if n > 0 {
				bump()
				// bad UTF-8 becomes the replacement char instead of being dropped
				text := strings.ToValidUTF8(string(buf[:n]), "�")
				if conn.WriteMessage(websocket.TextMessage, []byte(text)) != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()

	// close the websocket as soon as the shell exits, otherwise the session and its "already open" banner stay until the idle timeout
	go func() {
		<-readerDone
		_ = conn.WriteMessage(websocket.CloseMessage,
			websocket.FormatCloseMessage(websocket.CloseNormalClosure, "session ended"))
		_ = conn.Close()
	}()

	for {
		messageType, data, err := conn.ReadMessage()
		if err != nil {
			break
		}
		bump()

		if messageType == websocket.TextMessage && len(data) > 0 && data[0] == '{' {
			var msg terminalInitMessage
			if json.Unmarshal(data, &msg) == nil && msg.Type == "resize" {
				_ = pty.Setsize(ptmx, &pty.Winsize{Rows: uint16(msg.Rows), Cols: uint16(msg.Cols)})
				continue
			}
		}

		if _, werr := ptmx.Write(data); werr != nil {
			break
		}
	}

	ptmx.Close()
	_ = cmd.Process.Kill()
	_ = cmd.Wait()
	<-readerDone
}

// swapped in handler tests so no PTY or shell is needed
var terminalRunPTYSessionRun = runPTYSession

// access rule is the same as ServeHostTerminalPage
func (t *Terminal) ServeHostTerminalWS(w http.ResponseWriter, r *http.Request) {
	if t.terminalDisabled(w, r) {
		return
	}
	if !t.terminalGrantOK(w, r) {
		return
	}

	conn, err := terminalUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	defer trackWebTerminal(r, "host", func() { _ = conn.Close() })()
	defer watchTerminalDisabled(conn)()

	init, ok := terminalReadInit(conn)
	if !ok {
		return
	}

	terminalRunPTYSessionRun(conn, []string{init.Shell}, init.Rows, init.Cols,
		[]string{"OPENPANEL_HIDE_WELCOME=true", actorEnv + "=" + strings.Replace(requestActor(r), "openadmin|", "webterminal|", 1)}, TerminalPTYCwd)
}

// access rule is the same as ServeHostTerminalPage
func (t *Terminal) ServeUserTerminalWS(w http.ResponseWriter, r *http.Request) {
	if t.terminalDisabled(w, r) {
		return
	}
	username := r.PathValue("username")
	containerName := r.PathValue("container_name")
	if !terminalNameRe.MatchString(username) || !terminalNameRe.MatchString(containerName) {
		http.Error(w, "Invalid username or container name.", http.StatusBadRequest)
		return
	}

	// resolve the user's podman context first, a lookup miss has to fail here, not fall through to root's own local podman on an empty context
	podmanContext, err := queryContextByUsername(t.MySQL, username)
	if err != nil {
		http.Error(w, "Unknown user.", http.StatusNotFound)
		return
	}
	if !t.terminalGrantOK(w, r) {
		return
	}

	conn, err := terminalUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	defer trackWebTerminal(r, username+"/"+containerName, func() { _ = conn.Close() })()
	defer watchTerminalDisabled(conn)()

	init, ok := terminalReadInit(conn)
	if !ok {
		return
	}

	argv := podman.Argv(podmanContext, "exec", "-it", "-e", "TERM=xterm-256color", containerName, init.Shell)
	extraEnv, _ := podman.Env(podmanContext, nil)

	terminalRunPTYSessionRun(conn, argv, init.Rows, init.Cols, extraEnv, TerminalPTYCwd)
}
