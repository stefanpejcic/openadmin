package handlers

import (
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"openadmin/internal/activity"
	"openadmin/internal/admindb"
	"openadmin/internal/auth"
)

func newTerminalTestServer(t *testing.T, term *Terminal, role string) (*httptest.Server, *http.Client) {
	t.Helper()
	dir := t.TempDir()
	origPath := admindb.Path
	admindb.Path = filepath.Join(dir, "users.db")
	t.Cleanup(func() { admindb.Path = origPath })

	origActivityDir := activity.Dir
	activity.Dir = filepath.Join(dir, "activity")
	t.Cleanup(func() { activity.Dir = origActivityDir })

	origFlag := TerminalDisableFlagPath
	TerminalDisableFlagPath = filepath.Join(dir, "disable_openadmin_terminal_ui")
	t.Cleanup(func() { TerminalDisableFlagPath = origFlag })

	origCwd := TerminalPTYCwd
	TerminalPTYCwd = dir
	t.Cleanup(func() { TerminalPTYCwd = origCwd })
	// runs before the restores above: live handlers still read those vars while they wind down
	t.Cleanup(webTerminalActive.Wait)

	db, err := admindb.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	hash, _ := auth.GeneratePasswordHash("pw")
	db.CreateUser("caller", hash, role)
	caller, err := db.UserByUsername("caller")
	if err != nil {
		t.Fatal(err)
	}

	sessions := auth.NewManager("test-secret", false)
	term.Sessions = sessions
	authOpts := auth.Options{}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /terminal", auth.RequireAdmin(sessions, authOpts, term.ServeHostTerminalPage))
	mux.HandleFunc("GET /terminal/{username}/{container_name}", auth.RequireAdmin(sessions, authOpts, term.ServeUserTerminalPage))
	mux.HandleFunc("GET /ws/terminal", auth.RequireAdmin(sessions, authOpts, term.ServeHostTerminalWS))
	mux.HandleFunc("GET /ws/terminal/{username}/{container_name}", auth.RequireAdmin(sessions, authOpts, term.ServeUserTerminalWS))
	mux.HandleFunc("POST /terminal/authorize", auth.RequireAdmin(sessions, authOpts, term.ServeTerminalAuthorize))
	mux.HandleFunc("GET /test-mint", auth.RequireAdmin(sessions, authOpts, func(w http.ResponseWriter, r *http.Request) {
		tok, _ := mintTerminalGrant(auth.CurrentUser(r).ID)
		_, _ = w.Write([]byte(tok))
	}))
	mux.HandleFunc("/login-as", func(w http.ResponseWriter, r *http.Request) {
		auth.LoginUser(w, r, sessions, caller, "203.0.113.1")
	})

	handler := auth.WithUserLoader(sessions, db)(mux)
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar}
	if _, err := client.Get(srv.URL + "/login-as"); err != nil {
		t.Fatal(err)
	}
	return srv, client
}

func TestTerminalNormalizeShell(t *testing.T) {
	cases := map[string]string{"bash": "bash", "sh": "sh", "zsh": "sh", "": "sh", "; rm -rf /": "sh"}
	for in, want := range cases {
		if got := terminalNormalizeShell(in); got != want {
			t.Errorf("terminalNormalizeShell(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestServeHostTerminalPageAllowsNonResellerRoles(t *testing.T) {
	// the user role is staff, not a customer, so it gets the terminal too, keeping resellers out is RequireAdmin's job
	for _, role := range []string{"admin", "user"} {
		term := &Terminal{}
		srv, client := newTerminalTestServer(t, term, role)

		resp, err := client.Get(srv.URL + "/terminal")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("role %q: expected 200, got %d: %s", role, resp.StatusCode, truncate(string(body)))
		}
		// Server is the breadcrumb group for /terminal, it once fell back to a bare Web Terminal crumb
		for _, want := range []string{"Web Terminal", "id=\"terminal\"", "</html>", ">Server<"} {
			if !strings.Contains(string(body), want) {
				t.Fatalf("role %q: expected body to contain %q, got %s", role, want, truncate(string(body)))
			}
		}
	}
}

func TestTerminalPageSelfHostsAssetsAndSetsCSP(t *testing.T) {
	term := &Terminal{}
	srv, client := newTerminalTestServer(t, term, "admin")

	resp, err := client.Get(srv.URL + "/terminal")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	csp := resp.Header.Get("Content-Security-Policy")
	for _, want := range []string{"default-src 'self'", "connect-src 'self'", "frame-ancestors 'self'", "object-src 'none'"} {
		if !strings.Contains(csp, want) {
			t.Fatalf("CSP header missing %q, got %q", want, csp)
		}
	}

	page := string(body)
	if strings.Contains(page, "cdn.jsdelivr.net") || strings.Contains(page, "cdnjs.cloudflare.com") {
		t.Fatalf("terminal page still references a CDN, it should load everything from /static")
	}
	for _, want := range []string{"/static/vendor/xterm/xterm.js", "/static/vendor/xterm/xterm.css", "/static/vendor/xterm/addon-fit.min.js"} {
		if !strings.Contains(page, want) {
			t.Fatalf("terminal page should load %q, got %s", want, truncate(page))
		}
	}
}

func TestServeHostTerminalPageBlocksReseller(t *testing.T) {
	term := &Terminal{}
	srv, client := newTerminalTestServer(t, term, "reseller")

	resp, err := client.Get(srv.URL + "/terminal")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for a reseller account, got %d", resp.StatusCode)
	}
}

func TestServeHostTerminalPageDisabledFlag(t *testing.T) {
	term := &Terminal{}
	srv, client := newTerminalTestServer(t, term, "admin")
	writeDisableFlag(t)

	resp, err := client.Get(srv.URL + "/terminal")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 when the disable flag is present, got %d", resp.StatusCode)
	}
}

func writeDisableFlag(t *testing.T) {
	t.Helper()
	if err := os.WriteFile(TerminalDisableFlagPath, []byte(""), 0644); err != nil {
		t.Fatal(err)
	}
}

func TestServeUserTerminalPageAllowsNonResellerRoles(t *testing.T) {
	for _, role := range []string{"admin", "user"} {
		term := &Terminal{}
		srv, client := newTerminalTestServer(t, term, role)

		resp, err := client.Get(srv.URL + "/terminal/bob/bobs_container")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("role %q: expected 200, got %d", role, resp.StatusCode)
		}
		for _, want := range []string{"bobs_container", "Docker Terminal", "</html>"} {
			if !strings.Contains(string(body), want) {
				t.Fatalf("role %q: expected body to contain %q, got %s", role, want, truncate(string(body)))
			}
		}
	}
}

func TestServeUserTerminalPageBlocksReseller(t *testing.T) {
	term := &Terminal{}
	srv, client := newTerminalTestServer(t, term, "reseller")

	resp, err := client.Get(srv.URL + "/terminal/bob/bobs_container")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for a reseller account, got %d", resp.StatusCode)
	}
}

func TestWSTerminalBlocksReseller(t *testing.T) {
	term := &Terminal{}
	srv, client := newTerminalTestServer(t, term, "reseller")

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/terminal"
	dialer := websocket.Dialer{Jar: client.Jar}
	_, resp, err := dialer.Dial(wsURL, nil)
	if err == nil {
		t.Fatal("expected the websocket handshake to be rejected for a reseller account")
	}
	if resp != nil && resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403, got %d", resp.StatusCode)
	}
}

func TestWSHostTerminalRealPTYSession(t *testing.T) {
	term := &Terminal{}
	srv, client := newTerminalTestServer(t, term, "admin")

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/terminal" + termTokenQS(t, srv, client)
	dialer := websocket.Dialer{Jar: client.Jar}
	conn, resp, err := dialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial failed: %v (status %v)", err, resp)
	}
	defer conn.Close()

	init := terminalInitMessage{Type: "init", Shell: "sh", Rows: 24, Cols: 80}
	initBytes, _ := json.Marshal(init)
	if err := conn.WriteMessage(websocket.TextMessage, initBytes); err != nil {
		t.Fatal(err)
	}

	if err := conn.WriteMessage(websocket.TextMessage, []byte("echo hello_from_pty\n")); err != nil {
		t.Fatal(err)
	}

	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var collected strings.Builder
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, data, err := conn.ReadMessage()
		if err != nil {
			break
		}
		collected.Write(data)
		if strings.Contains(collected.String(), "hello_from_pty") {
			break
		}
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	}

	if !strings.Contains(collected.String(), "hello_from_pty") {
		t.Fatalf("expected the shell's echoed output over the real PTY session, got: %q", collected.String())
	}
}

func TestWSTerminalResizeMessageDoesNotReachShell(t *testing.T) {
	term := &Terminal{}
	srv, client := newTerminalTestServer(t, term, "admin")

	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/terminal" + termTokenQS(t, srv, client)
	dialer := websocket.Dialer{Jar: client.Jar}
	conn, _, err := dialer.Dial(wsURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	init := terminalInitMessage{Type: "init", Shell: "sh", Rows: 24, Cols: 80}
	initBytes, _ := json.Marshal(init)
	conn.WriteMessage(websocket.TextMessage, initBytes)

	resize := terminalInitMessage{Type: "resize", Rows: 40, Cols: 100}
	resizeBytes, _ := json.Marshal(resize)
	conn.WriteMessage(websocket.TextMessage, resizeBytes)

	conn.WriteMessage(websocket.TextMessage, []byte("echo after_resize\n"))

	var collected strings.Builder
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, data, err := conn.ReadMessage()
		if err != nil {
			break
		}
		collected.Write(data)
		if strings.Contains(collected.String(), "after_resize") {
			break
		}
	}

	output := collected.String()
	if !strings.Contains(output, "after_resize") {
		t.Fatalf("expected the shell to still process input after a resize message, got: %q", output)
	}
	// the resize JSON must not reach the pty as keystrokes and get echoed
	if strings.Contains(output, `"type":"resize"`) {
		t.Fatalf("expected the resize control message NOT to be forwarded into the pty, got: %q", output)
	}
}

// dialHostTerminal opens an authenticated /ws/terminal websocket and sends the init message
func dialHostTerminal(t *testing.T, srv *httptest.Server, client *http.Client, shell string) *websocket.Conn {
	t.Helper()
	wsURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/ws/terminal" + termTokenQS(t, srv, client)
	conn, resp, err := (&websocket.Dialer{Jar: client.Jar}).Dial(wsURL, nil)
	if err != nil {
		t.Fatalf("dial failed: %v (status %v)", err, resp)
	}
	initBytes, _ := json.Marshal(terminalInitMessage{Type: "init", Shell: shell, Rows: 24, Cols: 200})
	if err := conn.WriteMessage(websocket.TextMessage, initBytes); err != nil {
		t.Fatal(err)
	}
	return conn
}

// termExpectClosedSoon reads until the server closes the socket, failing if that doesn't happen before our own deadline (which would mean it was never torn down)
func termExpectClosedSoon(t *testing.T, conn *websocket.Conn, within time.Duration) {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(within + 2*time.Second))
	start := time.Now()
	var err error
	for {
		if _, _, err = conn.ReadMessage(); err != nil {
			break
		}
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("session was not torn down, read timed out after %s instead of being closed", time.Since(start).Round(time.Millisecond))
	}
	if time.Since(start) > within {
		t.Fatalf("session closed but took %s, longer than expected %s", time.Since(start).Round(time.Millisecond), within)
	}
}

func TestCloseWebTerminalsForAdmin(t *testing.T) {
	origDir := activity.Dir
	activity.Dir = t.TempDir()
	t.Cleanup(func() { activity.Dir = origDir })

	mk := func(username string, closed *bool) func() {
		r := httptest.NewRequest("GET", "/ws/terminal", nil)
		r.RemoteAddr = "203.0.113.4:5555"
		r = auth.WithCurrentUser(r, &admindb.User{Username: username})
		return trackWebTerminal(r, "host", func() { *closed = true })
	}
	var aliceClosed, bobClosed bool
	removeAlice := mk("alice", &aliceClosed)
	removeBob := mk("bob", &bobClosed)
	t.Cleanup(removeAlice)
	t.Cleanup(removeBob)

	if n := closeWebTerminalsForAdmin("alice"); n != 1 {
		t.Fatalf("closeWebTerminalsForAdmin(alice) closed %d sessions, want 1", n)
	}
	if !aliceClosed {
		t.Fatal("alice's session should have been closed")
	}
	if bobClosed {
		t.Fatal("bob's session must not have been closed")
	}
}

// logout/delete/suspend call closeWebTerminalsForAdmin, which must drop a live session
func TestWebTerminalTornDownForAdmin(t *testing.T) {
	term := &Terminal{}
	srv, client := newTerminalTestServer(t, term, "admin")
	conn := dialHostTerminal(t, srv, client, "sh")
	defer conn.Close()

	// let the session register before we tear it down
	time.Sleep(200 * time.Millisecond)
	if n := closeWebTerminalsForAdmin("caller"); n != 1 {
		t.Fatalf("expected to close 1 session for caller, closed %d", n)
	}
	termExpectClosedSoon(t, conn, 3*time.Second)
}

// a session must drop when the disable flag appears while it's live
func TestWebTerminalTornDownOnDisableFlag(t *testing.T) {
	origWatch := terminalDisableWatch
	terminalDisableWatch = 150 * time.Millisecond
	t.Cleanup(func() { terminalDisableWatch = origWatch })

	term := &Terminal{}
	srv, client := newTerminalTestServer(t, term, "admin")
	conn := dialHostTerminal(t, srv, client, "sh")
	defer conn.Close()

	if err := os.WriteFile(TerminalDisableFlagPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	termExpectClosedSoon(t, conn, 3*time.Second)
}

// opening and closing a terminal must land in the admin's activity log
func TestWebTerminalSessionLogged(t *testing.T) {
	term := &Terminal{}
	srv, client := newTerminalTestServer(t, term, "admin")
	conn := dialHostTerminal(t, srv, client, "sh")
	// read a little so the session is really up, then close from the client side
	conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	conn.ReadMessage()
	conn.Close()

	logPath := activity.Path("caller")
	deadline := time.Now().Add(4 * time.Second)
	var data []byte
	for time.Now().Before(deadline) {
		data, _ = os.ReadFile(logPath)
		if strings.Contains(string(data), "Opened the root web terminal") && strings.Contains(string(data), "Closed the root web terminal") {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("activity log missing the open/close entries, got: %q", string(data))
}

// readUntil reads frames until want shows up or the per-read deadline passes, returning everything read
func readUntil(t *testing.T, conn *websocket.Conn, want string, perRead time.Duration) (string, error) {
	t.Helper()
	var out strings.Builder
	for {
		conn.SetReadDeadline(time.Now().Add(perRead))
		_, data, err := conn.ReadMessage()
		if err != nil {
			return out.String(), err
		}
		out.Write(data)
		if strings.Contains(out.String(), want) {
			return out.String(), nil
		}
	}
}

// a command that keeps printing must not be killed just because the admin isn't typing, the idle deadline has to count output too
func TestRunPTYSessionOutputKeepsSessionAlive(t *testing.T) {
	orig := terminalCommandTimeout
	terminalCommandTimeout = 2 * time.Second
	t.Cleanup(func() { terminalCommandTimeout = orig })

	term := &Terminal{}
	srv, client := newTerminalTestServer(t, term, "admin")
	conn := dialHostTerminal(t, srv, client, "sh")
	defer conn.Close()

	// prints for ~6s, well past the 2s idle window, with no keystrokes in between
	conn.WriteMessage(websocket.TextMessage, []byte("i=0; while [ $i -lt 6 ]; do i=$((i+1)); echo tick_$i; sleep 1; done; echo done_$((21*2))\n"))

	out, err := readUntil(t, conn, "done_42", 15*time.Second)
	if !strings.Contains(out, "done_42") {
		t.Fatalf("session was killed mid-command (idle timeout ignored output), err=%v, got: %q", err, out)
	}
}

// when the shell exits the server has to close the socket promptly, not leave it lingering until the idle timeout or the next keystroke
func TestRunPTYSessionClosesWebsocketOnShellExit(t *testing.T) {
	orig := terminalCommandTimeout
	terminalCommandTimeout = 30 * time.Second // keep idle timeout out of the way so the close is attributable to the exit
	t.Cleanup(func() { terminalCommandTimeout = orig })

	term := &Terminal{}
	srv, client := newTerminalTestServer(t, term, "admin")
	conn := dialHostTerminal(t, srv, client, "sh")
	defer conn.Close()

	conn.WriteMessage(websocket.TextMessage, []byte("exit\n"))

	conn.SetReadDeadline(time.Now().Add(8 * time.Second))
	var err error
	for {
		if _, _, err = conn.ReadMessage(); err != nil {
			break
		}
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("server did not close the websocket after the shell exited, read timed out instead: %v", err)
	}
}

// going quiet (no input, no output) must still close the session after the idle window, the output-based deadline reset must not keep an idle session alive forever
func TestRunPTYSessionIdleTimeoutStillCloses(t *testing.T) {
	orig := terminalCommandTimeout
	terminalCommandTimeout = 1 * time.Second
	t.Cleanup(func() { terminalCommandTimeout = orig })

	term := &Terminal{}
	srv, client := newTerminalTestServer(t, term, "admin")
	conn := dialHostTerminal(t, srv, client, "sh")
	defer conn.Close()

	// one command so there's recent activity, then go quiet
	conn.WriteMessage(websocket.TextMessage, []byte("echo primed_$((20+1))\n"))
	if _, err := readUntil(t, conn, "primed_21", 5*time.Second); err != nil {
		t.Fatalf("never saw the primer output: %v", err)
	}

	conn.SetReadDeadline(time.Now().Add(8 * time.Second))
	start := time.Now()
	for {
		if _, _, err := conn.ReadMessage(); err != nil {
			break
		}
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("idle session was not closed promptly, still open after %s", elapsed.Round(time.Millisecond))
	}
}

// termTokenQS mints a terminal grant for the logged-in admin and returns it as a ?token= query string
func termTokenQS(t *testing.T, srv *httptest.Server, client *http.Client) string {
	t.Helper()
	resp, err := client.Get(srv.URL + "/test-mint")
	if err != nil {
		t.Fatalf("mint token: %v", err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if len(b) == 0 {
		t.Fatalf("mint token: empty (status %d)", resp.StatusCode)
	}
	return "?token=" + string(b)
}

func TestTerminalOffPage(t *testing.T) {
	srv, client := newTerminalTestServer(t, &Terminal{}, "admin")
	get := func(path string) string {
		t.Helper()
		resp, err := client.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(body), "</html>") {
			t.Fatalf("%s: expected the page with 403, got %d", path, resp.StatusCode)
		}
		return string(body)
	}
	writeDisableFlag(t)
	if body := get("/terminal"); !strings.Contains(body, "rm "+TerminalDisableFlagPath) {
		t.Error("the page doesn't say how to turn the terminal on")
	}
	if err := os.WriteFile(TerminalDisableFlagPath, []byte("Off <b>today</b>\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if body := get("/terminal/bob/bobs_container"); !strings.Contains(body, "Off &lt;b&gt;today&lt;/b&gt;") {
		t.Error("the reason from the file is missing")
	}
}
