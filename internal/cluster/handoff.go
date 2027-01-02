package cluster

import (
	"encoding/base64"
	"encoding/json"
	"html"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"openadmin/internal/admindb"
	"openadmin/internal/auth"
	"openadmin/internal/server"
)

const (
	openVersion = "2.2.1"
	// the browser may stop at a certificate warning on the way, the login works once anyway
	handoffTTL = 5 * time.Minute
	// admins sent here by the master have accounts named like this
	clusterUserPrefix = "cluster_"
)

// openNode sends the browser to another server's own address with a login that works once, its pages never run on the master
func (m *Manager) openNode(w http.ResponseWriter, r *http.Request, n Node, u *admindb.User, next string, term bool) {
	if h, ok := m.nodeHealth(n.ID); ok && h.Version != "" && versionNewer(openVersion, h.Version) {
		m.renderCannotOpen(w, n, "It runs OpenPanel "+h.Version+". Update it to "+openVersion+" or newer to open it from here, or log in on its own address.")
		return
	}
	data, err := json.Marshal(next)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	body, err := m.signFor(Claims{Aud: n.ID, Action: "open", Sub: u.Username, Role: u.Role, Data: data, Term: term}, handoffTTL)
	if err != nil {
		http.Error(w, "could not sign the login", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	_ = handoffPage.Execute(w, map[string]string{"URL": n.URL + "/_cluster/login", "Name": n.Name, "Login": encodeLogin(body)})
}

func encodeLogin(body []byte) string { return base64.StdEncoding.EncodeToString(body) }

// in the body of a post so the login isn't in the history or a log
var handoffPage = template.Must(template.New("handoff").Parse(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Opening {{.Name}}</title>
<style>html{color-scheme:light dark}body{margin:0;font-family:system-ui,sans-serif;padding:4rem 2rem;text-align:center}button{font:inherit;padding:.5rem 1rem}</style></head>
<body><form method="post" action="{{.URL}}"><input type="hidden" name="login" value="{{.Login}}"><p>Opening {{.Name}}…</p><noscript><button type="submit">Continue</button></noscript></form>
<script>document.forms[0].submit()</script></body></html>`))

func (m *Manager) renderCannotOpen(w http.ResponseWriter, n Node, reason string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusConflict)
	_, _ = io.WriteString(w, `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>`+html.EscapeString(n.Name)+`</title>
<style>html{color-scheme:light dark}body{margin:0;font-family:system-ui,sans-serif;padding:4rem 2rem;text-align:center;line-height:1.5}</style></head>
<body><h1 style="font-size:1.4rem">`+html.EscapeString(n.Name)+` can't be opened from the master</h1><p>`+html.EscapeString(reason)+`</p>
<p><a href="`+html.EscapeString(n.URL)+`">`+html.EscapeString(n.URL)+`</a> · <a href="/server/cluster">Multi-server</a></p></body></html>`)
}

func localNext(next string) string {
	if !localPathRe.MatchString(next) || next[0] != '/' || strings.ContainsAny(next, "\r\n") {
		return "/dashboard"
	}
	return next
}

// handleLogin is the other end of openNode
func (m *Manager) handleLogin(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	raw, err := base64.StdEncoding.DecodeString(r.PostFormValue("login"))
	if err != nil {
		http.Error(w, "invalid login", http.StatusBadRequest)
		return
	}
	c, err := m.verify(raw)
	if err != nil || c.Action != "open" || c.Sub == "" {
		http.Error(w, "This login was used already or is too old, go back to the master and open the server again.", http.StatusForbidden)
		return
	}
	u, status, msg := m.clusterUser(c)
	if u == nil {
		http.Error(w, msg, status)
		return
	}
	// a local admin can give a cluster_ account a password, so the name alone says nothing
	if sess, _ := m.Sessions.Get(r); sess != nil {
		sess.Values[fromMasterKey] = u.Username
	}
	if err := auth.LoginUserFor(w, r, m.Sessions, u, server.GetClientIP(r), false); err != nil {
		http.Error(w, "could not open a session", http.StatusInternalServerError)
		return
	}
	var next string
	_ = json.Unmarshal(c.Data, &next)
	next = localNext(next)
	if c.Term && m.TerminalGrant != nil && strings.HasPrefix(next, "/terminal") {
		if tok, err := m.TerminalGrant(u.ID); err == nil {
			// after the # so it's in no log, the page takes it out of the address
			next += "#t=" + tok
		}
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// terminalPass says that an admin just typed the password, it opens one terminal
type terminalPass struct {
	user    int64
	node    string
	expires time.Time
}

func (m *Manager) takePass(id string, user int64, node string) bool {
	m.passMu.Lock()
	defer m.passMu.Unlock()
	p, ok := m.passes[id]
	delete(m.passes, id)
	return ok && p.user == user && p.node == node && time.Now().Before(p.expires)
}

// handleTerminal checks the admin's password here, so it's never typed on another server
func (m *Manager) handleTerminal(w http.ResponseWriter, r *http.Request) {
	u := m.sessionUser(r)
	ou, err := url.Parse(r.Header.Get("Origin"))
	if u == nil || u.Role == "reseller" || !m.IsMaster() || r.Header.Get("X-Cluster-Switch") == "" || err != nil || ou.Host != r.Host || m.TerminalCheck == nil {
		http.Error(w, "You can't open a terminal from here.", http.StatusForbidden)
		return
	}
	var body struct{ To, Password, Next string }
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&body); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if _, ok := m.liveNodeByID(body.To); !ok {
		http.Error(w, "unknown server", http.StatusNotFound)
		return
	}
	if problem := m.TerminalCheck(u, body.Password); problem != "" {
		http.Error(w, problem, http.StatusUnauthorized)
		return
	}
	next := localNext(body.Next)
	if !strings.HasPrefix(next, "/terminal") {
		next = "/terminal"
	}
	id := randomHex(32)
	m.passMu.Lock()
	for k, p := range m.passes {
		if time.Now().After(p.expires) {
			delete(m.passes, k)
		}
	}
	if m.passes == nil {
		m.passes = map[string]terminalPass{}
	}
	m.passes[id] = terminalPass{user: u.ID, node: body.To, expires: time.Now().Add(time.Minute)}
	m.passMu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]string{"url": m.openLink(u.ID, body.To, next) + "&pass=" + id})
}

// MasterTerminal is where an admin who came from the master opens a terminal here, empty for everybody else
func (m *Manager) MasterTerminal(u *admindb.User) string {
	st := m.State()
	if u == nil || st.Role != RoleSlave || st.MasterURL == "" || !strings.HasPrefix(u.Username, clusterUserPrefix) {
		return ""
	}
	return st.MasterURL + "/server/cluster/" + st.NodeID + "#terminal"
}

const fromMasterKey = "from_master"

// MayLeave is false for a local admin of a server that its master locked
func (m *Manager) MayLeave(r *http.Request) bool {
	st := m.State()
	if st.Role != RoleSlave || !st.Locked {
		return true
	}
	u := m.sessionUser(r)
	sess, err := m.Sessions.Get(r)
	if u == nil || err != nil {
		return false
	}
	from, _ := sess.Values[fromMasterKey].(string)
	return strings.HasPrefix(u.Username, clusterUserPrefix) && from == u.Username
}

// slaveState is what the menu at the top shows on a slave to an admin who came from the master
func (m *Manager) slaveState(w http.ResponseWriter, u *admindb.User) {
	st := m.State()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"master": map[string]string{"name": st.MasterName, "url": st.MasterURL}, "name": m.displayName()})
}
