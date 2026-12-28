package cluster

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"time"

	"openadmin/internal/admindb"
)

// Rspamd's interface shows several servers at once, the browser asks each one on its own address. This is that address for the
// other servers: it doesn't follow the server picked in the menu, and logs in there like every other page of the cluster.
const (
	rspamdServerPrefix = "/emails/rspamd/server/"
	rspamdGUIPath      = "/emails/rspamd/gui/"
	rspamdServersTTL   = 30 * time.Second
)

var (
	rspamdServersMu sync.Mutex
	rspamdServersAt time.Time
	rspamdServers   []RspamdServer
	rspamdOrigin    = http.NewCrossOriginProtection()
)

// RspamdServer is another server with Rspamd running and where its interface is on the master
type RspamdServer struct{ Name, Path string }

// RspamdServers are the other servers with Rspamd running, the interface asks for the list before every refresh so it's kept for a bit
func (m *Manager) RspamdServers() []RspamdServer {
	if !m.IsMaster() {
		return nil
	}
	rspamdServersMu.Lock()
	defer rspamdServersMu.Unlock()
	if time.Since(rspamdServersAt) < rspamdServersTTL {
		return rspamdServers
	}
	var found []RspamdServer
	m.CallAll("rspamd", func(id, name string, raw json.RawMessage) {
		var on bool
		if json.Unmarshal(raw, &on) == nil && on {
			found = append(found, RspamdServer{Name: name, Path: rspamdServerPrefix + id + "/"})
		}
	})
	rspamdServers, rspamdServersAt = found, time.Now()
	return found
}

func (m *Manager) handleRspamdServer(w http.ResponseWriter, r *http.Request, u *admindb.User, next http.Handler) {
	// the proxy rewrites Origin to the other server's, so requests from other sites have to be stopped here
	site := r.Header.Get("Sec-Fetch-Site")
	if rspamdOrigin.Check(r) != nil || (site != "" && site != "same-origin") {
		http.Error(w, "Cross-site request refused", http.StatusForbidden)
		return
	}
	id, rest, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, rspamdServerPrefix), "/")
	n, found := m.liveNodeByID(id)
	if !ok || !found {
		http.NotFound(w, r)
		return
	}
	r = r.Clone(r.Context())
	r.URL.Path, r.URL.RawPath = rspamdGUIPath+rest, ""
	m.proxy(w, r, n, u, next)
}
