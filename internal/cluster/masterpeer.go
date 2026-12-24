package cluster

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"openadmin/internal/server"
)

// rememberMaster keeps the address of a call signed by the master, so its proxied requests may name the real client
func (m *Manager) rememberMaster(r *http.Request) {
	if a, ok := server.PeerAddr(r); ok {
		m.masterPeers.Store(a, true)
	}
}

// LearnMasterAddr looks up the saved master url, after a restart its first proxied page can come before its next signed call
func (m *Manager) LearnMasterAddr() {
	st := m.State()
	u, err := url.Parse(st.MasterURL)
	if st.Role != RoleSlave || err != nil || u.Hostname() == "" {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addrs, _ := net.DefaultResolver.LookupNetIP(ctx, "ip", u.Hostname())
	for _, a := range addrs {
		m.masterPeers.Store(a.Unmap(), true)
	}
}

// IsMasterAddr is true on a slave for the address its master calls from
func (m *Manager) IsMasterAddr(a netip.Addr) bool {
	if _, ok := m.masterPeers.Load(a); !ok {
		return false
	}
	return m.State().Role == RoleSlave
}
