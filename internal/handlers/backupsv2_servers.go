// Account backups of every server in the cluster, and recovering accounts of a server that is gone

package handlers

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"openadmin/internal/activity"
	"openadmin/internal/auth"
	"openadmin/internal/cluster"
	"openadmin/internal/webtemplates"
)

// Commands is what the cluster runs opencli with
func (b *BackupsV2) Commands() BackupsCLI { return b.cli() }

// fleet is true for an admin on a master, a reseller and a server on its own see what they always did
func (b *BackupsV2) fleet(r *http.Request) bool {
	if b.Cluster == nil || actingReseller(r) != "" || !b.Cluster.IsMaster() {
		return false
	}
	u := auth.CurrentUser(r)
	return u == nil || u.Role != "reseller"
}

// fleetRows are the accounts of all servers in one list
func (b *BackupsV2) fleetRows(r *http.Request) ([]backupAccount, []cluster.BackupsServer) {
	servers := b.Cluster.BackupsOfServers()
	colors := b.Cluster.Colors()
	rows := []backupAccount{}
	user := auth.CurrentUser(r)
	for i, s := range servers {
		servers[i].Accounts = nil
		if s.State != "ok" {
			continue
		}
		var list []backupAccount
		if json.Unmarshal(s.Accounts, &list) != nil {
			servers[i].State, servers[i].Error = "error", "the list of accounts could not be read"
			continue
		}
		for _, a := range list {
			a.State, a.Server, a.ServerName, a.ServerColor = a.state(), s.ID, s.Name, cluster.ColorClass(colors[s.ID])
			if user != nil {
				a.Link = b.Cluster.OpenLink(user.ID, s.ID, "/backups/accounts/"+url.PathEscape(a.Username))
			}
			rows = append(rows, a)
		}
	}
	return rows, servers
}

// Key is how the bulk bar names the row, with its server when there are several
func (a backupAccount) Key() string {
	if a.Server == "" {
		return a.Username
	}
	return "cluster:" + a.Server + ":" + a.Username
}

// backupsNotice is a server whose accounts are not in the list
type backupsNotice struct {
	Name, Text, Recover string
	Bad                 bool
}

func backupsNotices(servers []cluster.BackupsServer, admin bool) []backupsNotice {
	out := []backupsNotice{}
	for _, s := range servers {
		n := backupsNotice{Name: s.Name, Bad: true}
		switch s.State {
		case "unreachable":
			n.Text = "doesn't answer, its backups can't be checked."
			if s.Known > 0 {
				n.Text += fmt.Sprintf(" It had %d account%s on %s.", s.Known, map[bool]string{true: "", false: "s"}[s.Known == 1], s.SeenAt.Local().Format("02.01.2006 15:04"))
				if admin {
					n.Recover = "/backups/recover?server=" + url.QueryEscape(s.ID)
				}
			}
		case "error":
			n.Text = "could not list its accounts: " + backupsSentence(backupsError(s.Error))
		case "older":
			n.Text, n.Bad = "runs an older version without account backups. Update it to see its accounts here.", false
		case "paused":
			n.Text, n.Bad = "is paused, its accounts are not shown.", false
		default:
			continue
		}
		out = append(out, n)
	}
	return out
}

// ServeServers handles GET /api/backups/servers
func (b *BackupsV2) ServeServers(w http.ResponseWriter, r *http.Request) {
	if !b.fleet(r) {
		writeJSONError(w, http.StatusNotFound, "This server is not the master of a cluster.")
		return
	}
	longStream(w, 2*time.Minute)
	rows, servers := b.fleetRows(r)
	type server struct {
		cluster.BackupsServer
		Accounts []backupAccount `json:"accounts"`
	}
	out := []server{}
	for _, s := range servers {
		one := server{s, []backupAccount{}}
		for _, a := range rows {
			if a.Server == s.ID {
				one.Accounts = append(one.Accounts, a)
			}
		}
		out = append(out, one)
	}
	writeJSON(w, map[string]any{"servers": out})
}

type recoverTarget struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// recoverAllowed is for the main administrator of a master, this makes accounts as root on another server
func (b *BackupsV2) recoverAllowed(r *http.Request) bool {
	if !b.fleet(r) {
		return false
	}
	u := auth.CurrentUser(r)
	return u == nil || u.Role == "admin"
}

// ServeRecover handles GET /backups/recover, JSON with ?output=json
func (b *BackupsV2) ServeRecover(w http.ResponseWriter, r *http.Request) {
	asJSON := r.URL.Query().Get("output") == "json"
	if !b.recoverAllowed(r) {
		if asJSON {
			writeJSONError(w, http.StatusNotFound, "Only the main administrator can recover accounts, on the master of a cluster.")
			return
		}
		renderErrorPage(w, r, "Only the main administrator can recover accounts, on the master of a cluster.", http.StatusNotFound)
		return
	}
	targets := []recoverTarget{{cluster.LocalNode, b.Cluster.Hostname}}
	for _, h := range b.Cluster.OtherServers() {
		if h.Online && !h.Paused {
			targets = append(targets, recoverTarget{h.ID, h.Name})
		}
	}
	servers, recoveries := b.Cluster.KitServers(), b.Cluster.Recoveries()
	if asJSON {
		writeJSON(w, map[string]any{"servers": servers, "targets": targets, "recoveries": recoveries})
		return
	}
	data := map[string]interface{}{"Servers": servers, "Recoveries": recoveries}
	i := slices.IndexFunc(servers, func(s cluster.LostServer) bool { return s.ID == r.URL.Query().Get("server") })
	if i < 0 {
		i = slices.IndexFunc(servers, func(s cluster.LostServer) bool { return !s.Online })
	}
	if i >= 0 {
		id := servers[i].ID
		if servers[i].Online && r.URL.Query().Get("server") == id {
			servers[i].Online = b.Cluster.StillOnline(id)
		}
		data["Server"] = servers[i]
		data["Targets"] = slices.DeleteFunc(targets, func(t recoverTarget) bool { return t.ID == id })
	}
	_ = webtemplates.Render(w, "backupsv2_recover.html", mergeChrome(data, r, "Recover accounts"))
}

// HandleRecover handles POST /backups/recover
func (b *BackupsV2) HandleRecover(w http.ResponseWriter, r *http.Request) {
	if !b.recoverAllowed(r) {
		writeJSONError(w, http.StatusForbidden, "Only the main administrator can recover accounts, on the master of a cluster.")
		return
	}
	var q cluster.RecoverRequest
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if !apiDecodeJSONBody(r, &q) {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
		return
	}
	longStream(w, 3*time.Minute)
	activity.Describe(r.Context(), fmt.Sprintf("Recovering %s from backups of %s", strings.Join(q.Accounts, ", "), q.Confirm))
	if err := b.Cluster.StartRecover(q); err != nil {
		writeJSONError(w, http.StatusBadRequest, backupsSentence(backupsError(err.Error())))
		return
	}
	writeJSON(w, map[string]any{"success": true, "message": "Recovery started, the accounts are made one after another."})
}
