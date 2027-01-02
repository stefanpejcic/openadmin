package handlers

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/cluster"
	"openadmin/internal/webtemplates"
)

// fleetView is the list of servers and the numbers above it
type fleetView struct {
	Rows []fleetRow
	// Servers counts the ones that aren't paused
	Servers, Online, Paused int
	Accounts, Conns         int
	BackupDone, BackupAll   int
	Behind, Trouble, Busy   int
	Latest                  string
}

type fleetRow struct {
	cluster.NodeHealth
	// Now is the line that says what goes on, Tone is ok, busy, warn, bad or off
	Now, Tone string
	Pct       int
	More      int
}

// fleetBar is one of the small bars, its color follows the same limits as the line above it
type fleetBar struct {
	Name, Tone string
	Pct        int
}

func barOf(name string, pct, warn, bad int) fleetBar {
	b := fleetBar{Name: name, Pct: pct}
	if pct >= bad {
		b.Tone = "bad"
	} else if pct >= warn {
		b.Tone = "warn"
	}
	return b
}

func (r fleetRow) RAM() fleetBar     { return barOf("RAM", r.MemPct, 80, 90) }
func (r fleetRow) Disk() fleetBar    { return barOf("Disk", r.DiskPct, 80, 90) }
func (r fleetRow) LoadBar() fleetBar { return barOf("Load", r.LoadPct(), 80, 100) }

func fleetRowOf(h cluster.NodeHealth) fleetRow {
	r := fleetRow{NodeHealth: h, Now: "Nothing running", Tone: "ok"}
	text, tone := h.Trouble()
	busy := h.Busiest()
	switch {
	case h.Paused, text != "" && tone == "":
		r.Now, r.Tone = text, "off"
	case tone == "bad" || tone == "busy":
		r.Now, r.Tone = text, tone
	case h.Updating:
		r.Now, r.Tone = "Updating OpenPanel", "busy"
	case busy != nil:
		r.Now, r.Tone, r.Pct, r.More = busy.Text, "busy", busy.Pct, len(h.Busy)-1
	case text != "":
		r.Now, r.Tone = text, tone
	}
	return r
}

func (c *Cluster) fleet(health []cluster.NodeHealth) fleetView {
	v := fleetView{}
	for _, h := range health {
		r := fleetRowOf(h)
		v.Rows = append(v.Rows, r)
		if h.Paused {
			v.Paused++
			continue
		}
		v.Servers++
		v.Accounts += h.Users
		if h.Backup != nil {
			v.BackupDone += h.Backup.Done
			v.BackupAll += h.Backup.Accounts
		}
		if _, tone := h.Trouble(); tone == "bad" || tone == "warn" {
			v.Trouble++
		}
		if r.Tone == "busy" {
			v.Busy++
		}
		if !h.Online {
			continue
		}
		v.Online++
		v.Conns += h.Conns
		if h.Latest != "" {
			v.Behind++
			v.Latest = h.Latest
		}
	}
	return v
}

// ServeFleet handles GET /server/cluster/servers, the open page asks for it every few seconds
func (c *Cluster) ServeFleet(w http.ResponseWriter, r *http.Request) {
	if !c.Manager.IsMaster() {
		http.NotFound(w, r)
		return
	}
	c.Manager.Watched()
	w.Header().Set("Cache-Control", "no-store")
	view := r.URL.Query().Get("view")
	if err := webtemplates.Render(w, "cluster_servers", map[string]any{"Fleet": c.fleet(c.Manager.Health()), "View": view}); err != nil {
		log.Printf("render cluster_servers: %v", err)
	}
}

// HandleRun handles POST /server/cluster/run, one action for the servers that were picked
func (c *Cluster) HandleRun(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	action, ids := r.PostFormValue("action"), r.PostForm["nodes"]
	do, started := c.Manager.BackupNow, "Backup started"
	switch action {
	case "backup":
	case "reboot":
		do, started = c.Manager.Reboot, "Reboot started"
		if slices.Contains(ids, cluster.LocalNode) {
			c.flashBack(w, r, "The master reboots under Server > Reboot, leave it out here.", "error")
			return
		}
	default:
		c.flashBack(w, r, "Unknown action.", "error")
		return
	}
	if len(ids) == 0 {
		c.flashBack(w, r, "Pick at least one server.", "warning")
		return
	}
	names := map[string]string{}
	for _, h := range c.Manager.Health() {
		names[h.ID] = h.Name
	}
	var good, bad []string
	for _, id := range ids {
		name := names[id]
		if name == "" {
			bad = append(bad, "unknown server")
		} else if err := do(id); err != nil {
			bad = append(bad, name+": "+strings.TrimPrefix(err.Error(), name+": "))
		} else {
			good = append(good, name)
		}
	}
	msg, category := "", "success"
	if len(good) > 0 {
		msg = started + " on " + strings.Join(good, ", ") + "."
	}
	if len(bad) > 0 {
		category = "error"
		msg = strings.TrimSpace(msg + " Not done: " + strings.Join(bad, " | ") + ".")
	}
	c.flashBack(w, r, msg, category)
}

// HandleLock handles POST /server/cluster/lock
func (c *Cluster) HandleLock(w http.ResponseWriter, r *http.Request) {
	id, lock := r.PostFormValue("id"), r.PostFormValue("locked") == "1"
	if err := c.Manager.SetLocked(id, lock); err != nil {
		c.flashBack(w, r, err.Error(), "error")
		return
	}
	msg := "The server's own administrators can take it out of the cluster now."
	if lock {
		msg = "Only administrators of the master can take the server out of the cluster now."
	}
	_ = auth.AddFlash(w, r, c.Sessions, msg, "success")
	http.Redirect(w, r, clusterPath+"/"+id, http.StatusSeeOther)
}

// usageLine is one chart on the page of a server
type usageLine struct{ Name, Now, Points, Top string }

func usageLines(h cluster.NodeHealth, points []cluster.UsagePoint) []usageLine {
	line := func(name, now string, unit string, top float64, get func(cluster.UsagePoint) float64) usageLine {
		for _, p := range points {
			top = max(top, get(p))
		}
		var b strings.Builder
		for i, p := range points {
			x := 0.0
			if len(points) > 1 {
				x = float64(i) * 300 / float64(len(points)-1)
			}
			fmt.Fprintf(&b, "%.1f,%.1f ", x, 62-get(p)/top*58)
		}
		return usageLine{Name: name, Now: now, Points: strings.TrimSpace(b.String()), Top: fmt.Sprintf("%.0f%s", top, unit)}
	}
	return []usageLine{
		line("Load", fmt.Sprintf("%.2f of %d cores", h.Load, h.CPUs), "", float64(max(h.CPUs, 1)), func(p cluster.UsagePoint) float64 { return p.Load }),
		line("RAM", fmt.Sprintf("%d%%", h.MemPct), "%", 100, func(p cluster.UsagePoint) float64 { return float64(p.Mem) }),
		line("Disk", fmt.Sprintf("%d%%", h.DiskPct), "%", 100, func(p cluster.UsagePoint) float64 { return float64(p.Disk) }),
		line("Connections", commaNum(h.Conns), "", 10, func(p cluster.UsagePoint) float64 { return float64(p.Conn) }),
	}
}

// ServeServer handles GET /server/cluster/{id}
func (c *Cluster) ServeServer(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if c.Manager.State().Role != cluster.RoleMaster {
		http.Redirect(w, r, clusterPath, http.StatusSeeOther)
		return
	}
	c.Manager.Watched()
	rows := c.fleet(c.Manager.Health()).Rows
	i := slices.IndexFunc(rows, func(f fleetRow) bool { return f.ID == id })
	if i < 0 {
		c.flashBack(w, r, "That server is not in the cluster.", "warning")
		return
	}
	row := rows[i]
	days, pct := c.Manager.Uptime(id, time.Now())
	data := map[string]interface{}{
		"Row": row, "Days": days, "UpPct": pct, "Colors": c.Manager.Colors(), "Palette": clusterPalette(),
		"CSRFToken": csrf.Token(r), "Flashes": auth.PopFlashes(w, r, c.Sessions),
	}
	if row.Online {
		points, err := c.Manager.History(id, 96)
		if err != nil {
			data["HistoryError"] = "This server doesn't send its history, update it first."
		} else if len(points) > 1 {
			data["Lines"] = usageLines(row.NodeHealth, points)
		}
	}
	if err := webtemplates.Render(w, "cluster_server.html", mergeChrome(data, r, row.Name)); err != nil {
		log.Printf("render cluster_server.html: %v", err)
	}
}

// ClusterBackups is the last run of account backups for the master, nil when the server doesn't make them
func ClusterBackups() *cluster.BackupBrief {
	now := time.Now()
	for _, day := range []time.Time{now, now.AddDate(0, 0, -1)} {
		b := summaryBackupFor(day.Format("2006-01-02"))
		if b == nil || !b.Ran {
			continue
		}
		when := "Today " + b.Started
		if day != now {
			when = "Yesterday " + b.Started
		}
		return &cluster.BackupBrief{Accounts: b.Accounts, Done: b.Done, Failed: len(b.Failed), Running: !b.Finished, When: when}
	}
	if backupsUserSchedule() == backupScheduleChoices["disabled"] {
		return nil
	}
	return &cluster.BackupBrief{When: "None since yesterday"}
}

// the page is checked every few seconds and a backup log can be long
var clusterBackupsCache = ttlCache[*cluster.BackupBrief]{ttl: 20 * time.Second}

func ClusterBackupsCached() *cluster.BackupBrief { return clusterBackupsCache.get(ClusterBackups) }

// ClusterUsage is the last day of this server's readings
func ClusterUsage() []json.RawMessage { return loadResourceUsageSnapshots(1440) }

// fleetUpdate is the part of the updates page about the whole cluster
type fleetUpdate struct {
	Rollout *cluster.Rollout
	Rows    []fleetRow
	Latest  string
	Picked  map[string]bool
}

// fleetUpdateFor is nil on anything but a master with other servers
func fleetUpdateFor(r *http.Request) *fleetUpdate {
	m := ClusterManager
	u := auth.CurrentUser(r)
	if m == nil || !m.IsMaster() || u == nil || u.Role != "admin" {
		return nil
	}
	v := &fleetUpdate{Rollout: m.Rollout(), Latest: m.LatestVersion(), Picked: map[string]bool{}}
	// a finished one is old news the next day
	if v.Rollout != nil && !v.Rollout.Active() && time.Since(v.Rollout.Started) > 24*time.Hour {
		v.Rollout = nil
	}
	for _, h := range m.Health() {
		if h.Online && !h.Paused && h.Latest != "" {
			v.Rows = append(v.Rows, fleetRowOf(h))
		}
	}
	picked := strings.FieldsFunc(r.URL.Query().Get("servers"), func(c rune) bool { return c == ',' })
	for _, row := range v.Rows {
		v.Picked[row.ID] = len(picked) == 0 || slices.Contains(picked, row.ID)
	}
	return v
}

// HandleFleetUpdate handles POST /settings/updates/fleet
func (c *Cluster) HandleFleetUpdate(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	say := func(msg, category string) {
		_ = auth.AddFlash(w, r, c.Sessions, msg, category)
		http.Redirect(w, r, "/settings/updates#fleet", http.StatusSeeOther)
	}
	if r.PostFormValue("action") == "stop" {
		if err := c.Manager.StopRollout(); err != nil {
			say(err.Error(), "error")
			return
		}
		say("No more servers are updated. The ones that started will finish.", "success")
		return
	}
	// this server restarts itself, so it goes after the others
	nodes := slices.Clone(r.PostForm["nodes"])
	if i := slices.Index(nodes, cluster.LocalNode); i >= 0 {
		nodes = append(slices.Delete(nodes, i, i+1), cluster.LocalNode)
	}
	if err := c.Manager.StartRollout(r.PostFormValue("first"), nodes, auth.CurrentUser(r).Username); err != nil {
		say("The update didn't start: "+err.Error()+".", "error")
		return
	}
	say("The first server is updating. The others follow when it works.", "success")
}

// ServeFleetUpdate handles GET /settings/updates/fleet, the open page asks for it while an update runs
func (c *Cluster) ServeFleetUpdate(w http.ResponseWriter, r *http.Request) {
	v := fleetUpdateFor(r)
	if v == nil {
		http.NotFound(w, r)
		return
	}
	c.Manager.Watched()
	w.Header().Set("Cache-Control", "no-store")
	_ = webtemplates.Render(w, "fleet_progress", map[string]any{"Fleet": v, "CSRFToken": csrf.Token(r)})
}
