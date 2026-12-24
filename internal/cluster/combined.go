package cluster

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"

	"openadmin/internal/admindb"
)

const (
	combinedTimeout  = readTimeout
	combinedLogLimit = 200
)

// OpenLink is for handlers showing something that lives on another server
func (m *Manager) OpenLink(userID int64, id, next string) string { return m.openLink(userID, id, next) }

// CallAll asks every other online server the same thing, a slow one is left out rather than holding up the page
func (m *Manager) CallAll(action string, fn func(id, name string, raw json.RawMessage)) {
	m.CallAllData(action, nil, fn)
}

// CallAllData is CallAll with an argument for the action, e.g. the day of a past summary
func (m *Manager) CallAllData(action string, data any, fn func(id, name string, raw json.RawMessage)) {
	timeout := readTimeout
	if m.rpcTimeout > 0 {
		timeout = m.rpcTimeout
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, n := range m.LiveNodes() {
		if h, ok := m.nodeHealth(n.ID); ok && !h.Online {
			continue
		}
		wg.Add(1)
		go func(n Node) {
			defer wg.Done()
			var raw json.RawMessage
			if m.rpcContext(ctx, n, action, data, &raw) != nil {
				return
			}
			mu.Lock()
			defer mu.Unlock()
			fn(n.ID, n.Name, raw)
		}(n)
	}
	wg.Wait()
}

type combinedPage struct {
	id, name string
	body     []byte
}

// allPages reads the same json route from every server, the master's own included, paused ones only when asked
func (m *Manager) allPages(r *http.Request, u *admindb.User, next http.Handler, withPaused bool) []combinedPage {
	q := r.URL.Query()
	q.Del("cluster")
	uri := (&url.URL{Path: r.URL.Path, RawQuery: q.Encode()}).RequestURI()
	local := r.Clone(r.Context())
	local.URL = &url.URL{Path: r.URL.Path, RawQuery: q.Encode()}
	local.RequestURI = uri
	local.Header.Del("Accept-Encoding")
	rec := &pageRecorder{header: http.Header{}, status: http.StatusOK}
	next.ServeHTTP(rec, local)
	pages := []combinedPage{}
	if rec.status == http.StatusOK {
		pages = append(pages, combinedPage{LocalNode, m.displayName(), rec.body.Bytes()})
	}

	nodes := m.LiveNodes()
	if withPaused {
		nodes = m.State().Nodes
	}
	ctx, cancel := context.WithTimeout(r.Context(), combinedTimeout)
	defer cancel()
	ip := clientIPOf(r)
	var mu sync.Mutex
	var wg sync.WaitGroup
	for _, n := range nodes {
		if h, ok := m.nodeHealth(n.ID); ok && !h.Online {
			continue
		}
		wg.Add(1)
		go func(n Node) {
			defer wg.Done()
			if body := m.fetchNodeBytes(ctx, n, uri, u, ip, true); body != nil {
				mu.Lock()
				name := n.Name
				if n.Paused {
					name += " (paused)"
				}
				pages = append(pages, combinedPage{n.ID, name, body})
				mu.Unlock()
			}
		}(n)
	}
	wg.Wait()
	return pages
}

// serveCombined is what the master's dashboard asks for with ?cluster=all, an unknown route just answers as usual
func (m *Manager) serveCombined(w http.ResponseWriter, r *http.Request, u *admindb.User, next http.Handler) {
	var out any
	switch r.URL.Path {
	case "/tasks":
		out = combineTasks(m.allPages(r, u, next, false), func(id, href string) string {
			return m.openLink(u.ID, id, href)
		})
	case "/json/combined_activity":
		out = combineActivity(m.allPages(r, u, next, false))
	case "/server/resource-usage/history/data":
		out = combineUsage(m.allPages(r, u, next, false))
	case "/json/cpu":
		out = combineCPU(m.allPages(r, u, next, true))
	case "/json/memory":
		out = combineMemory(m.allPages(r, u, next, true))
	case "/json/load":
		out = combineLoad(m.allPages(r, u, next, true))
	case "/json/disk":
		out = combineDisk(m.allPages(r, u, next, true))
	case "/emails/deliverability":
		out = combineDeliverability(m.allPages(r, u, next, false))
	default:
		q := r.URL.Query()
		q.Del("cluster")
		r.URL.RawQuery = q.Encode()
		next.ServeHTTP(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(out)
}

// combineTasks lists every server's tasks with its server and the links to act on it there, a cron job scheduled the same on several servers is one row listing them all
func combineTasks(pages []combinedPage, link func(id, href string) string) []map[string]any {
	out := []map[string]any{}
	shared := map[string]map[string]any{}
	for _, p := range pages {
		var tasks []map[string]any
		if json.Unmarshal(p.body, &tasks) != nil {
			continue
		}
		for _, t := range tasks {
			t["server"] = p.name
			t["servers"] = []string{p.name}
			t["nodes"] = []string{p.id}
			t["node"] = p.id
			if t["status"] == "scheduled" {
				// older servers send no schedule, their countdown stands in for it
				key := fmt.Sprint(t["command"], "\x00", t["schedule"])
				if t["schedule"] == nil || t["schedule"] == "" {
					key = fmt.Sprint(t["command"], "\x00", t["time"])
				}
				if first, ok := shared[key]; ok {
					first["servers"] = append(first["servers"].([]string), p.name)
					first["nodes"] = append(first["nodes"].([]string), p.id)
					first["server"] = strings.Join(first["servers"].([]string), ", ")
					continue
				}
				shared[key] = t
				if p.id != LocalNode {
					t["link"] = link(p.id, fmt.Sprintf("/server/crons#%v", t["line_number"]))
				}
			} else if p.id != LocalNode {
				if pid, err := json.Marshal(t["pid"]); err == nil {
					t["link"] = link(p.id, "/server/processes/"+strings.Trim(string(pid), `"`)+"/strace")
				}
			}
			out = append(out, t)
		}
	}
	return out
}

// combineActivity keeps each line as the page expects it, a log line starts with its date so plain sorting orders them
func combineActivity(pages []combinedPage) map[string][]string {
	logs := []string{}
	for _, p := range pages {
		var data struct {
			Logs []string `json:"combined_logs"`
		}
		if json.Unmarshal(p.body, &data) != nil {
			continue
		}
		for _, line := range data.Logs {
			logs = append(logs, line+" ("+p.name+")")
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(logs)))
	if len(logs) > combinedLogLimit {
		logs = logs[:combinedLogLimit]
	}
	return map[string][]string{"combined_logs": logs}
}

type usageSnapshot struct {
	TS     string  `json:"ts"`
	CPUPct float64 `json:"cpu_pct"`
	Mem    struct {
		Pct float64 `json:"pct"`
	} `json:"mem"`
}

// combineUsage averages the servers, lined up from the newest sample since their clocks and sample counts can differ a little
func combineUsage(pages []combinedPage) map[string]any {
	type serverSeries struct {
		Name      string            `json:"name"`
		Snapshots []json.RawMessage `json:"snapshots"`
	}
	var series [][]usageSnapshot
	perServer := []serverSeries{}
	longest := 0
	for _, p := range pages {
		var data struct {
			Snapshots []usageSnapshot `json:"snapshots"`
		}
		if json.Unmarshal(p.body, &data) != nil || len(data.Snapshots) == 0 {
			continue
		}
		series = append(series, data.Snapshots)
		// whole snapshots, the history page shows load, swap and checks too
		var full struct {
			Snapshots []json.RawMessage `json:"snapshots"`
		}
		json.Unmarshal(p.body, &full)
		perServer = append(perServer, serverSeries{p.name, full.Snapshots})
		longest = max(longest, len(data.Snapshots))
	}
	out := make([]usageSnapshot, longest)
	for back := 0; back < longest; back++ {
		var cpu, mem float64
		count := 0
		ts := ""
		for _, s := range series {
			i := len(s) - 1 - back
			if i < 0 {
				continue
			}
			cpu += s[i].CPUPct
			mem += s[i].Mem.Pct
			if ts == "" {
				ts = s[i].TS
			}
			count++
		}
		snap := usageSnapshot{TS: ts, CPUPct: cpu / float64(count)}
		snap.Mem.Pct = mem / float64(count)
		out[longest-1-back] = snap
	}
	// the dashboard draws a line per server, the average stays for anything that only wants one
	return map[string]any{"snapshots": out, "servers": len(series), "per_server": perServer}
}

// combineCPU sends one average and core count per server, the header shows the busiest
func combineCPU(pages []combinedPage) map[string]any {
	type server struct {
		Name  string  `json:"name"`
		Avg   float64 `json:"avg"`
		Cores int     `json:"cores"`
	}
	servers := []server{}
	for _, p := range pages {
		var cores map[string]float64
		if json.Unmarshal(p.body, &cores) != nil || len(cores) == 0 {
			continue
		}
		sum := 0.0
		for _, v := range cores {
			sum += v
		}
		servers = append(servers, server{p.name, sum / float64(len(cores)), len(cores)})
	}
	return map[string]any{"servers": servers}
}

type memoryLine struct {
	Used    string `json:"used"`
	Total   string `json:"total"`
	Percent string `json:"percent"`
}

type memoryHuman struct {
	RAM  memoryLine `json:"ram"`
	Swap memoryLine `json:"swap"`
}

func combineMemory(pages []combinedPage) map[string]any {
	type server struct {
		Name string `json:"name"`
		memoryHuman
	}
	servers := []server{}
	highest := -1.0
	for _, p := range pages {
		var data struct {
			Human memoryHuman `json:"human_readable"`
		}
		if json.Unmarshal(p.body, &data) != nil {
			continue
		}
		servers = append(servers, server{p.name, data.Human})
		if v, err := strconv.ParseFloat(strings.TrimRight(data.Human.RAM.Percent, "% "), 64); err == nil && v > highest {
			highest = v
		}
	}
	shown := "0%"
	if highest >= 0 {
		shown = strconv.FormatFloat(highest, 'f', 1, 64) + "%"
	}
	return map[string]any{"human_readable": memoryHuman{RAM: memoryLine{Percent: shown}}, "servers": servers}
}

func combineLoad(pages []combinedPage) map[string]any {
	type load struct {
		Name string  `json:"name"`
		One  float64 `json:"load1min"`
		Five float64 `json:"load5min"`
		Fift float64 `json:"load15min"`
		IO   float64 `json:"io_wait"`
		Mem  float64 `json:"memory_wait"`
	}
	servers := []load{}
	var total load
	for _, p := range pages {
		var l load
		if json.Unmarshal(p.body, &l) != nil {
			continue
		}
		l.Name = p.name
		servers = append(servers, l)
		total.One = max(total.One, l.One)
		total.Five = max(total.Five, l.Five)
		total.Fift = max(total.Fift, l.Fift)
		total.IO = max(total.IO, l.IO)
		total.Mem = max(total.Mem, l.Mem)
	}
	return map[string]any{"load1min": total.One, "load5min": total.Five, "load15min": total.Fift, "io_wait": total.IO, "memory_wait": total.Mem, "servers": servers}
}

type diskLine struct {
	Device     string  `json:"device"`
	Mountpoint string  `json:"mountpoint"`
	Fstype     string  `json:"fstype"`
	Used       float64 `json:"used"`
	Total      float64 `json:"total"`
	Percent    float64 `json:"percent"`
}

// combineDisk leads with the fullest disk, which is what the header shows, then each server's root disk for the tooltip
func combineDisk(pages []combinedPage) []diskLine {
	total := diskLine{Device: "Fullest server", Mountpoint: "/"}
	out := []diskLine{}
	for _, p := range pages {
		var disks []diskLine
		if json.Unmarshal(p.body, &disks) != nil {
			continue
		}
		for _, d := range disks {
			if d.Mountpoint == "/" {
				d.Device = p.name
				out = append(out, d)
				if d.Percent > total.Percent {
					total.Percent, total.Used, total.Total = d.Percent, d.Used, d.Total
				}
			}
		}
	}
	return append([]diskLine{total}, out...)
}

func combineDeliverability(pages []combinedPage) map[string]any {
	domains, ptr := []map[string]any{}, []map[string]any{}
	for _, p := range pages {
		var data struct {
			Domains []map[string]any `json:"domains"`
			PTR     []map[string]any `json:"ptr"`
		}
		if json.Unmarshal(p.body, &data) != nil {
			continue
		}
		for _, d := range data.Domains {
			d["server"] = p.name
			domains = append(domains, d)
		}
		// each server sends mail from its own IP, so each has its own PTR
		for _, d := range data.PTR {
			d["server"] = p.name
			ptr = append(ptr, d)
		}
	}
	return map[string]any{"domains": domains, "ptr": ptr}
}

const userSearchPrefix = "/search/users/"

// handleUserSearch is the user picker on forms, a username can exist on several servers so each result says which one it is
func (m *Manager) handleUserSearch(w http.ResponseWriter, r *http.Request, u *admindb.User, next http.Handler) {
	out := []string{}
	for _, p := range m.allPages(r, u, next, false) {
		var names []string
		if json.Unmarshal(p.body, &names) != nil {
			continue
		}
		for _, name := range names {
			out = append(out, name+" ("+p.name+")")
		}
	}
	sort.Strings(out)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(out)
}

const websiteSearchPrefix = "/search/websites/"

// handleWebsiteSearch is the website part of the search box, every server's matches with the server as a second item
func (m *Manager) handleWebsiteSearch(w http.ResponseWriter, r *http.Request, u *admindb.User, next http.Handler) {
	out := [][]string{}
	for _, p := range m.allPages(r, u, next, false) {
		var rows [][]string
		if json.Unmarshal(p.body, &rows) != nil {
			continue
		}
		for _, row := range rows {
			if len(row) > 0 {
				out = append(out, []string{row[0], p.name})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
	if len(out) > 10 {
		out = out[:10]
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(out)
}

const emailSearchPrefix = "/search/emails/"

// handleEmailSearch is the email part of the search box, rows are [address, owner, server]
func (m *Manager) handleEmailSearch(w http.ResponseWriter, r *http.Request, u *admindb.User, next http.Handler) {
	out := [][]string{}
	for _, p := range m.allPages(r, u, next, false) {
		var rows [][]string
		if json.Unmarshal(p.body, &rows) != nil {
			continue
		}
		for _, row := range rows {
			if len(row) > 0 {
				owner := ""
				if len(row) > 1 {
					owner = row[1]
				}
				out = append(out, []string{row[0], owner, p.name})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
	if len(out) > 10 {
		out = out[:10]
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(out)
}

// splitUserLabel undoes what the user picker shows, the server name has to be a real member so a username with brackets stays as it is
func (m *Manager) splitUserLabel(label string) (name, id string, ok bool) {
	open := strings.LastIndex(label, " (")
	if open < 0 || !strings.HasSuffix(label, ")") {
		return "", "", false
	}
	name, server := label[:open], label[open+2:len(label)-1]
	if server == m.displayName() {
		return name, LocalNode, true
	}
	for _, n := range m.LiveNodes() {
		if n.Name == server {
			return name, n.ID, true
		}
	}
	return "", "", false
}

// forms where the user was picked from every server, the request goes to that user's server
var userRoutedPaths = map[string]bool{"/domains/add": true, "/websites/scan": true}

// routeUserPost returns false when the form isn't using a labelled user, the request is then handled as usual
func (m *Manager) routeUserPost(w http.ResponseWriter, r *http.Request, activeID string, u *admindb.User, next http.Handler, run func(http.ResponseWriter, *http.Request)) bool {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
		return false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, applyMaxBody))
	if err != nil {
		http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		return true
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	q, err := url.ParseQuery(string(body))
	if err != nil {
		return false
	}
	name, id, ok := m.splitUserLabel(q.Get("username"))
	if !ok {
		return false
	}
	q.Set("username", name)
	q.Del("cluster_server")
	clean := []byte(q.Encode())
	r.Body = io.NopCloser(bytes.NewReader(clean))
	r.ContentLength = int64(len(clean))
	r.Header.Set("Content-Length", strconv.Itoa(len(clean)))
	if id == activeID {
		run(w, r)
		return true
	}
	if ou, err := url.Parse(r.Header.Get("Origin")); err != nil || ou.Host != r.Host {
		http.Error(w, "forbidden", http.StatusForbidden)
		return true
	}
	if id == LocalNode {
		tok := m.localToken(r, next)
		if tok == "" {
			http.Error(w, "could not reach that server", http.StatusBadGateway)
			return true
		}
		r.Header.Set("X-CSRFToken", tok)
		r.Header.Del("Accept-Encoding")
		next.ServeHTTP(w, r)
		return true
	}
	n, known := m.liveNodeByID(id)
	if !known {
		http.Error(w, "unknown server", http.StatusNotFound)
		return true
	}
	probeCtx, cancel := context.WithTimeout(r.Context(), readTimeout)
	defer cancel()
	tok := csrfMetaRe.FindSubmatch(m.fetchNodePage(probeCtx, n, tokenProbePath, u, clientIPOf(r)))
	if tok == nil {
		http.Error(w, "could not reach that server", http.StatusBadGateway)
		return true
	}
	r.Header.Set("X-CSRFToken", html.UnescapeString(string(tok[1])))
	m.proxy(w, r, n, u, next)
	m.reportNodeFlash(r, n, u)
	return true
}
