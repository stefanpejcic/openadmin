package cluster

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Activity is something a server does right now, Pct is 0 when nobody knows how far it is
type Activity struct {
	Kind string `json:"kind"`
	Text string `json:"text"`
	Pct  int    `json:"pct,omitempty"`
}

// BackupBrief is the last run of account backups
type BackupBrief struct {
	Accounts int    `json:"accounts"`
	Done     int    `json:"done"`
	Failed   int    `json:"failed"`
	Running  bool   `json:"running,omitempty"`
	When     string `json:"when,omitempty"`
}

// UsagePoint is one reading of a server's history
type UsagePoint struct {
	TS   string  `json:"ts"`
	Load float64 `json:"load"`
	CPU  int     `json:"cpu"`
	Mem  int     `json:"mem"`
	Disk int     `json:"disk"`
	Conn int     `json:"conn"`
}

var procDir = "/proc"

func readTrim(path string) string {
	raw, _ := os.ReadFile(path)
	return strings.TrimSpace(string(raw))
}

// uptimeSeconds is 0 when it can't be read
func uptimeSeconds() int64 {
	up, _, _ := strings.Cut(readTrim(filepath.Join(procDir, "uptime")), " ")
	n, _ := strconv.ParseFloat(up, 64)
	return int64(n)
}

// webConnections counts who is connected to ports 80 and 443
func webConnections() int {
	n := 0
	for _, name := range []string{"net/tcp", "net/tcp6"} {
		raw, err := os.ReadFile(filepath.Join(procDir, name))
		if err != nil {
			continue
		}
		for line := range bytes.Lines(raw) {
			f := bytes.Fields(line)
			// 01 is established
			if len(f) > 3 && string(f[3]) == "01" && (bytes.HasSuffix(f[1], []byte(":0050")) || bytes.HasSuffix(f[1], []byte(":01BB"))) {
				n++
			}
		}
	}
	return n
}

// activityOf says in words what an opencli command does, empty for the ones nobody waits for
func activityOf(args []string) (kind, text string) {
	if len(args) == 0 {
		return "", ""
	}
	account := ""
	for _, a := range args[1:] {
		if v, ok := strings.CutPrefix(a, "--account="); ok {
			account = v
		} else if !strings.HasPrefix(a, "-") && account == "" {
			account = a
		}
	}
	if !accountRe.MatchString(account) {
		account = ""
	}
	of := func(one, all string) string {
		if account != "" {
			return one + " " + account
		}
		return all
	}
	switch args[0] {
	case "update":
		return "update", "Updating OpenPanel"
	case "docker-update":
		return "update", "Updating images of accounts"
	case "docker-backup", "user-backup":
		return "backup", of("Backing up", "Backing up accounts")
	case "user-restore":
		return "restore", "Restoring an account"
	case "user-transfer":
		return "move", of("Moving", "Moving an account")
	case "user-add":
		return "account", of("Creating", "Creating an account")
	case "user-delete":
		return "account", of("Deleting", "Deleting an account")
	case "websites-update":
		return "update", "Updating websites"
	case "files-malware_scan":
		return "scan", "Scanning files for malware"
	case "backup":
		return "backup", "Backing up system settings"
	}
	return "", ""
}

// running lists the opencli commands worth showing, each once even when it has helpers of its own
func running() []Activity {
	var out []Activity
	paths, _ := filepath.Glob(filepath.Join(procDir, "[0-9]*", "cmdline"))
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil || !bytes.Contains(raw, []byte("opencli")) {
			continue
		}
		args := strings.Split(strings.TrimRight(string(raw), "\x00"), "\x00")
		i := slices.IndexFunc(args, func(a string) bool { return filepath.Base(a) == "opencli" })
		if i < 0 {
			continue
		}
		kind, text := activityOf(args[i+1:])
		if text != "" && !slices.ContainsFunc(out, func(a Activity) bool { return a.Text == text }) {
			out = append(out, Activity{Kind: kind, Text: text})
		}
	}
	slices.SortFunc(out, func(a, b Activity) int { return strings.Compare(a.Text, b.Text) })
	return out
}

// addLive fills in what the page of servers shows besides the health check
func (m *Manager) addLive(h *NodeHealth) {
	h.Kernel = readTrim(filepath.Join(procDir, "sys/kernel/osrelease"))
	h.BootID = readTrim(filepath.Join(procDir, "sys/kernel/random/boot_id"))
	h.Uptime = uptimeSeconds()
	h.Conns = webConnections()
	h.Busy = running()
	if m.Backups != nil {
		h.Backup = m.Backups()
	}
	for i, a := range h.Busy {
		// one account has no count, the run over all of them does
		if a.Text == "Backing up accounts" && h.Backup != nil && h.Backup.Running && h.Backup.Accounts > 0 {
			ready := h.Backup.Done + h.Backup.Failed
			h.Busy[i].Text = fmt.Sprintf("Backing up accounts, %d of %d done", ready, h.Backup.Accounts)
			h.Busy[i].Pct = max(1, ready*100/h.Backup.Accounts)
		}
	}
}

// Busiest is the one line a card has room for
func (h NodeHealth) Busiest() *Activity {
	if len(h.Busy) == 0 {
		return nil
	}
	return &h.Busy[0]
}

// Trouble is the worst thing about a server in a few words, tone is bad, warn or empty
func (h NodeHealth) Trouble() (text, tone string) {
	switch {
	case h.Paused:
		return "Paused, left out of lists and settings", ""
	case !h.Online && h.Rebooting:
		return "Rebooting", "busy"
	case !h.Online && h.Left():
		return "Doesn't accept this master any more", "bad"
	case !h.Online && h.OfflineSince.IsZero():
		return "Waiting for the first check", ""
	case !h.Online:
		return "Offline for " + spell(time.Since(h.OfflineSince)), "bad"
	case len(h.Down) > 0:
		return strings.Join(h.Down, ", ") + " down", "bad"
	case h.DiskPct >= 90:
		return fmt.Sprintf("Disk is %d%% full", h.DiskPct), "bad"
	case h.CPUs > 0 && h.Load >= 1.5*float64(h.CPUs):
		return fmt.Sprintf("High load, %.1f on %d cores", h.Load, h.CPUs), "warn"
	case h.DiskPct >= 80:
		return fmt.Sprintf("Disk is %d%% full", h.DiskPct), "warn"
	case h.MemPct >= 90:
		return fmt.Sprintf("Memory is %d%% used", h.MemPct), "warn"
	case h.Backup != nil && h.Backup.Failed > 0 && !h.Backup.Running:
		return fmt.Sprintf("%d of %d backups failed", h.Backup.Failed, h.Backup.Accounts), "warn"
	}
	return "", ""
}

// Left is a server that answers but isn't ours any more, root there can always do that
func (h NodeHealth) Left() bool {
	return !h.Online && (strings.Contains(h.Error, "not a cluster member") || strings.Contains(h.Error, "bad signature") || strings.Contains(h.Error, "for another server"))
}

// spell is a length of time the way people say it
func spell(d time.Duration) string {
	unit := func(n int, name string) string {
		if n == 1 {
			return "1 " + name
		}
		return strconv.Itoa(n) + " " + name + "s"
	}
	switch {
	case d < time.Minute:
		return "under a minute"
	case d < time.Hour:
		return strconv.Itoa(int(d.Minutes())) + " min"
	case d < 48*time.Hour:
		return unit(int(d.Hours()), "hour")
	}
	return unit(int(d.Hours()/24), "day")
}

// UpFor is how long the server runs since its last boot
func (h NodeHealth) UpFor() string {
	if h.Uptime <= 0 {
		return "–"
	}
	return spell(time.Duration(h.Uptime) * time.Second)
}

// LoadPct is the load against the number of cores, for the bar
func (h NodeHealth) LoadPct() int {
	if h.CPUs == 0 {
		return 0
	}
	return min(100, int(h.Load*100/float64(h.CPUs)))
}

// History is the last day of a server in at most points readings, every server keeps its own
func (m *Manager) History(id string, points int) ([]UsagePoint, error) {
	var out []UsagePoint
	err := m.call(id, "usage", points, &out)
	return out, err
}

func thinUsage(rows []json.RawMessage, points int) []UsagePoint {
	out := []UsagePoint{}
	step := 1
	if points > 0 && len(rows) > points {
		step = (len(rows) + points - 1) / points
	}
	for i := 0; i < len(rows); i += step {
		var s struct {
			TS   string `json:"ts"`
			Load struct {
				One string `json:"1m"`
			} `json:"load"`
			CPU int `json:"cpu_pct"`
			Mem struct {
				Pct int `json:"pct"`
			} `json:"mem"`
			Disk int `json:"disk_pct"`
			Conn int `json:"web_conn"`
		}
		if json.Unmarshal(rows[i], &s) != nil {
			continue
		}
		load, _ := strconv.ParseFloat(s.Load.One, 64)
		out = append(out, UsagePoint{TS: s.TS, Load: load, CPU: s.CPU, Mem: s.Mem.Pct, Disk: s.Disk, Conn: s.Conn})
	}
	return out
}
