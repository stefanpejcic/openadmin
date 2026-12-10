// CrowdSec page: install, status, sharing switch, blocked IPs and recent detections.
package handlers

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/webtemplates"
)

// CrowdSec bundles the /security/crowdsec handlers.
type CrowdSec struct {
	Sessions *auth.Manager
}

var (
	CrowdSecInstallLogPath = "/tmp/openpanel_crowdsec_install.log"
	CrowdSecInstallPIDFile = "/tmp/openpanel_crowdsec_install.pid"
)

// crowdsecRun runs a command and returns its stdout, swapped out in tests
var crowdsecRun = func(ctx context.Context, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, name, args...).Output()
	return string(out), err
}

var crowdsecInstallRun = func() error {
	pid, err := startDetached("openpanel-crowdsec-install", CrowdSecInstallLogPath, []string{"timeout", "1800s", "opencli", "crowdsec", "install"})
	if err != nil {
		return err
	}
	return os.WriteFile(CrowdSecInstallPIDFile, []byte(strconv.Itoa(pid)), 0644)
}

func crowdsecInstallRunning() bool {
	raw, err := os.ReadFile(CrowdSecInstallPIDFile)
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	return err == nil && processAlive(pid)
}

// CrowdSecStatus is what opencli crowdsec status --json prints
type CrowdSecStatus struct {
	Installed        bool   `json:"installed"`
	Running          bool   `json:"running"`
	BouncerRunning   bool   `json:"bouncer_running"`
	Registered       bool   `json:"registered"`
	Sharing          bool   `json:"sharing"`
	Version          string `json:"version"`
	BlockedLocal     int    `json:"blocked_local"`
	BlockedCommunity int    `json:"blocked_community"`
}

func crowdsecStatus(ctx context.Context) CrowdSecStatus {
	var st CrowdSecStatus
	out, err := crowdsecRun(ctx, "opencli", "crowdsec", "status", "--json")
	if err == nil {
		_ = json.Unmarshal([]byte(out), &st)
	}
	return st
}

// CrowdSecBan is one active ban
type CrowdSecBan struct {
	IP      string
	Reason  string
	Origin  string
	Country string
	Network string
	Expires string
	Created string
}

// CrowdSecAlert is one detection, banned or not
type CrowdSecAlert struct {
	IP      string
	Reason  string
	Country string
	Network string
	Events  int
	Created string
	Banned  bool
}

type crowdsecAlertJSON struct {
	CreatedAt   string `json:"created_at"`
	Kind        string `json:"kind"`
	Scenario    string `json:"scenario"`
	EventsCount int    `json:"events_count"`
	Source      struct {
		Value  string `json:"value"`
		Cn     string `json:"cn"`
		AsName string `json:"as_name"`
	} `json:"source"`
	Decisions []struct {
		Duration string `json:"duration"`
		Origin   string `json:"origin"`
		Scenario string `json:"scenario"`
		Type     string `json:"type"`
		Value    string `json:"value"`
	} `json:"decisions"`
}

// crowdsecurity/http-probing reads better as http-probing
func crowdsecReason(s string) string {
	if i := strings.Index(s, "/"); i >= 0 && !strings.Contains(s, " ") {
		return s[i+1:]
	}
	return s
}

func crowdsecWhen(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return s
	}
	return t.UTC().Format("2006-01-02 15:04")
}

// 3h59m12.5s -> 3h59m, the seconds only add noise
func crowdsecLeft(s string) string {
	d, err := time.ParseDuration(s)
	if err != nil {
		return s
	}
	if d <= 0 {
		return "expired"
	}
	if d < time.Minute {
		return "under a minute"
	}
	d = d.Truncate(time.Minute)
	h, m := int(d.Hours()), int(d.Minutes())%60
	switch {
	case h >= 48:
		return strconv.Itoa(h/24) + "d " + strconv.Itoa(h%24) + "h"
	case h > 0:
		return strconv.Itoa(h) + "h " + strconv.Itoa(m) + "m"
	}
	return strconv.Itoa(m) + "m"
}

// CrowdSecListCount is how many IPs one community or subscribed list blocks for one attack type
type CrowdSecListCount struct {
	Reason string
	Source string
	Count  int
}

// crowdsecListCounts sums the pulled blocklists by attack type, the IPs themselves are too many to list
func crowdsecListCounts(ctx context.Context) []CrowdSecListCount {
	out, err := crowdsecRun(ctx, "cscli", "metrics", "show", "decisions", "-o", "json")
	if err != nil {
		return nil
	}
	var m struct {
		Decisions map[string]map[string]map[string]int `json:"decisions"`
	}
	if json.Unmarshal([]byte(out), &m) != nil {
		return nil
	}
	var rows []CrowdSecListCount
	for reason, origins := range m.Decisions {
		for origin, types := range origins {
			if origin != "CAPI" && origin != "lists" {
				continue
			}
			n := 0
			for _, c := range types {
				n += c
			}
			if n == 0 {
				continue
			}
			src := "Community blocklist"
			if origin == "lists" {
				src = "Subscribed blocklist"
			}
			rows = append(rows, CrowdSecListCount{Reason: crowdsecReason(reason), Source: src, Count: n})
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Count != rows[j].Count {
			return rows[i].Count > rows[j].Count
		}
		return rows[i].Reason < rows[j].Reason
	})
	return rows
}

// crowdsecBans lists bans made on this server, the community blocklist is too long to show
func crowdsecBans(ctx context.Context) []CrowdSecBan {
	out, err := crowdsecRun(ctx, "cscli", "decisions", "list", "-o", "json")
	if err != nil {
		return nil
	}
	var alerts []crowdsecAlertJSON
	if json.Unmarshal([]byte(out), &alerts) != nil {
		return nil
	}
	bans := []CrowdSecBan{}
	for _, a := range alerts {
		for _, d := range a.Decisions {
			if d.Type != "ban" || strings.HasPrefix(d.Duration, "-") {
				continue
			}
			bans = append(bans, CrowdSecBan{
				IP:      d.Value,
				Reason:  crowdsecReason(d.Scenario),
				Origin:  d.Origin,
				Country: a.Source.Cn,
				Network: a.Source.AsName,
				Expires: crowdsecLeft(d.Duration),
				Created: crowdsecWhen(a.CreatedAt),
			})
		}
	}
	sort.SliceStable(bans, func(i, j int) bool { return bans[i].Created > bans[j].Created })
	return bans
}

func crowdsecAlerts(ctx context.Context) []CrowdSecAlert {
	out, err := crowdsecRun(ctx, "cscli", "alerts", "list", "-l", "25", "-o", "json")
	if err != nil {
		return nil
	}
	var alerts []crowdsecAlertJSON
	if json.Unmarshal([]byte(out), &alerts) != nil {
		return nil
	}
	rows := []CrowdSecAlert{}
	for _, a := range alerts {
		// the community blocklist pull has no single source, and manual blocks aren't attacks
		if a.Source.Value == "" || a.Kind == "cscli" {
			continue
		}
		rows = append(rows, CrowdSecAlert{
			IP:      a.Source.Value,
			Reason:  crowdsecReason(a.Scenario),
			Country: a.Source.Cn,
			Network: a.Source.AsName,
			Events:  a.EventsCount,
			Created: crowdsecWhen(a.CreatedAt),
			Banned:  len(a.Decisions) > 0,
		})
	}
	return rows
}

// what the ban form offers, cscli takes hours
var crowdsecDurations = map[string]string{"4h": "4h", "24h": "24h", "7d": "168h", "30d": "720h"}

var crowdsecReasonRE = regexp.MustCompile(`[^A-Za-z0-9 ._:/-]`)

func crowdsecValidTarget(v string) (flag string, ok bool) {
	if net.ParseIP(v) != nil {
		return "--ip", true
	}
	if _, _, err := net.ParseCIDR(v); err == nil {
		return "--range", true
	}
	return "", false
}

// the server's own addresses, swapped out in tests
var crowdsecServerIPs = func() []net.IP {
	var ips []net.IP
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			ips = append(ips, n.IP)
		}
	}
	return ips
}

// crowdsecUnsafeBan says why a block would hurt the server itself, the bouncer drops these on input so loopback or a huge range takes the panel down
func crowdsecUnsafeBan(target string, clients ...net.IP) string {
	var n *net.IPNet
	if ip := net.ParseIP(target); ip != nil {
		bits := 128
		if ip.To4() != nil {
			ip, bits = ip.To4(), 32
		}
		n = &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)}
	} else if _, parsed, err := net.ParseCIDR(target); err == nil {
		n = parsed
	} else {
		return "Enter a valid IP address or range, for example 203.0.113.5 or 203.0.113.0/24."
	}
	ones, bits := n.Mask.Size()
	if (bits == 32 && ones < 16) || (bits == 128 && ones < 32) {
		return "That range is too big to block from here. The largest allowed is /16 for IPv4 and /32 for IPv6."
	}
	if n.IP.IsLoopback() || n.IP.IsPrivate() || n.IP.IsLinkLocalUnicast() || n.IP.IsUnspecified() || n.IP.IsMulticast() ||
		n.Contains(net.ParseIP("127.0.0.1")) || n.Contains(net.ParseIP("::1")) {
		return "Local and private addresses can't be blocked, the server and its containers use them to talk to each other."
	}
	for _, client := range clients {
		if client != nil && n.Contains(client) {
			return "That is the address you are connected from, blocking it would lock you out."
		}
	}
	for _, ip := range crowdsecServerIPs() {
		if n.Contains(ip) {
			return "That includes this server's own address."
		}
	}
	return ""
}

func crowdsecRemoteIP(r *http.Request) net.IP {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return net.ParseIP(host)
}

func (cs *CrowdSec) action(ctx context.Context, r *http.Request) (msg string, ok bool) {
	switch strings.TrimSpace(r.PostFormValue("action")) {
	case "ban":
		target := strings.TrimSpace(r.PostFormValue("ip"))
		flag, valid := crowdsecValidTarget(target)
		if !valid {
			return "Enter a valid IP address or range, for example 203.0.113.5 or 203.0.113.0/24.", false
		}
		// the header address and the real socket one, a direct connection can fake the headers
		if why := crowdsecUnsafeBan(target, net.ParseIP(clientIP(r)), crowdsecRemoteIP(r)); why != "" {
			return why, false
		}
		dur, has := crowdsecDurations[r.PostFormValue("duration")]
		if !has {
			dur = "4h"
		}
		reason := strings.TrimSpace(crowdsecReasonRE.ReplaceAllString(r.PostFormValue("reason"), ""))
		if len(reason) > 80 {
			reason = reason[:80]
		}
		if reason == "" {
			reason = "blocked from OpenAdmin"
		}
		if _, err := crowdsecRun(ctx, "cscli", "decisions", "add", flag, target, "--duration", dur, "--reason", reason); err != nil {
			return "Could not block " + target + ".", false
		}
		return "Blocked " + target + ". The firewall picks it up within 10 seconds.", true
	case "unban":
		target := strings.TrimSpace(r.PostFormValue("ip"))
		flag, valid := crowdsecValidTarget(target)
		if !valid {
			return "That is not a valid IP address or range.", false
		}
		// only this server's own bans, blocklist entries would come back with the next pull anyway
		for _, origin := range []string{"crowdsec", "cscli"} {
			if _, err := crowdsecRun(ctx, "cscli", "decisions", "delete", flag, target, "--origin", origin); err != nil {
				return "Could not unblock " + target + ".", false
			}
		}
		return "Unblocked " + target + ". If it is also on a CrowdSec blocklist it stays blocked, add it to the CSF allow list to let it through.", true
	case "sharing":
		v := r.PostFormValue("sharing")
		if v != "on" && v != "off" {
			return "Unknown sharing value.", false
		}
		if _, err := crowdsecRun(ctx, "opencli", "crowdsec", "sharing", v); err != nil {
			return "Could not change sharing.", false
		}
		if v == "on" {
			return "Sharing is on. Attacker IPs seen on this server are reported to CrowdSec.", true
		}
		return "Sharing is off. Nothing is reported to CrowdSec.", true
	case "start":
		if _, err := crowdsecRun(ctx, "opencli", "crowdsec", "start"); err != nil {
			return "Could not start CrowdSec.", false
		}
		return "CrowdSec started.", true
	case "refresh":
		if _, err := crowdsecRun(ctx, "opencli", "crowdsec", "refresh"); err != nil {
			return "Could not refresh CrowdSec.", false
		}
		return "Copied the CSF allow list and the server's own IPs into CrowdSec.", true
	}
	return "Unknown action.", false
}

// ServeCrowdSec handles GET/POST /security/crowdsec.
func (cs *CrowdSec) ServeCrowdSec(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		msg, ok := cs.action(r.Context(), r)
		kind := "success"
		if !ok {
			kind = "error"
		}
		_ = auth.AddFlash(w, r, cs.Sessions, msg, kind)
		http.Redirect(w, r, "/security/crowdsec", http.StatusSeeOther)
		return
	}

	st := crowdsecStatus(r.Context())
	if r.URL.Query().Get("output") == "json" {
		writeJSON(w, st)
		return
	}
	if !st.Installed {
		_ = webtemplates.Render(w, "security_crowdsec_not_installed.html", mergeChrome(map[string]any{
			"Installing": crowdsecInstallRunning(),
			"CSRFToken":  csrf.Token(r),
		}, r, "CrowdSec (Not Installed)"))
		return
	}
	var bans []CrowdSecBan
	var alerts []CrowdSecAlert
	var lists []CrowdSecListCount
	if st.Running {
		bans = crowdsecBans(r.Context())
		alerts = crowdsecAlerts(r.Context())
		lists = crowdsecListCounts(r.Context())
	}
	_ = webtemplates.Render(w, "security_crowdsec.html", mergeChrome(map[string]any{
		"Status":    st,
		"Bans":      bans,
		"Alerts":    alerts,
		"Lists":     lists,
		"CSRFToken": csrf.Token(r),
		"Flashes":   auth.PopFlashes(w, r, cs.Sessions),
	}, r, "CrowdSec"))
}

// ServeCrowdSecInstall handles POST /security/crowdsec/install.
func (cs *CrowdSec) ServeCrowdSecInstall(w http.ResponseWriter, r *http.Request) {
	if crowdsecInstallRunning() {
		writeJSONStatus(w, http.StatusConflict, map[string]interface{}{"success": false, "error": "CrowdSec installation is already running."})
		return
	}
	if crowdsecStatus(r.Context()).Installed {
		writeJSONStatus(w, http.StatusConflict, map[string]interface{}{"success": false, "error": "CrowdSec is already installed."})
		return
	}
	if err := crowdsecInstallRun(); err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]interface{}{"success": false, "error": "Failed to start the installation. Details: " + err.Error()})
		return
	}
	writeJSON(w, map[string]interface{}{"success": true})
}

// ServeCrowdSecInstallStatus handles GET /security/crowdsec/install/status.
func (cs *CrowdSec) ServeCrowdSecInstallStatus(w http.ResponseWriter, r *http.Request) {
	output := ""
	if raw, err := os.ReadFile(CrowdSecInstallLogPath); err == nil {
		output = string(raw)
	}
	status := "idle"
	if crowdsecInstallRunning() {
		status = "running"
	} else if _, err := os.Stat(CrowdSecInstallPIDFile); err == nil {
		status = "finished"
	}
	writeJSON(w, map[string]interface{}{"status": status, "output": output, "installed": crowdsecStatus(r.Context()).Installed})
}
