// What is going on now, read only for the one notification that is open and only when the page asks for it.

package handlers

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"openadmin/internal/activity"
)

const (
	notifNowTimeout = 4 * time.Second
	notifNowLines   = 10
	// a change is written to the activity log when its request ends, the notification comes from a command that it ran
	notifActorWindow = 2 * time.Minute
	notifTail        = 256 << 10
)

// vars so tests never touch podman, systemctl or /proc
var (
	notifNowRun = func(ctx context.Context, name string, args ...string) string {
		out, _ := exec.CommandContext(ctx, name, args...).CombinedOutput()
		return strings.TrimSpace(string(out))
	}
	notifNowLookup = func(ctx context.Context, host string) ([]string, error) {
		return net.DefaultResolver.LookupHost(ctx, host)
	}
	notifLoadavg       = "/proc/loadavg"
	notifRebootFile    = "/var/run/reboot-required"
	notifNowRunningOne sync.Mutex
)

// units of OpenPanel's helpers come from the log, nothing else may get into the command
var notifUnitRe = regexp.MustCompile(`^openpanel[A-Za-z0-9@._-]*\.(?:service|socket)$`)

type notifNowLine struct {
	Name string `json:"name"`
	Text string `json:"text"`
	Tone string `json:"tone,omitempty"` // ok or bad
}

type notifNow struct {
	Lines []notifNowLine `json:"lines"`
	Log   string         `json:"log,omitempty"`
}

func (n *notifNow) add(name, text, tone string) {
	n.Lines = append(n.Lines, notifNowLine{name, text, tone})
}

// notifNowKind is what can be read for a notification, empty when there's nothing
func notifNowKind(n Notification) string {
	t := strings.TrimSpace(n.Title)
	if s, ok := notifServiceOf(t); ok {
		if s.Container != "" || s.Unit != "" || n.Details != nil && notifUnitRe.MatchString(n.Details.Service) {
			return "service"
		}
		return ""
	}
	switch {
	case n.Source == resellerNotificationSource:
		return ""
	case t == "Mail delivery problems" && strings.Contains(n.Message, "is not running"):
		return "service"
	case t == "Running out of Disk Space!":
		return "disk"
	case t == "High Memory Usage!", strings.Contains(t, "SWAP"):
		return "memory"
	case t == "High CPU Usage!", t == "High System Load!":
		return "load"
	case t == "Reboot required":
		return "reboot"
	case strings.Contains(t, " does not resolve to "):
		return "dns"
	case notifActorMissing(n):
		return "actor"
	}
	return ""
}

// notifActorMissing is true when a person did it but the notification doesn't say who, or only that it was done in OpenPanel
func notifActorMissing(n Notification) bool {
	if n.Details != nil && n.Details.Actor != nil && (n.Details.Actor.Via != "panel" || n.Details.Actor.Name != "") {
		return false
	}
	if n.Source == "user_quota" || len(quotedValues(n.Message)) == 0 {
		return false
	}
	for _, p := range []string{"user_", "domains_", "ftp_", "admin_", "reseller_", "waf"} {
		if strings.HasPrefix(n.Source, p) {
			return true
		}
	}
	return false
}

// ServeNow handles GET /notifications/now/{line_number}, for administrators only
func (n *Notifications) ServeNow(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	entries, err := readNotificationsOf(NotificationsLogPath)
	line, _ := strconv.Atoi(r.PathValue("line_number"))
	if err != nil || line < 1 || line > len(entries) {
		writeJSONError(w, http.StatusNotFound, "Notification not found")
		return
	}
	e := entries[line-1]
	// a new one may have come in since the page was opened
	if id := r.URL.Query().Get("id"); id != "" && e.ID != id {
		found := false
		for _, x := range entries {
			if x.ID == id {
				e, found = x, true
				break
			}
		}
		if !found {
			writeJSONError(w, http.StatusNotFound, "Notification not found")
			return
		}
	}
	// one at a time, going through the list fast must not start a pile of podman commands
	if !notifNowRunningOne.TryLock() {
		writeJSONError(w, http.StatusTooManyRequests, "Another check is running, try again in a few seconds")
		return
	}
	defer notifNowRunningOne.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), notifNowTimeout)
	defer cancel()
	writeJSON(w, readNotifNow(ctx, e))
}

func readNotifNow(ctx context.Context, n Notification) notifNow {
	out := notifNow{Lines: []notifNowLine{}}
	switch notifNowKind(n) {
	case "service":
		out.service(ctx, n)
	case "disk":
		var st syscall.Statfs_t
		if syscall.Statfs("/", &st) == nil && st.Blocks > 0 {
			used, free := st.Blocks-st.Bfree, st.Bavail
			pct := int((used*100 + used + free - 1) / (used + free))
			tone := "ok"
			if n.Details != nil && float64(pct) >= n.Details.Percent && n.Details.Percent > 0 || pct >= 95 {
				tone = "bad"
			}
			out.add("Disk", fmt.Sprintf("%d%% used, %.1f GB free", pct, float64(free)*float64(st.Bsize)/(1<<30)), tone)
		}
	case "memory":
		m := readMemInfo()
		if m["MemTotal"] > 0 {
			out.add("Memory", fmt.Sprintf("%d%% used, %.1f GB available", 100-100*m["MemAvailable"]/m["MemTotal"], float64(m["MemAvailable"])/(1<<30)), "")
		}
		if m["SwapTotal"] > 0 {
			out.add("Swap", fmt.Sprintf("%d%% used of %.1f GB", 100-100*m["SwapFree"]/m["SwapTotal"], float64(m["SwapTotal"])/(1<<30)), "")
		}
	case "load":
		raw, _ := os.ReadFile(notifLoadavg)
		if f := strings.Fields(string(raw)); len(f) >= 3 {
			out.add("Load", strings.Join(f[:3], ", ")+" in the last 1, 5 and 15 minutes", "")
		}
	case "reboot":
		if _, err := os.Stat(notifRebootFile); err == nil {
			out.add("Restart", "Still needed", "bad")
		} else if k := notifKernelRe.FindStringSubmatch(n.Message); k != nil {
			if running := notifNowRun(ctx, "uname", "-r"); running == strings.TrimSuffix(k[1], ".") {
				out.add("Restart", "Still needed, running "+running, "bad")
			} else {
				out.add("Restart", "Already done, running "+running, "ok")
			}
		}
	case "dns":
		host, want, _ := strings.Cut(strings.TrimSpace(n.Title), " does not resolve to ")
		ips, err := notifNowLookup(ctx, host)
		switch {
		case err != nil || len(ips) == 0:
			out.add(host, "Has no address", "bad")
		case strings.Contains(" "+strings.Join(ips, " ")+" ", " "+want+" "):
			out.add(host, "Points to "+want+" now", "ok")
		default:
			out.add(host, "Still points to "+strings.Join(ips, ", "), "bad")
		}
	case "actor":
		if text := findNotifActor(n); text != "" {
			out.add("In the activity log", text, "")
		}
	}
	return out
}

var notifKernelRe = regexp.MustCompile(`running (\S+?)\.?(?:\s|$)`)

// service says if it runs now, its log is read only when it doesn't
func (out *notifNow) service(ctx context.Context, n Notification) {
	s, ok := notifServiceOf(strings.TrimSpace(n.Title))
	if !ok {
		s = notifService{Name: "The mail server", Container: "openadmin_mailserver"}
	}
	if s.Container != "" {
		f := strings.SplitN(notifNowRun(ctx, "podman", "inspect", "--type", "container", "--format", "{{.State.Status}}|{{.State.ExitCode}}|{{.State.OOMKilled}}|{{.State.StartedAt.Unix}}|{{.State.Error}}", s.Container), "|", 5)
		switch {
		case ctx.Err() != nil:
			out.add(s.Name, "Podman didn't answer in time", "bad")
			return
		case len(f) != 5:
			out.add(s.Name, "The container doesn't exist", "bad")
			return
		case f[0] == "running":
			text := "Runs"
			if sec, err := strconv.ParseInt(f[3], 10, 64); err == nil && sec > 0 {
				text += ", started " + humanizeAgo(time.Unix(sec, 0), time.Now())
			}
			out.add(s.Name, text, "ok")
			return
		}
		if f[0] == "created" {
			out.add(s.Name, "Was made but never started", "bad")
			// the alert shows the same error already, unless it changed
			if e := cleanNotifLog(f[4]); n.Details == nil || e != n.Details.Error {
				out.Log = e
			}
			return
		}
		code, _ := strconv.Atoi(f[1])
		out.add(s.Name, "Doesn't run, exit code "+f[1]+": "+exitMeaning(code, f[2] == "true"), "bad")
		out.Log = cleanNotifLog(notifNowRun(ctx, "podman", "logs", "--tail", strconv.Itoa(notifNowLines), s.Container))
		return
	}
	unit := s.Unit
	if unit == "" {
		unit = n.Details.Service
	}
	state := notifNowRun(ctx, "systemctl", "is-active", unit)
	if state == "active" {
		out.add(s.Name, "Runs", "ok")
		return
	}
	if state = firstLine(state); len(state) > 40 || state == "" {
		state = "unknown"
	}
	out.add(s.Name, "Doesn't run ("+state+")", "bad")
	out.Log = cleanNotifLog(notifNowRun(ctx, "journalctl", "-u", unit, "-n", strconv.Itoa(notifNowLines), "--no-pager", "-o", "short-iso"))
}

// tailOf reads at most the last notifTail bytes, the first line may be cut in half
func tailOf(path string) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	if info, err := f.Stat(); err == nil && info.Size() > notifTail {
		_, _ = f.Seek(-notifTail, io.SeekEnd)
	}
	raw, _ := io.ReadAll(io.LimitReader(f, notifTail))
	return strings.Split(string(raw), "\n")
}

// findNotifActor looks in the activity logs for the same account or domain around the time of the notification
func findNotifActor(n Notification) string {
	at, err := time.ParseInLocation(notificationTimeFormat, n.Time, time.Local)
	names := quotedValues(n.Message)
	if err != nil || len(names) == 0 {
		return ""
	}
	best, text := notifActorWindow+1, ""
	look := func(stamp, line, show string) {
		ts, err := time.ParseInLocation(notificationTimeFormat, stamp, time.Local)
		if err != nil {
			return
		}
		if d := ts.Sub(at).Abs(); d < best && hasWord(line, names[0]) {
			best, text = d, show
		}
	}
	files, _ := filepath.Glob(filepath.Join(activity.Dir, "*.log"))
	for _, f := range files {
		// nothing was written to it since, so it can't have the line
		if info, err := os.Stat(f); err != nil || info.ModTime().Before(at.Add(-notifActorWindow)) {
			continue
		}
		who := strings.TrimSuffix(filepath.Base(f), ".log")
		for _, l := range tailOf(f) {
			if p := strings.SplitN(l, "  ", 3); len(p) == 3 {
				look(p[0], p[2], who+" · "+p[1]+" · "+p[2])
			}
		}
	}
	if text != "" {
		return text
	}
	// what users do in OpenPanel is in their own log, the account is one of the names
	for _, name := range names {
		if !transferAccountNameRe.MatchString(name) || strings.HasPrefix(name, ".") {
			continue
		}
		for _, l := range tailOf(filepath.Join(CombinedActivityLogsDir, name, "activity.log")) {
			if len(l) > 21 {
				look(l[:19], l, strings.Join(strings.Fields(l[19:]), " "))
			}
		}
	}
	return text
}

// hasWord is Contains for a whole name, "bob" isn't in "bobby"
func hasWord(s, word string) bool {
	part := func(c byte) bool {
		return c == '-' || c == '_' || c == '.' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
	}
	for from := 0; word != ""; {
		i := strings.Index(s[from:], word)
		if i < 0 {
			return false
		}
		i += from
		end := i + len(word)
		if (i == 0 || !part(s[i-1])) && (end == len(s) || !part(s[end]) || s[end] == '.' && (end+1 == len(s) || !part(s[end+1]))) {
			return true
		}
		from = i + 1
	}
	return false
}

var (
	notifSecretURLRe = regexp.MustCompile(`(\w+://[^\s:/@]*):[^\s@]+@`)
	notifSecretHdrRe = regexp.MustCompile(`(?i)\b((?:bearer|basic)\s+)[\w.~+/=-]{8,}`)
	notifSecretKVRe  = regexp.MustCompile(`(?i)([\w-]*(?:passw(?:or)?d|passphrase|pwd|secret|token|api[_-]?key|private[_-]?key|license[_-]?key)["']?\s*(?:[:=]>?|\bis\b)\s*)("[^"]*"|'[^']*'|[^\s,;]+)`)
	notifSecretKeyRe = regexp.MustCompile(`\b(?:eyJ[\w-]{10,}\.[\w.-]+|enterprise-[\w-]+)`)
)

// cleanNotifLog hides passwords, tokens and keys, opencli does the same before it writes a log into a notification, older ones weren't cleaned
func cleanNotifLog(s string) string {
	s = notifSecretURLRe.ReplaceAllString(s, "$1:***@")
	s = notifSecretHdrRe.ReplaceAllString(s, "$1***")
	s = notifSecretKVRe.ReplaceAllString(s, "$1***")
	s = emailAnsiRe.ReplaceAllString(notifSecretKeyRe.ReplaceAllString(s, "***"), "")
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		if r := []rune(l); len(r) > 400 {
			lines[i] = string(r[:400]) + "..."
		}
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

func (r notificationRow) NowHref() string {
	if notifNowKind(r.Notification) == "" {
		return ""
	}
	return "/notifications/now/" + strconv.Itoa(r.Index) + "?id=" + url.QueryEscape(r.ID)
}
