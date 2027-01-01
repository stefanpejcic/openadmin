package handlers

import (
	"encoding/json"
	"os"
	"strings"
	"syscall"
	"time"
)

// Notification is one line of NotificationsLogPath, written by opencli's lib/notifications.sh as JSON.
type Notification struct {
	ID         string               `json:"id"`
	Time       string               `json:"time"`
	LastSeen   string               `json:"last_seen,omitempty"`
	Count      int                  `json:"count,omitempty"`
	Status     string               `json:"status"`
	Severity   string               `json:"severity"`
	Category   string               `json:"category,omitempty"`
	Source     string               `json:"source,omitempty"`
	Title      string               `json:"title"`
	Message    string               `json:"message"`
	Details    *NotificationDetails `json:"details,omitempty"`
	ResolvedAt string               `json:"resolved_at,omitempty"`
	MutedUntil string               `json:"muted_until,omitempty"`
}

// NotificationDetails is the structured data behind the special renderings on the Notifications page.
type NotificationDetails struct {
	Kind       string             `json:"kind,omitempty"`
	Account    string             `json:"account,omitempty"`
	Percent    float64            `json:"percent,omitempty"`
	UsedMB     int                `json:"used_mb,omitempty"`
	TotalMB    int                `json:"total_mb,omitempty"`
	Processes  string             `json:"processes,omitempty"`
	Partitions string             `json:"partitions,omitempty"`
	Load       string             `json:"load,omitempty"`
	Crashlog   string             `json:"crashlog,omitempty"`
	LogFile    string             `json:"log_file,omitempty"`
	Action     string             `json:"action,omitempty"`
	System     []string           `json:"system,omitempty"`
	Users      []NotificationUser `json:"users,omitempty"`
	// several new IPs of one admin share an entry, newest first
	IPs []NotificationIP `json:"ips,omitempty"`

	// what was going on when there was too much traffic, Did is per IP
	Traffic *NotificationTraffic            `json:"traffic,omitempty"`
	Did     map[string]*NotificationTraffic `json:"did,omitempty"`

	// a disk that reported a problem
	Disk       string `json:"disk,omitempty"`
	Model      string `json:"model,omitempty"`
	Serial     string `json:"serial,omitempty"`
	Type       string `json:"type,omitempty"`
	Size       int64  `json:"size,omitempty"`
	Temp       int64  `json:"temp,omitempty"`
	Hours      int64  `json:"hours,omitempty"`
	BadSectors int64  `json:"bad_sectors,omitempty"`
	Unreadable int64  `json:"unreadable,omitempty"`
	Wear       *int64 `json:"wear,omitempty"`

	// who did it, only for what people do
	Actor *NotificationActor `json:"actor,omitempty"`

	// malicious files of a scan, the rest of them was left in place
	Malicious   int `json:"malicious,omitempty"`
	Quarantined int `json:"quarantined,omitempty"`
	Removed     int `json:"removed,omitempty"`

	// a service that didn't start, Service is its container or systemd unit
	Service   string `json:"service,omitempty"`
	State     string `json:"state,omitempty"`
	ExitCode  *int   `json:"exit_code,omitempty"`
	OOMKilled bool   `json:"oom_killed,omitempty"`
	Error     string `json:"error,omitempty"`
}

// NotificationActor is who started the command, Via is where: openadmin, api, whmcs, panel, terminal, webterminal or cluster
type NotificationActor struct {
	Via  string `json:"via"`
	Name string `json:"name,omitempty"`
	IP   string `json:"ip,omitempty"`
}

type NotificationIP struct {
	IP   string `json:"ip"`
	Time string `json:"time"`
}

type NotificationUser struct {
	Username string   `json:"username"`
	Entries  []string `json:"entries"`
}

// UnmarshalJSON also takes a plain name, malware scans list the accounts that way
func (u *NotificationUser) UnmarshalJSON(b []byte) error {
	if json.Unmarshal(b, &u.Username) == nil {
		return nil
	}
	type plain NotificationUser
	return json.Unmarshal(b, (*plain)(u))
}

func (n Notification) Unread() bool { return n.Status == "unread" }

// parseNotification reads a JSON line, lines from before 2.0.12 ("<date> <time> <STATUS> <title> MESSAGE: <message>") become plain entries
func parseNotification(raw string) Notification {
	if strings.HasPrefix(raw, "{") {
		var n Notification
		if json.Unmarshal([]byte(raw), &n) == nil {
			switch n.Severity {
			case "":
				n.Severity = "info"
			case "error":
				n.Severity = "critical"
			}
			return n
		}
		// details in a form we don't know must not hide the notification itself
		var bare map[string]json.RawMessage
		if json.Unmarshal([]byte(raw), &bare) == nil && bare["details"] != nil {
			delete(bare, "details")
			if again, err := json.Marshal(bare); err == nil {
				return parseNotification(string(again))
			}
		}
	}

	n := Notification{Severity: "info"}
	head, message, _ := strings.Cut(raw, " MESSAGE: ")
	fields := strings.SplitN(head, " ", 4)
	if len(fields) > 1 {
		n.Time = fields[0] + " " + fields[1]
	}
	if len(fields) > 2 {
		n.Status = strings.ToLower(fields[2])
	}
	if len(fields) > 3 {
		n.Title = strings.TrimSpace(fields[3])
	}
	n.Message = message
	return n
}

// how long an acknowledged problem stays quiet, sentinel reports it sooner if it gets worse or comes back after it was resolved
const acknowledgeMutes = 24 * time.Hour

const notificationTimeFormat = "2006-01-02 15:04:05"

// Mutes is whether acknowledging it also silences repeats, only for a problem that lasts, a new login or a reboot is always news
func (n Notification) Mutes() bool {
	if n.ID == "" || !n.Unread() || (n.Severity != "critical" && n.Severity != "warning") {
		return false
	}
	switch {
	case n.Source == resellerNotificationSource, n.Category == "security", n.Category == "action", n.Category == "update", n.Title == "SYSTEM REBOOT!", n.Title == "Rate limit reached":
		return false
	}
	return n.Details == nil || n.Details.Kind != "oom"
}

// markNotificationLineUnread takes back an acknowledge, with its mute
func markNotificationLineUnread(raw string) string {
	var m map[string]json.RawMessage
	if json.Unmarshal([]byte(raw), &m) != nil {
		return strings.Replace(raw, " READ ", " UNREAD ", 1)
	}
	m["status"] = json.RawMessage(`"unread"`)
	delete(m, "muted_until")
	out, err := json.Marshal(m)
	if err != nil {
		return raw
	}
	return string(out)
}

// markNotificationLineRead sets status to read without touching fields this code doesn't know about
func markNotificationLineRead(raw string) string {
	if strings.HasPrefix(raw, "{") {
		var m map[string]json.RawMessage
		if json.Unmarshal([]byte(raw), &m) == nil {
			if parseNotification(raw).Mutes() {
				m["muted_until"], _ = json.Marshal(time.Now().Add(acknowledgeMutes).Format(notificationTimeFormat))
			}
			m["status"] = json.RawMessage(`"read"`)
			if out, err := json.Marshal(m); err == nil {
				return string(out)
			}
		}
	}
	return strings.Replace(raw, " UNREAD ", " READ ", 1)
}

// lockNotifications takes the same flock opencli uses around writes to this log
func lockNotifications(logPath string) func() {
	f, err := os.OpenFile(logPath+".lock", os.O_CREATE|os.O_RDWR, 0644)
	if err != nil {
		return func() {}
	}
	syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
	return func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}
}
