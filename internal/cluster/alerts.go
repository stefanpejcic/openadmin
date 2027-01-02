package cluster

import (
	"bytes"
	"encoding/json"
	"errors"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"openadmin/internal/config"
)

// opencli on a slave leaves its emails and webhooks in the outbox while master_seen is fresh, the master takes and sends them

const maxAlertTake = 100

// Alert is one message for the admin that the master sends for a slave
type Alert struct {
	ID      string          `json:"id"`
	Subject string          `json:"subject"`
	Body    string          `json:"body"`
	Items   json.RawMessage `json:"items"`
}

var notifyConfigPath = "/etc/openpanel/openadmin/config/notifications.ini"

// canSendAlerts is false for a master with no email and no webhook, its slaves go on sending their own then
func canSendAlerts() bool {
	if strings.TrimSpace(config.Load(notifyConfigPath).Get("DEFAULT", "webhook_url", "")) != "" {
		return true
	}
	return strings.Contains(config.Load(config.OpenpanelConfigPath).Get("DEFAULT", "email", ""), "@")
}

func masterSeen(relay bool) {
	path := filepath.Join(Dir, "master_seen")
	if !relay {
		_ = os.Remove(path)
		return
	}
	now := time.Now()
	if os.Chtimes(path, now, now) != nil {
		_ = os.WriteFile(path, nil, 0600)
	}
}

func outboxWaits() bool {
	fi, err := os.Stat(filepath.Join(Dir, "outbox.jsonl"))
	return err == nil && fi.Size() > 0
}

// takeAlerts drops the ones the master sent already and returns the next ones
func takeAlerts(sent []string) ([]Alert, error) {
	lock, err := os.OpenFile(filepath.Join(Dir, "outbox.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	defer func() { _ = lock.Close() }()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return nil, err
	}
	path := filepath.Join(Dir, "outbox.jsonl")
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return []Alert{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []Alert{}
	var keep bytes.Buffer
	for _, line := range bytes.Split(raw, []byte("\n")) {
		var a Alert
		if json.Unmarshal(line, &a) != nil || a.ID == "" || hasString(sent, a.ID) {
			continue
		}
		keep.Write(line)
		keep.WriteByte('\n')
		if len(out) < maxAlertTake {
			out = append(out, a)
		}
	}
	if keep.Len() == 0 {
		return out, os.Remove(path)
	}
	if keep.Len() == len(raw) {
		return out, nil
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, keep.Bytes(), 0600); err != nil {
		return nil, err
	}
	return out, os.Rename(tmp, path)
}

// a var for tests
var relayAlerts = func(name, ip string, items []byte) error {
	cmd := exec.Command("opencli", "sentinel", "--relay="+name, "--relay-ip="+ip)
	cmd.Stdin = bytes.NewReader(items)
	out, err := cmd.Output()
	if err == nil && !strings.Contains(string(out), "Relayed alerts") {
		return errors.New("opencli on this server is too old to send them")
	}
	return err
}

// sendAlertsOf takes the alerts of a slave and sends them as one message, at most one a minute for each server
func (m *Manager) sendAlertsOf(n Node, now time.Time) {
	m.alertMu.Lock()
	if m.alertAt == nil {
		m.alertAt = map[string]time.Time{}
	}
	if now.Sub(m.alertAt[n.ID]) < time.Minute {
		m.alertMu.Unlock()
		return
	}
	m.alertAt[n.ID] = now
	m.alertMu.Unlock()
	var alerts []Alert
	if err := m.rpc(n, "alerts", nil, &alerts); err != nil || len(alerts) == 0 {
		return
	}
	var ids []string
	items := []json.RawMessage{}
	for _, a := range alerts[:min(len(alerts), maxAlertTake)] {
		ids = append(ids, a.ID)
		var own []json.RawMessage
		if json.Unmarshal(a.Items, &own) != nil || len(own) == 0 {
			one, _ := json.Marshal(map[string]string{"severity": "info", "title": a.Subject, "message": a.Body})
			own = []json.RawMessage{one}
		} else if len(own) == 1 {
			// the body can say more than the short message
			var it map[string]any
			if json.Unmarshal(own[0], &it) == nil {
				it["message"] = a.Body
				own[0], _ = json.Marshal(it)
			}
		}
		items = append(items, own...)
	}
	raw, _ := json.Marshal(items)
	if err := relayAlerts(n.Name, hostOnly(n.URL), raw); err != nil {
		log.Printf("cluster: alerts of %s not sent: %v", n.Name, err)
		return
	}
	if err := m.rpc(n, "alerts", ids, nil); err != nil {
		log.Printf("cluster: alerts of %s may be sent twice: %v", n.Name, err)
	}
}
