package cluster

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const uptimeDays = 30

// dayUp is how many checks of a server worked that day, a server can't measure its own outages so the master does
type dayUp struct {
	OK  int `json:"ok"`
	All int `json:"all"`
}

func uptimePath() string { return filepath.Join(Dir, "uptime.json") }

func (m *Manager) loadUptimeLocked() {
	if m.uptime != nil {
		return
	}
	m.uptime = map[string]map[string]*dayUp{}
	if raw, err := os.ReadFile(uptimePath()); err == nil {
		_ = json.Unmarshal(raw, &m.uptime)
	}
}

// countUptime adds one check of every server, the file is written every few minutes and not each time
func (m *Manager) countUptime(fresh map[string]NodeHealth, now time.Time) {
	m.uptimeMu.Lock()
	defer m.uptimeMu.Unlock()
	// checks come closer together while somebody watches, that would count those minutes more than others
	if now.Sub(m.uptimeAt) < 25*time.Second {
		return
	}
	m.uptimeAt = now
	m.loadUptimeLocked()
	day, oldest := now.Format("2006-01-02"), now.AddDate(0, 0, -uptimeDays).Format("2006-01-02")
	for id, h := range fresh {
		if m.uptime[id] == nil {
			m.uptime[id] = map[string]*dayUp{}
		}
		d := m.uptime[id][day]
		if d == nil {
			d = &dayUp{}
			m.uptime[id][day] = d
			for k := range m.uptime[id] {
				if k <= oldest {
					delete(m.uptime[id], k)
				}
			}
		}
		d.All++
		if h.Online {
			d.OK++
		}
	}
	if now.Sub(m.uptimeSaved) >= 5*time.Minute {
		m.uptimeSaved = now
		_ = writeJSONFile(uptimePath(), m.uptime)
	}
}

// UptimeDay is one bar of the 30, Tone is ok, bad or none for a day without checks
type UptimeDay struct{ Day, Tone, Title string }

// Uptime is the last 30 days of a server, pct is empty while there's nothing to count
func (m *Manager) Uptime(id string, now time.Time) (days []UptimeDay, pct string) {
	m.uptimeMu.Lock()
	defer m.uptimeMu.Unlock()
	m.loadUptimeLocked()
	ok, all := 0, 0
	for i := uptimeDays - 1; i >= 0; i-- {
		t := now.AddDate(0, 0, -i)
		u := UptimeDay{Day: t.Format("2 Jan"), Tone: "none", Title: t.Format("2 Jan") + ": no data"}
		if d := m.uptime[id][t.Format("2006-01-02")]; d != nil && d.All > 0 {
			ok, all = ok+d.OK, all+d.All
			u.Tone, u.Title = "ok", u.Day+": online all day"
			if d.OK < d.All {
				u.Tone, u.Title = "bad", fmt.Sprintf("%s: online %s", u.Day, percent(d.OK, d.All))
			}
		}
		days = append(days, u)
	}
	if all > 0 {
		pct = percent(ok, all)
	}
	return days, pct
}

// percent never rounds an outage up to 100%
func percent(ok, all int) string {
	if ok == all {
		return "100%"
	}
	return fmt.Sprintf("%.2f%%", float64(ok*10000/all)/100)
}
