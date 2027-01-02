package cluster

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const (
	pendingMax  = 200
	pendingKept = 30 * 24 * time.Hour
)

// neverPending are changes that would surprise somebody days later, or a password that shouldn't wait on the disk
var neverPending = map[string]bool{"/server/root-password": true, "/settings/updates/update_now": true, "/api/docker-tags": true}

// pendingPost is a change for a server that was offline, it's made with the admin's own account there when the server is back
type pendingPost struct {
	Path        string    `json:"path"`
	Query       string    `json:"query,omitempty"`
	ContentType string    `json:"content_type,omitempty"`
	Accept      string    `json:"accept,omitempty"`
	Requested   string    `json:"requested,omitempty"`
	Body        []byte    `json:"body"`
	PlanName    string    `json:"plan_name,omitempty"`
	By          string    `json:"by"`
	At          time.Time `json:"at"`
}

// the server said no itself, asking again later gives the same answer
type answeredError struct{ text string }

func (e answeredError) Error() string { return e.text }

func pendingPath() string { return filepath.Join(Dir, "pending.json") }

func (m *Manager) loadPendingLocked() {
	if m.pending != nil {
		return
	}
	m.pending = map[string][]pendingPost{}
	if raw, err := os.ReadFile(pendingPath()); err == nil {
		_ = json.Unmarshal(raw, &m.pending)
	}
}

func canWait(path string) bool { return !neverPending[path] && !alwaysApplyPaths[path] }

// wait keeps a change until the server is back
func (m *Manager) wait(id string, rr replayRequest, by string) error {
	m.pendingMu.Lock()
	defer m.pendingMu.Unlock()
	m.loadPendingLocked()
	if len(m.pending[id]) >= pendingMax {
		return fmt.Errorf("%d changes wait for it already", pendingMax)
	}
	m.pending[id] = append(m.pending[id], pendingPost{
		Path: rr.path, Query: rr.query, ContentType: rr.contentType, Accept: rr.accept, Requested: rr.requested, Body: rr.body, PlanName: rr.planName, By: by, At: time.Now(),
	})
	return writeJSONFile(pendingPath(), m.pending)
}

// Pending is how many changes wait for a server
func (m *Manager) Pending(id string) int {
	m.pendingMu.Lock()
	defer m.pendingMu.Unlock()
	m.loadPendingLocked()
	return len(m.pending[id])
}

func (m *Manager) dropPending(id string) {
	m.pendingMu.Lock()
	defer m.pendingMu.Unlock()
	m.loadPendingLocked()
	if _, ok := m.pending[id]; ok {
		delete(m.pending, id)
		_ = writeJSONFile(pendingPath(), m.pending)
	}
}

func (m *Manager) firstPending(id string) (pendingPost, bool) {
	m.pendingMu.Lock()
	defer m.pendingMu.Unlock()
	m.loadPendingLocked()
	if len(m.pending[id]) == 0 {
		return pendingPost{}, false
	}
	return m.pending[id][0], true
}

func (m *Manager) donePending(id string) {
	m.pendingMu.Lock()
	defer m.pendingMu.Unlock()
	if len(m.pending[id]) > 0 {
		m.pending[id] = slices.Clone(m.pending[id][1:])
	}
	if len(m.pending[id]) == 0 {
		delete(m.pending, id)
	}
	_ = writeJSONFile(pendingPath(), m.pending)
}

// deliverPending makes the changes a server missed, in the order they were made
func (m *Manager) deliverPending(n Node) {
	if _, busy := m.delivering.LoadOrStore(n.ID, true); busy {
		return
	}
	defer m.delivering.Delete(n.ID)
	done := 0
	var failed []string
	for {
		p, ok := m.firstPending(n.ID)
		if !ok {
			break
		}
		err := m.deliverOne(n, p)
		var said answeredError
		if err != nil && !errors.As(err, &said) {
			log.Printf("cluster: %s is gone again, its changes still wait: %v", n.Name, err)
			break
		}
		if err != nil {
			failed = append(failed, p.Path+": "+err.Error())
		} else {
			done++
		}
		m.donePending(n.ID)
	}
	if done > 0 {
		Notify("Missed changes applied", fmt.Sprintf("%s is back and got %d changes made while it was offline.", n.Name, done), "info")
	}
	if len(failed) > 0 {
		Notify("Missed changes not applied", fmt.Sprintf("%s refused %d changes made while it was offline, sync its settings or make them there. %s", n.Name, len(failed), failed[0]), "warning")
	}
}

func (m *Manager) deliverOne(n Node, p pendingPost) error {
	if time.Since(p.At) > pendingKept {
		return answeredError{"it waited more than 30 days"}
	}
	u, err := m.DB.UserByUsername(p.By)
	if err != nil || !u.IsActive || u.Role == "reseller" {
		return answeredError{"the administrator " + p.By + " can't change it any more"}
	}
	return m.replayOn(n, u, replayRequest{
		path: p.Path, query: p.Query, contentType: p.ContentType, accept: p.Accept, requested: p.Requested, body: p.Body, planName: p.PlanName, ip: m.PublicIP,
	})
}
