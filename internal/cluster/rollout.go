package cluster

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	RolloutFirst   = "first"
	RolloutRest    = "rest"
	RolloutDone    = "done"
	RolloutStopped = "stopped"

	serverWaiting  = "waiting"
	serverUpdating = "updating"
	serverChecking = "checking"
	serverOK       = "ok"
	serverFailed   = "failed"

	rolloutAtOnce = 3
	goodChecks    = 4
	checkLimit    = 10 * time.Minute
	updateLimit   = 90 * time.Minute
	// an update that ends this soon on the old version didn't do anything
	updateStarts = 3 * time.Minute
)

// RolloutServer is one server of an update that goes over the cluster
type RolloutServer struct {
	ID    string    `json:"id"`
	Name  string    `json:"name"`
	State string    `json:"state"`
	Note  string    `json:"note,omitempty"`
	Since time.Time `json:"since,omitzero"`
	Good  int       `json:"good,omitempty"`
}

// Rollout updates one server first, and the others only when that one works
type Rollout struct {
	Target  string           `json:"target"`
	Phase   string           `json:"phase"`
	By      string           `json:"by"`
	Started time.Time        `json:"started"`
	Servers []*RolloutServer `json:"servers"`
}

func (r *Rollout) Active() bool {
	return r != nil && (r.Phase == RolloutFirst || r.Phase == RolloutRest)
}

// StateLabel is the state in words for the page
func (s *RolloutServer) StateLabel() string {
	return map[string]string{serverWaiting: "Waiting", serverUpdating: "Updating", serverChecking: "Checking", serverOK: "Updated", serverFailed: "Failed"}[s.State]
}

// Rollout is a copy of the running or the last one
func (m *Manager) Rollout() *Rollout {
	r := m.State().Rollout
	if r == nil {
		return nil
	}
	c := *r
	c.Servers = nil
	for _, s := range r.Servers {
		one := *s
		c.Servers = append(c.Servers, &one)
	}
	return &c
}

func (m *Manager) healthOf(id string) (NodeHealth, bool) {
	if id == LocalNode {
		return m.localHealth(), true
	}
	return m.nodeHealth(id)
}

// StartRollout begins with first, rest are the others in the order they were picked
func (m *Manager) StartRollout(first string, rest []string, by string) error {
	if !m.IsMaster() {
		return errors.New("only the master can update the cluster")
	}
	target := m.LatestVersion()
	if target == "" {
		return errors.New("the latest version is not known yet, try again in a minute")
	}
	r := &Rollout{Target: target, Phase: RolloutFirst, By: by, Started: time.Now()}
	seen := map[string]bool{}
	for _, id := range append([]string{first}, rest...) {
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		if _, ok := m.liveNodeByID(id); id != LocalNode && !ok {
			return errors.New("unknown server")
		}
		name := m.serverName(id)
		h, ok := m.healthOf(id)
		switch {
		case !ok || !h.Online:
			return fmt.Errorf("%s is offline, leave it out", name)
		case h.Updating:
			return fmt.Errorf("%s is updating already", name)
		case !versionNewer(target, h.Version):
			if id == first {
				return fmt.Errorf("%s runs %s already, pick another server to go first", name, h.Version)
			}
			continue
		}
		r.Servers = append(r.Servers, &RolloutServer{ID: id, Name: name, State: serverWaiting})
	}
	if len(r.Servers) == 0 {
		return errors.New("pick the server that goes first")
	}
	err := m.update(func(s *State) error {
		if s.Rollout.Active() {
			return errors.New("an update of the cluster is running already")
		}
		s.Rollout = r
		return nil
	})
	if err == nil {
		go m.rolloutTick(time.Now())
	}
	return err
}

// StopRollout lets running updates finish and starts no more
func (m *Manager) StopRollout() error {
	return m.update(func(s *State) error {
		if !s.Rollout.Active() {
			return errors.New("no update of the cluster is running")
		}
		c := *s.Rollout
		c.Phase = RolloutStopped
		s.Rollout = &c
		return nil
	})
}

// rolloutTick moves the update on, it goes by what is saved so it continues after the master updated itself
func (m *Manager) rolloutTick(now time.Time) {
	m.rolloutMu.Lock()
	defer m.rolloutMu.Unlock()
	r := m.Rollout()
	if r == nil {
		return
	}
	before := fmt.Sprint(r.Phase, r.states())
	wasActive := r.Active()
	m.stepRollout(r, now)
	if fmt.Sprint(r.Phase, r.states()) == before {
		return
	}
	_ = m.update(func(s *State) error {
		// stopped by the admin meanwhile
		if s.Rollout != nil && s.Rollout.Phase == RolloutStopped && r.Active() {
			r.Phase = RolloutStopped
		}
		s.Rollout = r
		return nil
	})
	if !wasActive || r.Active() {
		return
	}
	if r.Phase == RolloutDone {
		Notify("Cluster updated", fmt.Sprintf("%d servers run OpenPanel %s.", len(r.Servers), r.Target), "info")
		return
	}
	for _, s := range r.Servers {
		if s.State == serverFailed {
			Notify("Cluster update stopped", s.Name+": "+s.Note+" No more servers are updated.", "warning")
			return
		}
	}
}

func (r *Rollout) states() []RolloutServer {
	out := make([]RolloutServer, len(r.Servers))
	for i, s := range r.Servers {
		out[i] = *s
	}
	return out
}

func (m *Manager) stepRollout(r *Rollout, now time.Time) {
	for _, s := range r.Servers {
		if s.State == serverUpdating || s.State == serverChecking {
			m.checkUpdated(r, s, now)
		}
	}
	count := func(states ...string) int {
		n := 0
		for _, s := range r.Servers {
			for _, want := range states {
				if s.State == want {
					n++
				}
			}
		}
		return n
	}
	if !r.Active() {
		return
	}
	if count(serverFailed) > 0 {
		r.Phase = RolloutStopped
		return
	}
	if r.Phase == RolloutFirst && r.Servers[0].State == serverOK {
		r.Phase = RolloutRest
	}
	if count(serverOK) == len(r.Servers) {
		r.Phase = RolloutDone
		return
	}
	limit := rolloutAtOnce
	if r.Phase == RolloutFirst {
		limit = 1
	}
	for i, s := range r.Servers {
		if s.State != serverWaiting || (r.Phase == RolloutFirst && i > 0) || count(serverUpdating, serverChecking) >= limit {
			continue
		}
		s.Since = now
		if err := m.StartUpdate(s.ID); err != nil {
			s.State, s.Note = serverFailed, "the update didn't start, "+strings.TrimSuffix(err.Error(), ".")+"."
			r.Phase = RolloutStopped
			return
		}
		s.State = serverUpdating
	}
}

// checkUpdated looks if a server finished and if it works after that
func (m *Manager) checkUpdated(r *Rollout, s *RolloutServer, now time.Time) {
	h, ok := m.healthOf(s.ID)
	spent := now.Sub(s.Since)
	if s.State == serverUpdating {
		switch {
		case ok && h.Online && !h.Updating && !versionNewer(r.Target, h.Version):
			s.State, s.Since, s.Good = serverChecking, now, 0
		case ok && h.Online && !h.Updating && spent > updateStarts:
			s.State, s.Note = serverFailed, "the update ended but it still runs "+h.Version+"."
		case spent > updateLimit:
			s.State, s.Note = serverFailed, "the update didn't finish in "+spell(updateLimit)+"."
		}
		return
	}
	if ok && h.Online && len(h.Down) == 0 {
		s.Note = ""
		if s.Good++; s.Good >= goodChecks {
			s.State, s.Since = serverOK, now
		}
		return
	}
	s.Good = 0
	s.Note = "it doesn't answer after the update."
	if ok && h.Online {
		s.Note = strings.Join(h.Down, ", ") + " doesn't run after the update."
	}
	if spent > checkLimit {
		s.State = serverFailed
	}
}
