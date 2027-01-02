package cluster

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	lateWaiting = iota
	lateAnswered
	lateNoAnswer
)

// most a list waits for the other servers, a slower one is still asked and the page gets its rows later, a var for tests
var listWait = 1500 * time.Millisecond

// how long a finished answer waits for the page to come back for it
const lateKept = 20 * time.Second

// latePages are the pages of the other servers for one list, done is closed when everybody answered or ran out of time
type latePages struct {
	id     string
	userID int64
	cancel context.CancelFunc
	done   chan struct{}

	mu    sync.Mutex
	pages []remotePage
	state []int
	left  int
	// ready is when the page was told that it can load again
	ready time.Time
}

func newLatePages(userID int64, pages []remotePage, cancel context.CancelFunc) *latePages {
	l := &latePages{id: randomHex(12), userID: userID, cancel: cancel, done: make(chan struct{}), pages: pages, state: make([]int, len(pages)), left: len(pages)}
	if l.left == 0 {
		close(l.done)
	}
	return l
}

// put without a body and not timed out is a server that has no such page, nothing to tell the admin about
func (l *latePages) put(i int, body []byte, timedOut bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.pages[i].body = body
	l.state[i] = lateAnswered
	if body == nil && timedOut {
		l.state[i] = lateNoAnswer
	}
	if l.left--; l.left == 0 {
		l.cancel()
		close(l.done)
	}
}

// split gives the pages that are here and the names of servers that didn't answer so far
func (l *latePages) split() (kept []remotePage, missing []string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, p := range l.pages {
		if p.body != nil {
			kept = append(kept, p)
		} else if l.state[i] != lateAnswered {
			missing = append(missing, p.name)
		}
	}
	return kept, missing
}

func (l *latePages) finished() bool {
	select {
	case <-l.done:
		return true
	default:
		return false
	}
}

// lateNote is what a merged page says about servers it has no rows of, id is set while they can still answer
type lateNote struct {
	id      string
	missing []string
}

type lateNoteKey struct{}

func lateKey(userID int64, activeID, only, uri string) string {
	return fmt.Sprintf("%d|%s|%s|%s", userID, activeID, only, uri)
}

func (m *Manager) keepLate(key string, l *latePages) {
	m.lateMu.Lock()
	defer m.lateMu.Unlock()
	if m.late == nil {
		m.late = map[string]*latePages{}
	}
	if old := m.late[key]; old != nil {
		old.cancel()
	}
	m.late[key] = l
	time.AfterFunc(mergeFetchTimeout+lateKept, func() {
		m.lateMu.Lock()
		defer m.lateMu.Unlock()
		if m.late[key] == l {
			delete(m.late, key)
		}
	})
}

// takeLate gives the answers a page was told about, once, any other load asks the servers again
func (m *Manager) takeLate(key string) *latePages {
	m.lateMu.Lock()
	defer m.lateMu.Unlock()
	l := m.late[key]
	if l == nil || !l.finished() || l.ready.IsZero() {
		return nil
	}
	delete(m.late, key)
	if time.Since(l.ready) > lateKept {
		return nil
	}
	return l
}

// dropLate is for every change an admin makes, lists read before it are old
func (m *Manager) dropLate(userID int64) {
	m.lateMu.Lock()
	defer m.lateMu.Unlock()
	for key, l := range m.late {
		if l.userID == userID {
			l.cancel()
			delete(m.late, key)
		}
	}
}

// handleLate answers when the slow servers of a list did, or when their time is up
func (m *Manager) handleLate(w http.ResponseWriter, r *http.Request) {
	u := m.sessionUser(r)
	if u == nil || u.Role == "reseller" || !m.IsMaster() {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	id := r.URL.Query().Get("id")
	var found *latePages
	m.lateMu.Lock()
	for _, l := range m.late {
		if l.id == id && l.userID == u.ID {
			found = l
		}
	}
	m.lateMu.Unlock()
	if found == nil {
		http.Error(w, "gone", http.StatusNotFound)
		return
	}
	select {
	case <-found.done:
	case <-r.Context().Done():
		return
	}
	m.lateMu.Lock()
	found.ready = time.Now()
	m.lateMu.Unlock()
	_, missing := found.split()
	if missing == nil {
		missing = []string{}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"missing": missing})
}

// markLate leaves the note for the switcher script, which shows it
func markLate(page []byte, note *lateNote) []byte {
	if len(note.missing) == 0 {
		return page
	}
	names, err := json.Marshal(note.missing)
	if err != nil {
		return page
	}
	tag := `<div hidden data-cluster-late="` + html.EscapeString(note.id) + `" data-servers="` + html.EscapeString(string(names)) + `"></div>`
	at := strings.LastIndex(string(page), "</body>")
	if at < 0 {
		return append(slices.Clone(page), tag...)
	}
	return slices.Concat(page[:at], []byte(tag), page[at:])
}
