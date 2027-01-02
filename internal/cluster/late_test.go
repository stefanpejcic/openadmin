package cluster

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"openadmin/internal/admindb"
)

const lateTable = `<html><head></head><body><main id="no_margin_for_iframe"><table id="t"><thead><tr><th>Name</th><th>Plan</th></tr></thead><tbody><tr><td>ROW</td><td>x</td></tr></tbody></table></main></body></html>`

func lateSlave(t *testing.T, id, name string, answer http.HandlerFunc) Node {
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_cluster/sso" {
			http.SetCookie(w, &http.Cookie{Name: "OPENADMIN", Value: "x"})
			w.WriteHeader(http.StatusNoContent)
			return
		}
		answer(w, r)
	}))
	t.Cleanup(s.Close)
	sum := sha256.Sum256(s.Certificate().RawSubjectPublicKeyInfo)
	return Node{ID: id, Name: name, URL: s.URL, SPKI: hex.EncodeToString(sum[:])}
}

func TestSlowServerDoesNotHoldUpTheList(t *testing.T) {
	Dir = t.TempDir()
	old := listWait
	listWait = 300 * time.Millisecond
	t.Cleanup(func() { listWait = old })
	release := make(chan struct{})
	page := func(row string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, strings.Replace(lateTable, "ROW", row, 1))
		}
	}
	m := &Manager{loaded: true, Hostname: "stefan", state: State{Role: RoleMaster, SeedHex: strings.Repeat("aa", 32), Nodes: []Node{
		lateSlave(t, "a", "ana", page("anarow")),
		lateSlave(t, "b", "petar", func(w http.ResponseWriter, r *http.Request) { <-release; page("petarrow")(w, r) }),
		lateSlave(t, "c", "lazar", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no such page", http.StatusNotFound) }),
	}}}
	u := &admindb.User{ID: 7, Username: "admin", Role: "admin"}
	load := func() string {
		r := httptest.NewRequest(http.MethodGet, "/users", nil)
		return string(m.mergePage([]byte(strings.Replace(lateTable, "ROW", "stefanrow", 1)), r, LocalNode, "stefan", u, http.NotFoundHandler()))
	}

	start := time.Now()
	out := load()
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("the list took %s", took)
	}
	if !strings.Contains(out, "stefanrow") || !strings.Contains(out, "anarow") || strings.Contains(out, "petarrow") {
		t.Fatalf("expected the rows that are here: %s", out)
	}
	if !strings.Contains(out, `data-servers="[&#34;petar&#34;]"`) || strings.Contains(out, `data-cluster-late=""`) {
		t.Fatalf("expected a note about petar only: %s", out)
	}

	key := lateKey(7, LocalNode, "", "/users")
	l := m.late[key]
	if l == nil || m.takeLate(key) != nil {
		t.Fatal("nothing to take before everybody answered")
	}
	close(release)
	<-l.done
	if _, missing := l.split(); len(missing) != 0 {
		t.Fatalf("everybody answered, still missing %v", missing)
	}
	if m.takeLate(key) != nil {
		t.Fatal("a load nobody was told about asks the servers again")
	}
	l.ready = time.Now()
	out = load()
	if !strings.Contains(out, "anarow") || !strings.Contains(out, "petarrow") || strings.Contains(out, "data-cluster-late") {
		t.Fatalf("expected every row and no note: %s", out)
	}
	if m.late[key] != nil {
		t.Fatal("the answers are used once")
	}
}

func TestChangesDropListsReadBefore(t *testing.T) {
	m := &Manager{}
	ctx, cancel := context.WithCancel(context.Background())
	mine := newLatePages(1, []remotePage{{id: "a", name: "ana"}}, cancel)
	other := newLatePages(2, []remotePage{{id: "a", name: "ana"}}, func() {})
	m.keepLate("mine", mine)
	m.keepLate("other", other)
	m.dropLate(1)
	if ctx.Err() == nil || m.late["mine"] != nil || m.late["other"] == nil {
		t.Fatal("only the lists of the admin who made the change are old")
	}
}

func TestLateSplitNamesOnlyServersWithoutAnAnswer(t *testing.T) {
	l := newLatePages(1, []remotePage{{name: "waits"}, {name: "timeout"}, {name: "nopage"}, {name: "here"}}, func() {})
	l.put(1, nil, true)
	l.put(2, nil, false)
	l.put(3, []byte("x"), false)
	kept, missing := l.split()
	if len(kept) != 1 || kept[0].name != "here" || !slices.Equal(missing, []string{"waits", "timeout"}) || l.finished() {
		t.Fatalf("kept %v, missing %v", kept, missing)
	}
}
