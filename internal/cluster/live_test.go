package cluster

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"openadmin/internal/admindb"
)

func quiet(t *testing.T) *[]string {
	said := &[]string{}
	old := Notify
	Notify = func(title, _, severity string) { *said = append(*said, severity+" "+title) }
	t.Cleanup(func() { Notify = old })
	return said
}

func TestRunningCommandsInWords(t *testing.T) {
	old := procDir
	procDir = t.TempDir()
	t.Cleanup(func() { procDir = old })
	for pid, args := range map[string][]string{
		"10": {"/usr/local/bin/opencli", "docker-backup"}, "11": {"bash", "-c", "x"}, "12": {"/usr/local/bin/opencli", "user-transfer", "--account=marko", "--host=1"},
		"13": {"/bin/bash", "/usr/local/bin/opencli", "user-add", "petar", "secret"}, "14": {"opencli", "sentinel"}, "15": {"opencli", "user-backup", "../x"},
	} {
		os.MkdirAll(filepath.Join(procDir, pid), 0755)
		os.WriteFile(filepath.Join(procDir, pid, "cmdline"), []byte(strings.Join(args, "\x00")+"\x00"), 0644)
	}
	var got []string
	for _, a := range running() {
		got = append(got, a.Text)
	}
	if want := []string{"Backing up accounts", "Creating petar", "Moving marko"}; !slices.Equal(got, want) {
		t.Fatalf("got %v", got)
	}
}

func TestWebConnections(t *testing.T) {
	old := procDir
	procDir = t.TempDir()
	t.Cleanup(func() { procDir = old })
	os.MkdirAll(filepath.Join(procDir, "net"), 0755)
	os.WriteFile(filepath.Join(procDir, "net/tcp"), []byte("  sl  local_address rem_address   st\n 0: 00000000:01BB 00000000:0000 0A 0\n 1: 0100007F:01BB 0100007F:C350 01 0\n 2: 0100007F:0050 0100007F:C351 01 0\n 3: 0100007F:0016 0100007F:C352 01 0\n"), 0644)
	if n := webConnections(); n != 2 {
		t.Fatalf("got %d", n)
	}
}

func TestTroubleSaysTheWorstFirst(t *testing.T) {
	for want, h := range map[string]NodeHealth{
		"bad Offline for 12 min":          {OfflineSince: time.Now().Add(-12*time.Minute - time.Second)},
		"busy Rebooting":                  {Rebooting: true},
		"bad caddy down":                  {Online: true, Down: []string{"caddy"}, DiskPct: 95},
		"bad Disk is 91% full":            {Online: true, DiskPct: 91, Load: 50, CPUs: 2},
		"warn High load, 21.4 on 8 cores": {Online: true, Load: 21.4, CPUs: 8},
		"warn 1 of 9 backups failed":      {Online: true, Backup: &BackupBrief{Accounts: 9, Done: 8, Failed: 1}},
		" ":                               {Online: true, Load: 1, CPUs: 2},
		" Paused, left out of lists and settings": {Paused: true},
	} {
		text, tone := h.Trouble()
		if got := tone + " " + text; got != want {
			t.Errorf("got %q, want %q", got, want)
		}
	}
}

func TestUptimeNeverRoundsAnOutageAway(t *testing.T) {
	Dir = t.TempDir()
	m := &Manager{}
	now := time.Date(2027, 1, 2, 10, 0, 0, 0, time.Local)
	for i := range 20000 {
		m.uptimeAt = time.Time{}
		m.countUptime(map[string]NodeHealth{"a": {Online: i != 7}, "b": {Online: true}}, now)
	}
	days, pct := m.Uptime("a", now)
	if pct != "99.99%" || len(days) != 30 || days[29].Tone != "bad" || days[28].Tone != "none" {
		t.Fatalf("got %s %v", pct, days[28:])
	}
	if _, pct := m.Uptime("b", now); pct != "100%" {
		t.Fatalf("got %s", pct)
	}
	if _, pct := m.Uptime("nobody", now); pct != "" {
		t.Fatalf("got %s", pct)
	}
}

func TestHistoryIsThinned(t *testing.T) {
	var rows []json.RawMessage
	for range 288 {
		rows = append(rows, json.RawMessage(`{"ts":"2027-01-02 10:00:00","load":{"1m":"1.25"},"cpu_pct":20,"mem":{"pct":61},"disk_pct":44,"web_conn":388}`))
	}
	got := thinUsage(append(rows, json.RawMessage(`broken`)), 48)
	if len(got) > 48 || len(got) < 40 || got[0] != (UsagePoint{"2027-01-02 10:00:00", 1.25, 20, 61, 44, 388}) {
		t.Fatalf("%d points, first %+v", len(got), got[0])
	}
}

// pendingMaster has one slave that answers and its health as it's given
func pendingMaster(t *testing.T, answer http.HandlerFunc) (*Manager, Node) {
	t.Helper()
	Dir = t.TempDir()
	old := admindb.Path
	admindb.Path = filepath.Join(t.TempDir(), "users.db")
	t.Cleanup(func() { admindb.Path = old })
	db, err := admindb.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	db.CreateUser("stefan", "x", "admin")
	n := lateSlave(t, "a", "ana", answer)
	return &Manager{loaded: true, DB: db, Hostname: "master", health: map[string]NodeHealth{}, state: State{Role: RoleMaster, SeedHex: strings.Repeat("aa", 32), Nodes: []Node{n}}}, n
}

func TestOfflineServerGetsItsChangesLater(t *testing.T) {
	said := quiet(t)
	var got []string
	refuse := ""
	m, n := pendingMaster(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "text/html")
			w.Write([]byte(`<html><head><meta name="csrf-token" content="tok"></head></html>`))
			return
		}
		r.ParseForm()
		if r.PostForm.Get("v") == refuse {
			http.Error(w, "wrong value", http.StatusBadRequest)
			return
		}
		got = append(got, r.URL.Path+" "+r.PostForm.Get("v")+" "+r.Header.Get("X-CSRFToken"))
	})
	u, _ := m.DB.UserByUsername("stefan")
	post := func(path, v string) []ApplyResult {
		m.replayAll(httptest.NewRequest(http.MethodPost, path, nil), replayRequest{path: path, contentType: "application/x-www-form-urlencoded", body: []byte("v=" + v)}, LocalNode, nil, u, http.NotFoundHandler())
		res, _ := applyTake(u.ID)
		return res
	}
	m.health["a"] = NodeHealth{Online: false}
	for _, v := range []string{"1", "2", "3"} {
		if res := post("/settings/php", v); len(res) != 1 || !res[0].OK || !strings.Contains(res[0].Note, "when it's back") {
			t.Fatalf("got %+v", res)
		}
	}
	if res := post("/server/root-password", "x"); res[0].OK {
		t.Fatal("a root password must not wait on the disk")
	}
	if len(got) != 0 || m.Pending("a") != 3 {
		t.Fatalf("sent %v, %d wait", got, m.Pending("a"))
	}
	if st, err := os.Stat(pendingPath()); err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("the file with settings is not private: %v %v", st, err)
	}

	// a master that restarted meanwhile still has them
	m.pending = nil
	refuse = "2"
	m.health["a"] = NodeHealth{Online: true}
	m.deliverPending(n)
	if want := []string{"/settings/php 1 tok", "/settings/php 3 tok"}; !slices.Equal(got, want) || m.Pending("a") != 0 {
		t.Fatalf("got %v, %d wait", got, m.Pending("a"))
	}
	if !slices.Equal(*said, []string{"info Missed changes applied", "warning Missed changes not applied"}) {
		t.Fatalf("said %v", *said)
	}
}

func TestChangesStayWhenTheServerIsGoneAgain(t *testing.T) {
	quiet(t)
	m, n := pendingMaster(t, nil)
	n.URL = "https://127.0.0.1:1"
	m.state.Nodes[0] = n
	m.wait("a", replayRequest{path: "/settings/php"}, "stefan")
	m.deliverPending(n)
	if m.Pending("a") != 1 {
		t.Fatal("the change is lost")
	}
	m.dropPending("a")
	m.wait("a", replayRequest{path: "/settings/php"}, "somebody")
	m.deliverPending(n)
	if m.Pending("a") != 0 {
		t.Fatal("an admin who is gone can't change anything")
	}
}

func rolloutManager(t *testing.T) *Manager {
	Dir = t.TempDir()
	latest.Lock()
	oldV, oldAt := latest.version, latest.at
	latest.version, latest.at = "2.3.0", time.Now()
	latest.Unlock()
	t.Cleanup(func() { latest.Lock(); latest.version, latest.at = oldV, oldAt; latest.Unlock() })
	m := &Manager{loaded: true, Licensed: func() bool { return true }, state: State{Role: RoleMaster, Nodes: []Node{{ID: "a", Name: "ana"}, {ID: "b", Name: "petar"}, {ID: "c", Name: "lazar"}}}, health: map[string]NodeHealth{}}
	for _, id := range []string{"a", "b", "c"} {
		m.health[id] = NodeHealth{Online: true, Version: "2.2.1"}
	}
	return m
}

func TestRolloutWaitsForTheFirstServer(t *testing.T) {
	m := rolloutManager(t)
	now := time.Now()
	r := &Rollout{Target: "2.3.0", Phase: RolloutRest, Servers: []*RolloutServer{{ID: "a", State: serverUpdating, Since: now}, {ID: "b", State: serverWaiting}}}
	r.Phase = RolloutFirst
	m.stepRollout(r, now)
	if r.Servers[0].State != serverUpdating || r.Servers[1].State != serverWaiting {
		t.Fatalf("%+v", r.states())
	}
	m.health["a"] = NodeHealth{Online: true, Version: "2.3.0"}
	m.stepRollout(r, now)
	m.health["a"] = NodeHealth{Online: true, Version: "2.3.0", Down: []string{"caddy"}}
	m.stepRollout(r, now)
	if s := r.Servers[0]; s.State != serverChecking || s.Good != 0 || !strings.Contains(s.Note, "caddy") || r.Phase != RolloutFirst {
		t.Fatalf("a service is down, nobody else may start: %+v", r.states())
	}
	m.stepRollout(r, now.Add(checkLimit+time.Minute))
	if r.Phase != RolloutStopped || r.Servers[1].State != serverWaiting {
		t.Fatalf("it should have stopped: %s %+v", r.Phase, r.states())
	}
}

func TestRolloutGoesOnWhenTheFirstWorks(t *testing.T) {
	m := rolloutManager(t)
	now := time.Now()
	m.health["a"] = NodeHealth{Online: true, Version: "2.3.0"}
	m.health["b"] = NodeHealth{Online: true, Version: "2.3.0"}
	r := &Rollout{Target: "2.3.0", Phase: RolloutFirst, Servers: []*RolloutServer{{ID: "a", State: serverChecking, Since: now, Good: goodChecks - 1}, {ID: "b", State: serverChecking, Since: now, Good: goodChecks - 1}}}
	m.stepRollout(r, now)
	if r.Phase != RolloutDone {
		t.Fatalf("%s %+v", r.Phase, r.states())
	}
	r = &Rollout{Target: "2.3.0", Phase: RolloutFirst, Servers: []*RolloutServer{{ID: "c", State: serverUpdating, Since: now.Add(-updateStarts - time.Second)}}}
	m.stepRollout(r, now)
	if r.Phase != RolloutStopped || !strings.Contains(r.Servers[0].Note, "still runs 2.2.1") {
		t.Fatalf("an update that did nothing counts as failed: %+v", r.states())
	}
}

func TestRolloutRefusesWhatCantWork(t *testing.T) {
	m := rolloutManager(t)
	m.health["b"] = NodeHealth{Online: false}
	m.health["c"] = NodeHealth{Online: true, Version: "2.3.0"}
	for want, in := range map[string][]string{"offline": {"a", "b"}, "already": {"c", "a"}, "unknown": {"zz"}, "goes first": {""}} {
		if err := m.StartRollout(in[0], in[1:], "stefan"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: %v", in, err)
		}
	}
	m.state.Rollout = &Rollout{Phase: RolloutRest}
	if err := m.StartRollout("a", nil, "stefan"); err == nil || !strings.Contains(err.Error(), "running") {
		t.Errorf("two at once: %v", err)
	}
}

func TestRebootIsNoOutage(t *testing.T) {
	m := &Manager{health: map[string]NodeHealth{"a": {Online: true, BootID: "1"}}, rebooting: map[string]rebootMark{"a": {time.Now(), "1"}}}
	m.storeHealth(map[string]NodeHealth{"a": {}})
	if h := m.health["a"]; !h.Rebooting || h.Online {
		t.Fatalf("%+v", h)
	}
	m.storeHealth(map[string]NodeHealth{"a": {Online: true, BootID: "2"}})
	if h := m.health["a"]; h.Rebooting || !h.OfflineSince.IsZero() || len(m.rebooting) != 0 {
		t.Fatalf("%+v %v", h, m.rebooting)
	}
	m.rebooting["a"] = rebootMark{time.Now().Add(-rebootGrace - time.Minute), "2"}
	m.storeHealth(map[string]NodeHealth{"a": {}})
	m.storeHealth(map[string]NodeHealth{"a": {}})
	m.storeHealth(map[string]NodeHealth{"a": {}})
	if h := m.health["a"]; h.Rebooting || h.OfflineSince.IsZero() {
		t.Fatalf("a server that never came back is offline: %+v", h)
	}
}
