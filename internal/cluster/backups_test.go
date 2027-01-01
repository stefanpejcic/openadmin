package cluster

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

const kitSecret = "the-key-nobody-may-see"

// backupsWorld is a few servers with accounts that share one destination
type backupsWorld struct {
	t    *testing.T
	mu   sync.Mutex
	by   map[string]*worldServer
	both []string // moments when two servers backed up the same account
}

type worldAccount struct {
	on, moved, was bool
	key            string
}

type worldServer struct {
	w        *backupsWorld
	name     string
	accounts map[string]*worldAccount
	calls    []string
	stdin    string
	fail     map[string]string
	config   string
}

func (w *backupsWorld) check() {
	seen := map[string]string{}
	for _, s := range w.by {
		for name, a := range s.accounts {
			if !a.on || a.moved || a.key == "" {
				continue
			}
			if other := seen[a.key]; other != "" {
				w.both = append(w.both, name+" on "+other+" and "+s.name)
			}
			seen[a.key] = s.name
		}
	}
}

func (s *worldServer) kit(name string) map[string]any {
	a := s.accounts[name]
	k := map[string]any{"version": 1, "account": map[string]string{"username": name, "context": name, "owner": "rita", "plan": "basic"}, "enrolled": map[string]bool{"enabled": a.on || a.was},
		"settings": map[string]any{"destination": map[string]any{"type": "s3", "values": map[string]string{"AWS_SECRET_ACCESS_KEY": kitSecret}}}}
	if a.key != "" {
		k["key"] = map[string]string{"folder": a.key, "password": kitSecret}
	}
	return k
}

func (s *worldServer) Output(_ context.Context, _ string, stdin []byte, args ...string) ([]byte, error) {
	s.w.mu.Lock()
	defer s.w.mu.Unlock()
	defer s.w.check()
	s.calls = append(s.calls, strings.Join(args, " "))
	if strings.Contains(strings.Join(args, " "), kitSecret) {
		s.w.t.Error("a secret was given as an argument")
	}
	if text := s.fail[args[0]]; text != "" {
		return nil, errors.New(text)
	}
	js := func(v any) ([]byte, error) { return json.Marshal(v) }
	name := ""
	for _, a := range args {
		if v, ok := strings.CutPrefix(a, "--account="); ok {
			name = v
		}
	}
	switch args[0] {
	case "backups-accounts":
		rows := []map[string]any{}
		for n, a := range s.accounts {
			rows = append(rows, map[string]any{"username": n, "context": n, "enabled": a.on, "moved": a.moved, "snapshots": 3, "last_ok": "2027-01-01T03:00:00Z"})
		}
		return js(rows)
	case "backups-config":
		s.config = string(stdin)
		return []byte(`{"success":true}`), nil
	case "backups-kit":
		all := []any{}
		for n, a := range s.accounts {
			// left out, opencli says why on stderr
			if a.key != "" && s.fail[n] == "" {
				all = append(all, s.kit(n))
			}
		}
		return js(all)
	}
	a := s.accounts[name]
	if a == nil {
		return nil, errors.New("account " + name + " does not exist")
	}
	switch args[0] {
	case "backups-handoff":
		if slices.Contains(args, "--undo") {
			if a.moved {
				a.on, a.moved = a.was, false
			}
			return []byte(`{"success":true}`), nil
		}
		if !a.moved {
			a.was, a.on, a.moved = a.on, false, true
		}
		return js(s.kit(name))
	case "backups-takeover":
		s.stdin = string(stdin)
		k, err := readKit(stdin)
		if err != nil {
			return nil, err
		}
		a.key, a.on, a.moved = k.Key.Folder, k.Enrolled.Enabled, false
		return []byte(`{"success":true,"message":"ok"}`), nil
	case "backups-enable":
		a.on = true
	}
	return []byte(`{"success":true}`), nil
}

// worldDB only knows how to count the accounts of its server
type worldDB struct{ s *worldServer }

func (d worldDB) Connect(context.Context) (driver.Conn, error) { return d, nil }
func (d worldDB) Driver() driver.Driver                        { return nil }
func (worldDB) Prepare(string) (driver.Stmt, error)            { return nil, errors.New("not here") }
func (worldDB) Close() error                                   { return nil }
func (worldDB) Begin() (driver.Tx, error)                      { return nil, errors.New("not here") }
func (d worldDB) QueryContext(_ context.Context, q string, args []driver.NamedValue) (driver.Rows, error) {
	if !strings.HasPrefix(q, "SELECT COUNT(*) FROM users WHERE username") {
		return nil, errors.New("not here")
	}
	d.s.w.mu.Lock()
	defer d.s.w.mu.Unlock()
	n := int64(0)
	if d.s.accounts[args[0].Value.(string)] != nil {
		n = 1
	}
	return &worldRows{n: n}, nil
}

type worldRows struct {
	n    int64
	done bool
}

func (*worldRows) Columns() []string { return []string{"n"} }
func (*worldRows) Close() error      { return nil }
func (r *worldRows) Next(dest []driver.Value) error {
	if r.done {
		return io.EOF
	}
	dest[0], r.done = r.n, true
	return nil
}

type node struct {
	*worldServer
	m    *Manager
	http *httptest.Server
	old  bool
	down bool
}

// newWorld is a master and two slaves that talk over real pinned TLS
func newWorld(t *testing.T) (*backupsWorld, *Manager, *node, *node) {
	t.Helper()
	master, _ := slavePair(t)
	pub, _ := publicFromSeed(master.state.SeedHex)
	w := &backupsWorld{t: t, by: map[string]*worldServer{}}
	origKits, origChecked, origDial, origPoll := KitsDir, BackupsChecked, dialServer, recoverPoll
	KitsDir, BackupsChecked = filepath.Join(t.TempDir(), "kits"), filepath.Join(t.TempDir(), "checked")
	dialServer = func(string) error { return errors.New("no route to host") }
	recoverPoll = 10 * time.Millisecond
	t.Cleanup(func() { KitsDir, BackupsChecked, dialServer, recoverPoll = origKits, origChecked, origDial, origPoll })
	server := func(name string) *worldServer {
		s := &worldServer{w: w, name: name, accounts: map[string]*worldAccount{}, fail: map[string]string{}}
		w.by[name] = s
		return s
	}
	local := server("master.example.com")
	master.Licensed, master.Hostname = func() bool { return true }, local.name
	master.MySQL, master.Backups = sql.OpenDB(worldDB{local}), local
	master.health = map[string]NodeHealth{}
	slave := func(id, name string) *node {
		n := &node{worldServer: server(name)}
		n.m = &Manager{loaded: true, Hostname: name, state: State{Role: RoleSlave, NodeID: id, NodeSecret: "secret-" + id, MasterPubHex: pub}, MySQL: sql.OpenDB(worldDB{n.worldServer}), Backups: n.worldServer}
		n.http = httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			if n.down {
				conn, _, _ := rw.(http.Hijacker).Hijack()
				conn.Close()
				return
			}
			if n.old {
				// a version from before account backups
				raw, _ := io.ReadAll(r.Body)
				if c, err := n.m.verify(raw); err == nil && strings.HasPrefix(c.Action, "backups_") {
					http.Error(rw, fmt.Sprintf("unknown action %q", c.Action), http.StatusBadRequest)
					return
				}
			}
			n.m.routes().ServeHTTP(rw, r)
		}))
		t.Cleanup(n.http.Close)
		master.state.Nodes = append(master.state.Nodes, Node{ID: id, Name: name, URL: n.http.URL, SPKI: spkiPin(n.http.Certificate()), Secret: "secret-" + id})
		master.health[id] = NodeHealth{ID: id, Name: name, Online: true}
		return n
	}
	return w, master, slave("aa11", "one.example.com"), slave("bb22", "two.example.com")
}

func copiedJob(m *Manager, from, to string) string {
	fromName, toName := m.serverName(from), m.serverName(to)
	_ = m.update(func(s *State) error {
		s.Jobs = []*Job{{ID: "abcdef12", Account: "bob", From: from, To: to, FromName: fromName, ToName: toName, Status: JobCopied, StartedAt: time.Now(), FinishedAt: time.Now()}}
		return nil
	})
	return "abcdef12"
}

func (w *backupsWorld) neverBoth() {
	w.t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.both) > 0 {
		w.t.Fatalf("two servers backed up one account: %v", w.both)
	}
}

func TestBackupsFollowAMove(t *testing.T) {
	w, m, one, two := newWorld(t)
	one.accounts["bob"] = &worldAccount{on: true, key: "bob-1"}
	two.accounts["bob"] = &worldAccount{on: true}
	id := copiedJob(m, "aa11", "bb22")
	if err := m.moveBackups(id); err != nil {
		t.Fatal(err)
	}
	if one.accounts["bob"].on || !two.accounts["bob"].on || two.accounts["bob"].key != "bob-1" || m.State().Jobs[0].Backups != BackupsMoved {
		t.Fatalf("one %+v two %+v", one.accounts["bob"], two.accounts["bob"])
	}
	// again after a restart of the master
	if err := m.moveBackups(id); err != nil || len(one.calls) != 1 {
		t.Fatalf("handed over twice: %v %v", err, one.calls)
	}
	if err := m.returnBackups(id); err != nil {
		t.Fatal(err)
	}
	if !one.accounts["bob"].on || two.accounts["bob"].on {
		t.Fatal("a cancelled move did not give the backups back")
	}
	w.neverBoth()
	state, _ := os.ReadFile(statePath())
	if strings.Contains(string(state), kitSecret) {
		t.Fatal("the key is in cluster.json")
	}
}

func TestBackupsWaitWhenTheNewServerFails(t *testing.T) {
	w, m, one, two := newWorld(t)
	one.accounts["bob"] = &worldAccount{on: true, key: "bob-1"}
	two.accounts["bob"] = &worldAccount{on: true}
	two.fail["backups-takeover"] = "no space left"
	id := copiedJob(m, "aa11", "bb22")
	if m.moveBackups(id) == nil {
		t.Fatal("no error")
	}
	j := m.State().Jobs[0]
	if j.Backups != BackupsMoving || !strings.Contains(j.BackupsText(), "no space left") || one.accounts["bob"].on || two.accounts["bob"].on {
		t.Fatalf("got %+v", j)
	}
	if err := m.FinalizeMove(id); err == nil || m.State().Jobs[0].Status != JobCopied {
		t.Fatalf("the source went away with the backups: %v", err)
	}
	// the new server can't be reached, so the old one may not start
	two.down = true
	if m.returnBackups(id) == nil || one.accounts["bob"].on {
		t.Fatal("the old server started without knowing about the new one")
	}
	two.down, two.fail = false, nil
	m.settleMoves()
	for range 200 {
		if m.State().Jobs[0].Backups == "" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !one.accounts["bob"].on || two.accounts["bob"].on {
		t.Fatal("not returned in the background")
	}
	w.neverBoth()
}

func TestBackupsStayWithAnOlderServer(t *testing.T) {
	w, m, one, two := newWorld(t)
	one.accounts["bob"] = &worldAccount{on: true, key: "bob-1"}
	two.accounts["bob"] = &worldAccount{}
	two.old = true
	id := copiedJob(m, "aa11", "bb22")
	if err := m.moveBackups(id); err != nil {
		t.Fatal(err)
	}
	if !one.accounts["bob"].on || !strings.Contains(m.State().Jobs[0].BackupsText(), "older version") {
		t.Fatalf("got %+v", m.State().Jobs[0])
	}
	two.old, one.old = false, true
	two.accounts["bob"] = &worldAccount{on: true}
	id = copiedJob(m, "aa11", "bb22")
	if err := m.moveBackups(id); err != nil || !two.accounts["bob"].on {
		t.Fatalf("the new server has to go its own way: %v", err)
	}
	w.neverBoth()
}

func TestBackupsOfAnAccountThatNeverHadOne(t *testing.T) {
	_, m, one, _ := newWorld(t)
	one.accounts["bob"] = &worldAccount{on: true}
	local := m.Backups.(*worldServer)
	local.accounts["bob"] = &worldAccount{}
	if err := m.moveBackups(copiedJob(m, "aa11", LocalNode)); err != nil {
		t.Fatal(err)
	}
	if one.accounts["bob"].on || !local.accounts["bob"].on || local.accounts["bob"].moved {
		t.Fatalf("one %+v local %+v", one.accounts["bob"], local.accounts["bob"])
	}
}

func TestBackupsOfServersShowsWhoIsMissing(t *testing.T) {
	_, m, one, two := newWorld(t)
	one.accounts["bob"] = &worldAccount{on: true, key: "bob-1"}
	if err := m.collectFrom(m.State().Nodes[0]); err != nil {
		t.Fatal(err)
	}
	one.down, two.old = true, true
	got := m.BackupsOfServers()
	if len(got) != 3 || got[0].State != "ok" || got[1].State != "unreachable" || got[1].Known != 1 || got[2].State != "older" {
		t.Fatalf("got %+v", got)
	}
	two.old, two.fail["backups-accounts"] = false, "disk is full"
	m.health["aa11"] = NodeHealth{}
	_ = m.update(func(s *State) error { s.Nodes[0].Paused = true; return nil })
	got = m.BackupsOfServers()
	if got[1].State != "paused" || got[2].State != "error" || got[2].Error != "disk is full" {
		t.Fatalf("got %+v", got)
	}
}

func TestKitsAreKeptForRootOnly(t *testing.T) {
	_, m, one, _ := newWorld(t)
	one.accounts["bob"] = &worldAccount{on: true, key: "bob-1"}
	one.accounts["carol"] = &worldAccount{on: true, key: "carol-1"}
	one.accounts["dave"] = &worldAccount{on: true}
	n := m.State().Nodes[0]
	if err := m.collectFrom(n); err != nil {
		t.Fatal(err)
	}
	_ = filepath.Walk(KitsDir, func(p string, i os.FileInfo, err error) error {
		want := os.FileMode(0600)
		if i.IsDir() {
			want = 0700
		}
		if err != nil || i.Mode().Perm() != want {
			t.Errorf("%s has %v", p, i.Mode())
		}
		return nil
	})
	if _, err := os.Stat(kitPath("aa11", "dave")); err == nil {
		t.Fatal("a kit without a key was saved")
	}
	// nothing new, then one that can't be made and one that is gone
	one.calls = nil
	if err := m.collectFrom(n); err != nil || len(one.calls) != 2 {
		t.Fatal(err, one.calls)
	}
	one.fail["bob"] = "the key is damaged"
	delete(one.accounts, "carol")
	if err := m.collectFrom(n); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(kitPath("aa11", "bob")); err != nil || !strings.Contains(string(raw), kitSecret) {
		t.Fatal("the last good kit is gone")
	}
	if _, err := os.Stat(kitPath("aa11", "carol")); err == nil {
		t.Fatal("the kit of a deleted account is still there")
	}
	s, err := m.KitServer("aa11")
	out, _ := json.Marshal(s)
	if err != nil || len(s.Accounts) != 1 || strings.Contains(string(out), kitSecret) {
		t.Fatalf("got %s %v", out, err)
	}
	for _, id := range []string{"../aa11", "", "a/b", "no-such"} {
		if _, err := m.KitServer(id); err == nil {
			t.Errorf("read the kits of %q", id)
		}
	}
}

func TestKitsFromAServerStayInItsFolder(t *testing.T) {
	newWorld(t)
	for _, ctx := range []string{"../../evil", "a/b", ""} {
		kit, _ := json.Marshal(map[string]any{"version": 1, "account": map[string]string{"username": "bob", "context": ctx}})
		if storeKits(Node{ID: "aa11"}, backupsKits{Kits: []json.RawMessage{kit}}, kitServer{}) == nil {
			t.Errorf("took a kit for %q", ctx)
		}
	}
	if storeKits(Node{ID: "../x"}, backupsKits{}, kitServer{}) == nil {
		t.Error("took a server with a path for a name")
	}
}

func waitRecovery(t *testing.T, m *Manager) Recovery {
	t.Helper()
	for range 500 {
		if r := m.Recoveries(); len(r) > 0 && !r[0].open() && !m.recovering.Load() {
			return r[0]
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("still running: %+v", m.Recoveries())
	return Recovery{}
}

// fakeRecover makes the account the way opencli would
func fakeRecover(t *testing.T, s *worldServer, answer, rc string) {
	orig, origGone := RunRecover, recoverGone
	recoverGone = func(string) bool { return false }
	RunRecover = func(job string, kit []byte, args []string) error {
		if strings.Contains(strings.Join(args, " "), kitSecret) {
			t.Error("the key is in the arguments")
		}
		k, _ := readKit(kit)
		if rc == "0" {
			s.w.mu.Lock()
			s.accounts[k.Account.Username] = &worldAccount{on: true, key: k.Key.Folder}
			s.w.check()
			s.w.mu.Unlock()
		}
		_ = os.WriteFile(recoverFile(job, "out"), []byte(answer), 0600)
		return os.WriteFile(recoverFile(job, "rc"), []byte(rc+"\n"), 0600)
	}
	t.Cleanup(func() { RunRecover, recoverGone = orig, origGone })
}

func TestRecoverAccountsOfADeadServer(t *testing.T) {
	w, m, one, two := newWorld(t)
	one.accounts["bob"] = &worldAccount{on: true, key: "bob-1"}
	if err := m.collectFrom(m.State().Nodes[0]); err != nil {
		t.Fatal(err)
	}
	fakeRecover(t, two.worldServer, `{"success":true,"message":"Recovered."}`, "0")
	q := RecoverRequest{Server: "aa11", To: "bb22", Accounts: []string{"bob"}, Confirm: "one.example.com"}
	if err := m.StartRecover(q); err == nil || !strings.Contains(err.Error(), "still answers") {
		t.Fatalf("recovered from a server that is alive: %v", err)
	}
	one.down = true
	// only its OpenAdmin is down
	dialServer = func(addr string) error {
		if strings.HasSuffix(addr, ":22") {
			return syscall.ECONNREFUSED
		}
		return errors.New("timeout")
	}
	if err := m.StartRecover(q); err == nil {
		t.Fatal("recovered from a server that still refuses connections")
	}
	dialServer = func(string) error { return errors.New("timeout") }
	for name, change := range map[string]func(*RecoverRequest){
		"confirm": func(q *RecoverRequest) { q.Confirm = "yes" }, "same server": func(q *RecoverRequest) { q.To = "aa11" }, "unknown account": func(q *RecoverRequest) { q.Accounts = []string{"eve"} },
		"flag as name": func(q *RecoverRequest) { q.As = "--all" }, "snapshot": func(q *RecoverRequest) { q.Snapshot = "--force" }, "server": func(q *RecoverRequest) { q.To = "zz" },
	} {
		bad := q
		change(&bad)
		if m.StartRecover(bad) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if err := m.StartRecover(q); err != nil {
		t.Fatal(err)
	}
	r := waitRecovery(t, m)
	if r.Status != "done" || r.Stop != "wanted" || !two.accounts["bob"].on {
		t.Fatalf("got %+v", r)
	}
	if m.StartRecover(q) == nil {
		t.Fatal("recovered twice")
	}

	// the dead server comes back with its backups still on, its own start asks first
	w.mu.Lock()
	w.both = nil
	w.mu.Unlock()
	masterHTTP := httptest.NewTLSServer(m.routes())
	defer masterHTTP.Close()
	one.m.state.MasterURL, one.m.state.MasterSPKI = masterHTTP.URL, spkiPin(masterHTTP.Certificate())
	if !one.m.checkStopped() || one.accounts["bob"].on {
		t.Fatal("the server that came back still backs up")
	}
	if _, err := os.Stat(BackupsChecked); err != nil {
		t.Fatal(err)
	}
	one.down = false
	m.settleStops()
	if r := m.Recoveries()[0]; r.Stop != "done" || one.accounts["bob"].on || !two.accounts["bob"].on {
		t.Fatalf("got %+v", r)
	}
	// the old copy is deleted and another bob is made there
	delete(one.accounts, "bob")
	_ = m.collectFrom(m.State().Nodes[0])
	if r := m.Recoveries()[0]; r.Stop != "over" || len(m.stoppedOn("aa11")) != 0 {
		t.Fatalf("got %+v", r)
	}
	w.neverBoth()
	out, _ := json.Marshal(m.Recoveries())
	state, _ := os.ReadFile(statePath())
	if strings.Contains(string(out)+string(state), kitSecret) {
		t.Fatal("the key got out")
	}
}

func TestMasterStopsAServerThatCameBack(t *testing.T) {
	_, m, one, _ := newWorld(t)
	one.accounts["bob"] = &worldAccount{on: true, key: "bob-1"}
	_ = m.update(func(s *State) error {
		s.Recoveries = []*Recovery{{ID: "abcdef12", Account: "bob", Context: "bob", From: "aa11", FromName: "one.example.com", To: LocalNode, Status: "done", Stop: "wanted"}}
		return nil
	})
	m.health["aa11"] = NodeHealth{}
	m.settleStops()
	if m.Recoveries()[0].Stop != "wanted" {
		t.Fatal("marked as stopped while it is offline")
	}
	m.health["aa11"] = NodeHealth{Online: true}
	m.settleStops()
	if m.Recoveries()[0].Stop != "done" || one.accounts["bob"].on {
		t.Fatal("not stopped")
	}
}

func TestFailedRecoveryGivesTheBackupsBack(t *testing.T) {
	_, m, one, two := newWorld(t)
	one.accounts["bob"] = &worldAccount{on: true, key: "bob-1"}
	_ = m.collectFrom(m.State().Nodes[0])
	one.down = true
	fakeRecover(t, two.worldServer, `{"error":"the destination does not answer"}`, "1")
	if err := m.StartRecover(RecoverRequest{Server: "aa11", To: "bb22", Accounts: []string{"bob"}, Confirm: "one.example.com"}); err != nil {
		t.Fatal(err)
	}
	r := waitRecovery(t, m)
	if r.Status != JobFailed || r.Stop != "" || r.Error != "the destination does not answer" {
		t.Fatalf("got %+v", r)
	}
	// it came back while the recovery ran and was stopped
	_ = m.saveRecovery(r.ID, func(x *Recovery) { x.Stop = "done" })
	m.failRecovery(r, "", errors.New("x"))
	one.down = false
	one.accounts["bob"] = &worldAccount{moved: true, was: true, key: "bob-1"}
	m.settleStops()
	if m.Recoveries()[0].Stop != "" || !one.accounts["bob"].on {
		t.Fatalf("got %+v", m.Recoveries()[0])
	}
}

func TestStoppedAccountsNeedTheServersSecret(t *testing.T) {
	_, m, _, _ := newWorld(t)
	for _, auth := range []string{"", "Cluster aa11:wrong", "Cluster bb22:secret-aa11", "Cluster :"} {
		r := httptest.NewRequest("GET", backupsReturn, nil)
		r.Header.Set("Authorization", auth)
		rec := httptest.NewRecorder()
		m.routes().ServeHTTP(rec, r)
		if rec.Code != http.StatusForbidden {
			t.Errorf("%q got %d", auth, rec.Code)
		}
	}
}

func TestKitsGoAlongWithTheMasterRole(t *testing.T) {
	_, m, one, _ := newWorld(t)
	one.accounts["bob"] = &worldAccount{on: true, key: "bob-1"}
	_ = m.collectFrom(m.State().Nodes[0])
	list := bundleKits("bb22")
	if len(list) != 1 || len(list[0].Kits) != 1 || len(bundleKits("aa11")) != 0 {
		t.Fatalf("got %d", len(list))
	}
	dropKits("aa11")
	if unpackKits(list) != 1 {
		t.Fatal("not taken")
	}
	if s, err := m.KitServer("aa11"); err != nil || len(s.Accounts) != 1 {
		t.Fatal(s, err)
	}
	r := recoveriesFor([]*Recovery{{From: "aa11", To: LocalNode}, {From: LocalNode, To: "bb22"}}, "bb22", "new")
	if r[0].To != "new" || r[1].From != "new" || r[1].To != LocalNode {
		t.Fatal(*r[0], *r[1])
	}
}

func TestBackupSettingsSync(t *testing.T) {
	Dir = t.TempDir()
	orig := BackupsSettingsPath
	BackupsSettingsPath = filepath.Join(t.TempDir(), "admin.json")
	t.Cleanup(func() { BackupsSettingsPath = orig })
	local := `{"enabled":false,"destination":{"type":"s3","values":{"AWS_S3_BUCKET_NAME":"here","AWS_SECRET_ACCESS_KEY":"old-secret"}},"schedule":"0 3 * * *","limits":{"cpu":"1.0"},"notify":{"urls":["slack://token-a"],"level":"error"},"needs":[]}`
	if err := os.WriteFile(BackupsSettingsPath, []byte(local), 0600); err != nil {
		t.Fatal(err)
	}
	here := backupsValues()
	if _, ok := here["backups:needs"]; ok || len(here) != 5 {
		t.Fatalf("got %v", here)
	}
	remote := map[string]string{
		"backups:enabled": "true", "backups:schedule": `"0 5 * * *"`, "backups:limits": `{"cpu":"2.0"}`,
		"backups:destination": `{"type":"s3","values":{"AWS_S3_BUCKET_NAME":"there","AWS_ACCESS_KEY_ID":"some-id","AWS_SECRET_ACCESS_KEY":"new-secret"}}`,
		"backups:notify":      `{"level":"error","urls":["slack://token-b"]}`,
		"backups:accounts":    "x", "backups:resellers": "x", "backups:keys": "x",
	}
	if len(diff(here, remote, []string{GroupCore, GroupSecrets}, nil)) != 0 {
		t.Fatal("they go without being asked for")
	}
	changes := diff(here, remote, []string{GroupBackups}, []string{"backups:limits"})
	if len(changes) != 5 {
		t.Fatalf("got %+v", changes)
	}
	for _, c := range diff(here, remote, []string{GroupBackups}, []string{"backups:settings"}) {
		if !c.Pinned {
			t.Errorf("%s is not pinned", c.Key)
		}
	}
	shown, _ := json.Marshal(masked(slices.Clone(changes)))
	for _, s := range []string{"old-secret", "new-secret", "token-a", "token-b", "some-id"} {
		if strings.Contains(string(shown), s) {
			t.Errorf("%s is in the preview: %s", s, shown)
		}
	}
	for _, s := range []string{"there", "(changed)"} {
		if !strings.Contains(string(shown), s) {
			t.Errorf("no %s in the preview: %s", s, shown)
		}
	}
	w := &backupsWorld{t: t, by: map[string]*worldServer{}}
	s := &worldServer{w: w, fail: map[string]string{}}
	m := &Manager{Backups: s}
	if err := m.applyChanges(changes[:2], nil); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s.config, "new-secret") || !strings.Contains(s.config, `"schedule":"0 3 * * *"`) || strings.Contains(s.config, "needs") || strings.Join(s.calls, "") != "backups-config set --json" {
		t.Fatalf("got %s %v", s.config, s.calls)
	}
	entries, _ := os.ReadDir(backupDir())
	if err := m.undoBackups(filepath.Join(backupDir(), entries[0].Name())); err != nil || !strings.Contains(s.config, "old-secret") {
		t.Fatalf("not undone: %v %s", err, s.config)
	}
	s.fail["backups-config"] = "the destination is not valid"
	if err := m.applyChanges(changes[:1], nil); err == nil || !strings.Contains(err.Error(), "the destination is not valid") {
		t.Fatalf("got %v", err)
	}
}
