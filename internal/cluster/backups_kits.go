package cluster

// The master's copy of every account's kit, and bringing accounts of a dead server back on another one

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// KitsDir is readable by root only, what is in it opens the backups of every server
var KitsDir = "/etc/openpanel/backups/v2/kits"

const (
	kitsEvery     = 10 * time.Minute
	recoverMax    = 24 * time.Hour
	recoverUnit   = "openadmin-cluster-recover-"
	backupsReturn = "/_cluster/backups/stopped"
)

// for tests
var (
	recoverPoll = 5 * time.Second
	recoverGone = func(job string) bool {
		out, _ := exec.Command("systemctl", "is-active", recoverUnit+job).Output()
		s := strings.TrimSpace(string(out))
		return s == "inactive" || s == "failed"
	}
	dialServer = func(addr string) error {
		c, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err == nil {
			c.Close()
		}
		return err
	}
)

// kitAccount is what the recovery page knows about an account, without anything secret
type kitAccount struct {
	Username   string `json:"username"`
	Context    string `json:"context"`
	Owner      string `json:"owner"`
	LastOK     string `json:"last_ok"`
	Snapshots  int    `json:"snapshots"`
	RepoBytes  int64  `json:"repo_bytes"`
	Paused     bool   `json:"paused"`
	Enabled    bool   `json:"enabled"`
	LastError  string `json:"last_error"`
	HandedOver bool   `json:"moved"`
}

// kitServer is kits/<server>.json, it outlives the server's place in the cluster
type kitServer struct {
	ID       string       `json:"id"`
	Name     string       `json:"name"`
	URL      string       `json:"url"`
	At       time.Time    `json:"at"`
	Rev      string       `json:"rev"`
	Accounts []kitAccount `json:"accounts"`
}

func kitServerPath(id string) string { return filepath.Join(KitsDir, id+".json") }
func kitPath(id, ctx string) string  { return filepath.Join(KitsDir, id, ctx+".json") }

func loadKitServer(id string) (kitServer, error) {
	var k kitServer
	if !kitContextRe.MatchString(id) {
		return k, errors.New("invalid server")
	}
	raw, err := os.ReadFile(kitServerPath(id))
	if err != nil {
		return k, err
	}
	return k, json.Unmarshal(raw, &k)
}

func writeKit(path string, raw []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// storeKits makes kits/<server> match the answer, a kit the server couldn't make now stays as it was
func storeKits(n Node, res backupsKits, old kitServer) error {
	if !kitContextRe.MatchString(n.ID) {
		return errors.New("invalid server")
	}
	s := kitServer{ID: n.ID, Name: n.Name, URL: n.URL, At: time.Now(), Rev: res.Rev}
	if json.Unmarshal(res.Accounts, &s.Accounts) != nil {
		s.Accounts = old.Accounts
	}
	if !res.Same {
		keep := map[string]bool{}
		for _, ctx := range res.Failed {
			keep[ctx+".json"] = true
		}
		for _, raw := range res.Kits {
			k, err := readKit(raw)
			if err != nil {
				return err
			}
			if err := writeKit(kitPath(n.ID, k.Account.Context), raw); err != nil {
				return errors.New("the backup keys could not be saved")
			}
			keep[k.Account.Context+".json"] = true
		}
		files, _ := os.ReadDir(filepath.Join(KitsDir, n.ID))
		for _, f := range files {
			if !keep[f.Name()] {
				if err := removeIfThere(filepath.Join(KitsDir, n.ID, f.Name())); err != nil {
					return err
				}
			}
		}
	}
	return writeJSONFile(kitServerPath(n.ID), s)
}

// collectKits brings in what changed, a kit is new after the first backup and after every change of the destination
func (m *Manager) collectKits() {
	for _, n := range m.LiveNodes() {
		if h, ok := m.nodeHealth(n.ID); !ok || !h.Online || !m.due("kits "+n.ID, kitsEvery) {
			continue
		}
		go m.collectFrom(n)
	}
}

func (m *Manager) collectFrom(n Node) error {
	old, err := loadKitServer(n.ID)
	if err != nil {
		old = kitServer{}
	}
	var res backupsKits
	if err = m.callLong(n.ID, "backups_kits", backupsArgs{Have: old.Rev}, &res); err == nil {
		if err = storeKits(n, res, old); err == nil {
			m.closeStops(n.ID)
		}
	}
	if err != nil && !oldServer(err) && m.due("kits failed "+n.ID, 24*time.Hour) {
		Notify("Backup keys not saved on the master", "Accounts of "+n.Name+" can't be recovered from their newest settings until this works: "+err.Error(), "warning")
	}
	return err
}

// closeStops forgets a stopped account once its old copy is gone, a new account with that name is not the one that was recovered
func (m *Manager) closeStops(id string) {
	k, err := loadKitServer(id)
	if err != nil {
		return
	}
	for _, r := range m.State().Recoveries {
		if r.From != id || r.Stop != "done" || r.open() {
			continue
		}
		if !slices.ContainsFunc(k.Accounts, func(a kitAccount) bool { return a.Context == r.Context && a.HandedOver }) {
			_ = m.saveRecovery(r.ID, func(x *Recovery) { x.Stop = "over" })
		}
	}
}

func dropKits(id string) {
	if kitContextRe.MatchString(id) {
		os.RemoveAll(filepath.Join(KitsDir, id))
		_ = removeIfThere(kitServerPath(id))
	}
}

// Recovery is one account of a dead server made again on another one
type Recovery struct {
	ID         string    `json:"id"`
	Account    string    `json:"account"`
	Context    string    `json:"context"`
	From       string    `json:"from"`
	FromName   string    `json:"from_name"`
	To         string    `json:"to"`
	ToName     string    `json:"to_name"`
	As         string    `json:"as,omitempty"`
	Snapshot   string    `json:"snapshot,omitempty"`
	Status     string    `json:"status"` // queued, running, done or failed
	Note       string    `json:"note,omitempty"`
	Error      string    `json:"error,omitempty"`
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at,omitzero"`
	// Stop is what the old server has to be told when it comes back: wanted, done or undo, over once its copy is gone
	Stop string `json:"stop,omitempty"`
}

// Name is the account's name on the new server
func (r Recovery) Name() string {
	if r.As != "" {
		return r.As
	}
	return r.Account
}

func (r Recovery) open() bool { return r.Status == "queued" || r.Status == JobRunning }

// taken is true when the account lives on another server now, or may
func (r Recovery) taken() bool {
	return r.Stop != "over" && (r.open() || r.Status == "done" || r.Stop == "wanted" || r.Stop == "done")
}

func (m *Manager) saveRecovery(id string, fn func(*Recovery)) error {
	return m.update(func(s *State) error {
		list := slices.Clone(s.Recoveries)
		for i, r := range list {
			if r.ID == id {
				changed := *r
				fn(&changed)
				list[i] = &changed
			}
		}
		s.Recoveries = list
		return nil
	})
}

// Recoveries are the newest first
func (m *Manager) Recoveries() []Recovery {
	out := []Recovery{}
	for _, r := range m.State().Recoveries {
		out = append(out, *r)
	}
	slices.Reverse(out)
	return out
}

// serverAnswers is true when anything at that address reacts, its backups could still run with only OpenAdmin down
func (m *Manager) serverAnswers(id, rawURL string) bool {
	if n, ok := m.nodeByID(id); ok {
		rawURL = n.URL
		if !n.Paused {
			ctx, cancel := context.WithTimeout(context.Background(), readTimeout)
			err := m.rpcContext(ctx, n, "status", nil, nil)
			cancel()
			if answered(err) {
				return true
			}
		}
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return false
	}
	ports := []string{"22", "80", "443"}
	if p := u.Port(); p != "" {
		ports = append(ports, p)
	}
	found, dial := make(chan bool, len(ports)), dialServer
	for _, p := range ports {
		go func() {
			err := dial(net.JoinHostPort(u.Hostname(), p))
			found <- err == nil || errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ECONNRESET)
		}()
	}
	for range ports {
		if <-found {
			return true
		}
	}
	return false
}

// StillOnline asks the server now, the last health check can be a minute old
func (m *Manager) StillOnline(id string) bool { return m.serverAnswers(id, "") }

// LostServer is a server with saved kits and what can be recovered from them
type LostServer struct {
	ID       string        `json:"id"`
	Name     string        `json:"name"`
	SeenAt   time.Time     `json:"seen_at"`
	Removed  bool          `json:"removed,omitempty"`
	Online   bool          `json:"online"`
	Accounts []LostAccount `json:"accounts"`
}

type LostAccount struct {
	Account   string `json:"account"`
	Context   string `json:"context"`
	Owner     string `json:"owner"`
	Plan      string `json:"plan"`
	LastOK    string `json:"last_ok"`
	Snapshots int    `json:"snapshots"`
	Bytes     int64  `json:"bytes"`
	// Blocked says why it can't be recovered
	Blocked string `json:"blocked,omitempty"`
}

// KitServers lists the servers the master has kits of
func (m *Manager) KitServers() []LostServer {
	out := []LostServer{}
	files, _ := filepath.Glob(filepath.Join(KitsDir, "*.json"))
	for _, f := range files {
		if s, err := m.KitServer(strings.TrimSuffix(filepath.Base(f), ".json")); err == nil {
			out = append(out, s)
		}
	}
	slices.SortFunc(out, func(a, b LostServer) int { return strings.Compare(a.Name, b.Name) })
	return out
}

// KitServer is one of them, nothing in the answer opens a backup
func (m *Manager) KitServer(id string) (LostServer, error) {
	k, err := loadKitServer(id)
	if err != nil {
		return LostServer{}, errors.New("there are no saved backup keys of this server")
	}
	s := LostServer{ID: id, Name: k.Name, SeenAt: k.At, Accounts: []LostAccount{}}
	if n, ok := m.nodeByID(id); ok {
		s.Name = n.Name
		h, known := m.nodeHealth(id)
		s.Online = known && h.Online
	} else {
		s.Removed = true
	}
	info := map[string]kitAccount{}
	for _, a := range k.Accounts {
		info[a.Context] = a
	}
	files, _ := os.ReadDir(filepath.Join(KitsDir, id))
	for _, f := range files {
		raw, err := os.ReadFile(filepath.Join(KitsDir, id, f.Name()))
		if err != nil {
			continue
		}
		h, err := readKit(raw)
		if err != nil || f.Name() != h.Account.Context+".json" {
			continue
		}
		a := info[h.Account.Context]
		l := LostAccount{Account: h.Account.Username, Context: h.Account.Context, Owner: h.Account.Owner, Plan: h.Account.Plan, LastOK: a.LastOK, Snapshots: a.Snapshots, Bytes: a.RepoBytes}
		l.Blocked = m.recoverBlocked(id, k.At, h, a)
		s.Accounts = append(s.Accounts, l)
	}
	return s, nil
}

// recoverBlocked finds accounts that live on another server already
func (m *Manager) recoverBlocked(from string, seen time.Time, k kitHead, a kitAccount) string {
	st := m.State()
	for _, r := range st.Recoveries {
		if r.From == from && r.Context == k.Account.Context && r.taken() {
			if r.open() {
				return "being recovered on " + r.ToName
			}
			return "already on " + r.ToName
		}
	}
	for _, j := range st.Jobs {
		if j.Account == k.Account.Username && j.From == from && j.Status == JobCopied {
			return "already copied to " + j.ToName + ", finish that move"
		}
		if j.Account == k.Account.Username && j.From == from && j.Status == JobRunning {
			return "being moved to " + j.ToName
		}
		// a move that ended after the last look at this server
		if j.Account == k.Account.Username && j.From == from && j.Status == JobFinalized && j.FinishedAt.After(seen) {
			return "moved to " + j.ToName
		}
	}
	if a.HandedOver {
		return "its backups were handed over to another server"
	}
	if k.Key == nil {
		return "never backed up"
	}
	return ""
}

// RecoverRequest is what the admin chose on the recovery page
type RecoverRequest struct {
	Server   string   `json:"server"`
	To       string   `json:"to"`
	Accounts []string `json:"accounts"`
	As       string   `json:"as"`
	Snapshot string   `json:"snapshot"`
	Confirm  string   `json:"confirm"`
}

// StartRecover checks everything and queues the accounts, they are made one after another
func (m *Manager) StartRecover(q RecoverRequest) error {
	if !m.IsMaster() {
		return errors.New("only the master can recover accounts")
	}
	m.moveMu.Lock()
	defer m.moveMu.Unlock()
	lost, err := m.KitServer(q.Server)
	if err != nil {
		return err
	}
	switch {
	case q.Confirm != lost.Name:
		return fmt.Errorf("type %s to confirm that this server is gone", lost.Name)
	case q.To == q.Server:
		return errors.New("choose another server to recover to")
	case len(q.Accounts) == 0:
		return errors.New("choose at least one account")
	case (q.As != "" || q.Snapshot != "") && len(q.Accounts) != 1:
		return errors.New("a new name or a backup can only be chosen for one account")
	case q.As != "" && !kitNewNameRe.MatchString(q.As):
		return errors.New("the new name can have 3 to 20 lowercase letters and digits")
	case q.Snapshot != "" && !kitSnapshotRe.MatchString(q.Snapshot):
		return errors.New("this is not the ID of a backup")
	}
	if _, ok := m.liveNodeByID(q.To); !ok && q.To != LocalNode {
		return errors.New("unknown server to recover to")
	}
	k, _ := loadKitServer(q.Server)
	if m.serverAnswers(q.Server, k.URL) {
		return fmt.Errorf("%s still answers, so its accounts are not recovered. Move them instead, or turn the server off first", lost.Name)
	}
	var list []*Recovery
	for _, name := range q.Accounts {
		i := slices.IndexFunc(lost.Accounts, func(a LostAccount) bool { return a.Account == name })
		if i < 0 {
			return fmt.Errorf("there is no saved backup key for %s", name)
		}
		a := lost.Accounts[i]
		if a.Blocked != "" {
			return fmt.Errorf("%s can't be recovered: %s", name, a.Blocked)
		}
		if slices.ContainsFunc(list, func(r *Recovery) bool { return r.Context == a.Context }) {
			continue
		}
		r := &Recovery{ID: randomHex(8), Account: a.Account, Context: a.Context, From: q.Server, FromName: lost.Name, To: q.To, ToName: m.serverName(q.To), As: q.As, Snapshot: q.Snapshot, Status: "queued", StartedAt: time.Now()}
		var there bool
		if err := m.call(q.To, "has_account", accountArgs{Account: r.Name()}, &there); err != nil {
			return fmt.Errorf("%s could not be asked: %w", r.ToName, err)
		}
		if there {
			return fmt.Errorf("there is an account %s on %s already, choose a new name for it", r.Name(), r.ToName)
		}
		list = append(list, r)
	}
	// an older version has nothing that could recover them
	if err := m.call(q.To, "backups_recover_state", backupsArgs{Job: list[0].ID}, nil); err != nil {
		if oldServer(err) {
			return fmt.Errorf("%s runs an older version without account backups, update it first", m.serverName(q.To))
		}
		return err
	}
	if err := m.update(func(s *State) error {
		s.Recoveries = append(slices.Clone(s.Recoveries), list...)
		// finished ones go first, one whose old server still has to be stopped never does
		for i := 0; len(s.Recoveries) > 200 && i < len(s.Recoveries); {
			if r := s.Recoveries[i]; r.open() || r.Stop == "wanted" || r.Stop == "undo" {
				i++
				continue
			}
			s.Recoveries = slices.Delete(s.Recoveries, i, i+1)
		}
		return nil
	}); err != nil {
		return err
	}
	m.startRecoveries()
	return nil
}

// startRecoveries works through the queue, also after a restart
func (m *Manager) startRecoveries() {
	if !slices.ContainsFunc(m.Recoveries(), Recovery.open) || !m.recovering.CompareAndSwap(false, true) {
		return
	}
	go func() {
		defer m.recovering.Store(false)
		for !m.retired.Load() {
			next := (*Recovery)(nil)
			for _, r := range m.State().Recoveries {
				if r.open() {
					next = r
					break
				}
			}
			if next == nil {
				return
			}
			m.recoverOne(*next)
		}
	}()
}

func (m *Manager) failRecovery(r Recovery, stop string, cause error) {
	_ = m.saveRecovery(r.ID, func(x *Recovery) {
		// it may have come back and been stopped meanwhile
		if x.Stop == "done" {
			stop = map[string]string{"": "undo", "wanted": "done"}[stop]
		}
		x.Status, x.Error, x.Stop, x.FinishedAt = JobFailed, cause.Error(), stop, time.Now()
	})
	Notify("Account not recovered", r.Account+" from "+r.FromName+" to "+r.ToName+": "+cause.Error(), "warning")
}

func (m *Manager) recoverOne(r Recovery) {
	if r.Status == "queued" {
		k, _ := loadKitServer(r.From)
		if m.serverAnswers(r.From, k.URL) {
			m.failRecovery(r, "", errors.New(r.FromName+" answers again"))
			return
		}
		kit, err := os.ReadFile(kitPath(r.From, r.Context))
		if err != nil {
			m.failRecovery(r, "", errors.New("its backup key is not on the master any more"))
			return
		}
		// saved before anything starts, so the old server is stopped even when the master restarts now
		if err := m.saveRecovery(r.ID, func(x *Recovery) { x.Status, x.Stop = JobRunning, "wanted" }); err != nil {
			return
		}
		err = m.call(r.To, "backups_recover", backupsArgs{Job: r.ID, Account: r.Account, As: r.As, Snapshot: r.Snapshot, Kit: kit}, nil)
		if err != nil && answered(err) {
			m.failRecovery(r, "", err)
			return
		}
	}
	misses := 0
	for end := time.Now().Add(recoverMax); time.Now().Before(end) && !m.retired.Load(); time.Sleep(recoverPoll) {
		var st recoverState
		if err := m.call(r.To, "backups_recover_state", backupsArgs{Job: r.ID}, &st); err != nil {
			continue
		}
		if !st.Known {
			// the start may still be on its way
			if misses++; misses > 15 {
				m.failRecovery(r, "", errors.New("it did not start on "+r.ToName))
				return
			}
			continue
		}
		if !st.Done {
			continue
		}
		if st.OK {
			_ = m.saveRecovery(r.ID, func(x *Recovery) { x.Status, x.Note, x.FinishedAt = "done", st.Message, time.Now() })
			m.dueNow("kits " + r.To)
			Notify("Account recovered", r.Account+" from "+r.FromName+" runs on "+r.ToName+" now.", "info")
			return
		}
		// with the account half there its backups belong to the new server
		stop, there := "", true
		if m.retryCallOut(r.To, "has_account", accountArgs{Account: r.Name()}, &there) != nil || there {
			stop = "wanted"
			st.Message += ". The account is on " + r.ToName + " but not complete, check it or delete it there"
		}
		m.failRecovery(r, stop, errors.New(st.Message))
		return
	}
	if !m.retired.Load() {
		m.failRecovery(r, "wanted", errors.New("it took more than a day, check it on "+r.ToName))
	}
}

// settleStops tells a server that came back to leave the accounts alone that live elsewhere now
func (m *Manager) settleStops() {
	type key struct{ from, stop string }
	done := map[key][]string{}
	names := map[string]string{}
	for _, r := range m.State().Recoveries {
		if r.Stop != "wanted" && r.Stop != "undo" {
			continue
		}
		if r.From != LocalNode {
			if _, ok := m.liveNodeByID(r.From); !ok {
				continue
			}
			if h, ok := m.nodeHealth(r.From); !ok || !h.Online {
				continue
			}
		}
		var res backupsStopped
		if err := m.callLong(r.From, "backups_stop", backupsArgs{Account: r.Account, Undo: r.Stop == "undo"}, &res); err != nil {
			if m.due("stop "+r.ID, time.Hour) {
				Notify("Backups run on two servers", r.Account+" was recovered on "+r.ToName+", but its backups on "+r.FromName+" could not be stopped: "+err.Error(), "warning")
			}
			continue
		}
		was := r.Stop
		_ = m.saveRecovery(r.ID, func(x *Recovery) {
			switch {
			case was == "undo":
				x.Stop = ""
			case res.Gone && x.Stop == "wanted" && !x.open():
				x.Stop = "over"
			case x.Stop == "wanted":
				x.Stop = "done"
			case x.Stop == "":
				// the recovery failed while this server was being stopped
				x.Stop = "undo"
			}
		})
		if was == "wanted" && !res.Gone {
			done[key{r.From, was}] = append(done[key{r.From, was}], r.Account)
			names[r.From] = r.FromName
		}
	}
	for k, accounts := range done {
		Notify("A recovered server is back", names[k.from]+" answers again. Backups of "+strings.Join(accounts, ", ")+" are stopped there, the accounts live on another server now. Delete the old copies.", "warning")
	}
}

// stoppedOn are the accounts a server must not back up any more
func (m *Manager) stoppedOn(id string) []string {
	out := []string{}
	for _, r := range m.State().Recoveries {
		if r.From == id && (r.Stop == "wanted" || r.Stop == "done") && !slices.Contains(out, r.Account) {
			out = append(out, r.Account)
		}
	}
	return out
}

// handleStopped is asked by a server right after its start, that is sooner than the master finds out it's back
func (m *Manager) handleStopped(w http.ResponseWriter, r *http.Request) {
	n, ok := m.askingNode(w, r)
	if !ok {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{"accounts": m.stoppedOn(n.ID)})
}

// BackupsChecked is written once the master said which accounts live elsewhere, opencli can wait for it after a boot
var BackupsChecked = "/run/openpanel-backups-checked"

// checkStopped is the slave's side of handleStopped, false to try again
func (m *Manager) checkStopped() bool {
	st := m.State()
	req, err := http.NewRequest(http.MethodGet, st.MasterURL+backupsReturn, nil)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Cluster "+st.NodeID+":"+st.NodeSecret)
	resp, err := m.client(m.masterNode(st)).Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	var res struct {
		Accounts []string `json:"accounts"`
	}
	switch resp.StatusCode {
	case http.StatusOK:
		if json.NewDecoder(resp.Body).Decode(&res) != nil {
			return false
		}
	case http.StatusNotFound:
		// an older master recovers nothing
	default:
		return false
	}
	all := true
	for _, a := range res.Accounts {
		if !accountRe.MatchString(a) {
			continue
		}
		if _, err := m.backupsStop(a, false); err != nil {
			all = false
		}
	}
	if all {
		_ = os.WriteFile(BackupsChecked, []byte(time.Now().Format(time.RFC3339)+"\n"), 0600)
	}
	return all
}

type recoverState struct {
	Known   bool   `json:"known"`
	Done    bool   `json:"done"`
	OK      bool   `json:"ok"`
	Message string `json:"message,omitempty"`
}

func recoverFile(job, kind string) string {
	return filepath.Join(Dir, "jobs", "recover-"+job+"."+kind)
}

// startRecover leaves opencli running on its own, it outlives a restart of OpenAdmin
func startRecover(a backupsArgs) error {
	k, err := readKit(a.Kit)
	switch {
	case err != nil || k.Key == nil || k.Account.Username != a.Account:
		return errors.New("the kit is not for this account")
	case !tagRe.MatchString(a.Job), a.As != "" && !kitNewNameRe.MatchString(a.As), a.Snapshot != "" && !kitSnapshotRe.MatchString(a.Snapshot):
		return errors.New("invalid request")
	}
	if _, err := os.Stat(recoverFile(a.Job, "out")); err == nil {
		return nil
	}
	args := []string{"backups-recover", "--account=" + a.Account, "--json"}
	if a.Snapshot != "" {
		args = append(args, "--snapshot="+a.Snapshot)
	}
	if a.As != "" {
		args = append(args, "--as="+a.As)
	}
	if err := writeKit(recoverFile(a.Job, "out"), nil); err != nil {
		return errors.New("could not start the recovery")
	}
	if err := RunRecover(a.Job, a.Kit, args); err != nil {
		os.Remove(recoverFile(a.Job, "out"))
		return err
	}
	return nil
}

// RunRecover starts opencli with the kit as its stdin and writes what it says to the .out and .rc files, a var for tests
var RunRecover = func(job string, kit []byte, args []string) error {
	in := recoverFile(job, "in")
	if err := writeKit(in, kit); err != nil {
		return errors.New("could not start the recovery")
	}
	// the kit is deleted as soon as it is open
	script := `umask 077; in="$1"; out="$2"; rc="$3"; shift 3; exec <"$in"; rm -f "$in"; opencli "$@" >"$out" 2>"$out.err"; echo $? >"$rc"`
	full := append([]string{"--unit=" + recoverUnit + job, "--collect", "--quiet", "-p", "KillMode=process", "/bin/bash", "-c", script, "_", in, recoverFile(job, "out"), recoverFile(job, "rc")}, args...)
	if out, err := exec.Command("systemd-run", full...).CombinedOutput(); err != nil {
		os.Remove(in)
		return fmt.Errorf("could not start the recovery: %s", strings.TrimSpace(string(out)))
	}
	return nil
}

func readRecoverState(job string) recoverState {
	gone := recoverGone(job) // before the exit code is read, it's written right before the unit ends
	out, err := os.ReadFile(recoverFile(job, "out"))
	if err != nil {
		return recoverState{}
	}
	st := recoverState{Known: true}
	raw, err := os.ReadFile(recoverFile(job, "rc"))
	if err != nil {
		if gone {
			os.Remove(recoverFile(job, "in"))
			st.Done, st.Message = true, "it was cut off, the server may have restarted"
		}
		return st
	}
	var said struct {
		Message string `json:"message"`
		Error   string `json:"error"`
	}
	_ = json.Unmarshal(out, &said)
	if said.Error == "" && said.Message == "" {
		more, _ := os.ReadFile(recoverFile(job, "out.err"))
		_ = json.Unmarshal(more, &said)
	}
	rc, convErr := strconv.Atoi(strings.TrimSpace(string(raw)))
	st.Done, st.OK, st.Message = true, rc == 0 && convErr == nil && said.Error == "", said.Message
	if !st.OK {
		if st.Message = said.Error; st.Message == "" {
			st.Message = "opencli stopped without a reason"
		}
	}
	return st
}

// kitBundle is everything saved about one server, for the next master
type kitBundle struct {
	Server kitServer         `json:"server"`
	Kits   []json.RawMessage `json:"kits"`
}

const maxBundles = 5 << 20

// bundleKits leaves out the next master itself and stops before the request gets too big
func bundleKits(except string) []kitBundle {
	out := []kitBundle{}
	files, _ := filepath.Glob(filepath.Join(KitsDir, "*.json"))
	size := 0
	for _, f := range files {
		s, err := loadKitServer(strings.TrimSuffix(filepath.Base(f), ".json"))
		if err != nil || s.ID == except {
			continue
		}
		b := kitBundle{Server: s}
		kits, _ := filepath.Glob(filepath.Join(KitsDir, s.ID, "*.json"))
		for _, k := range kits {
			if raw, err := os.ReadFile(k); err == nil {
				if _, err := readKit(raw); err == nil {
					b.Kits = append(b.Kits, raw)
					size += len(raw) + 400
				}
			}
		}
		if size > maxBundles {
			break
		}
		out = append(out, b)
	}
	return out
}

func unpackKits(list []kitBundle) int {
	n := 0
	for _, b := range list {
		accounts, _ := json.Marshal(b.Server.Accounts)
		node := Node{ID: b.Server.ID, Name: b.Server.Name, URL: b.Server.URL}
		if storeKits(node, backupsKits{Rev: b.Server.Rev, Kits: b.Kits, Accounts: accounts}, kitServer{}) != nil {
			continue
		}
		// when it was really last seen
		if s, err := loadKitServer(node.ID); err == nil {
			s.At = b.Server.At
			_ = writeJSONFile(kitServerPath(node.ID), s)
		}
		n++
	}
	return n
}

// recoveriesFor swaps the ids of the two servers that change places
func recoveriesFor(list []*Recovery, next, self string) []*Recovery {
	swap := func(id string) string {
		switch id {
		case next:
			return LocalNode
		case LocalNode:
			return self
		}
		return id
	}
	out := make([]*Recovery, 0, len(list))
	for _, r := range list {
		c := *r
		c.From, c.To = swap(c.From), swap(c.To)
		out = append(out, &c)
	}
	return out
}
