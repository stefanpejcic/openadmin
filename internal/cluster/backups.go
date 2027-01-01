package cluster

// Account backups of every server. A kit opens an account's backups, so it only travels inside signed cluster calls and never into a page, a log or an error

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// BackupsCLI runs "opencli backups-*", a kit goes in over stdin
type BackupsCLI interface {
	Output(ctx context.Context, actor string, stdin []byte, args ...string) ([]byte, error)
}

const (
	backupsActor     = "openadmin|cluster|"
	backupsListWait  = 20 * time.Second
	handoffWait      = 4 * time.Minute
	takeoverWait     = 20 * time.Minute
	maxKit           = 1 << 20
	backupsRetry     = 5 * time.Minute
	errNoBackupsHere = "account backups are not available on this server"
)

// slowActions get more than the 30s the server gives an answer
var slowActions = map[string]time.Duration{
	"opencli":          opencliTimeout + time.Minute,
	"backups_accounts": time.Minute,
	"backups_kits":     2 * time.Minute,
	"backups_handoff":  handoffWait,
	"backups_stop":     handoffWait,
	"backups_takeover": takeoverWait,
}

var (
	kitContextRe  = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,63}$`)
	kitSnapshotRe = regexp.MustCompile(`^[0-9a-f]{8,64}$`)
	kitNewNameRe  = regexp.MustCompile(`^[a-z0-9]{3,20}$`)
)

// refusedError is a refusal of a server that did answer, everything else means it couldn't be reached
type refusedError struct{ server, text string }

func (e refusedError) Error() string { return e.server + ": " + e.text }

func answered(err error) bool {
	var a refusedError
	return err == nil || errors.As(err, &a)
}

// callLong is call for what takes minutes
func (m *Manager) callLong(id, action string, data, out any) error {
	if id == LocalNode {
		return m.call(id, action, data, out)
	}
	n, ok := m.liveNodeByID(id)
	if !ok {
		return errors.New("unknown server")
	}
	c := *m.client(n)
	if wait := slowActions[action]; wait > c.Timeout {
		c.Timeout = wait
	}
	return m.rpcWith(context.Background(), &c, n, action, data, out)
}

// kitHead is the part of a kit the cluster looks at, the rest stays as opencli wrote it
type kitHead struct {
	Version int `json:"version"`
	Account struct {
		Username string `json:"username"`
		Context  string `json:"context"`
		Owner    string `json:"owner"`
		Plan     string `json:"plan"`
	} `json:"account"`
	Key *struct {
		Folder string `json:"folder"`
	} `json:"key"`
	Enrolled struct {
		Enabled bool `json:"enabled"`
	} `json:"enrolled"`
}

var errBadKit = errors.New("the server sent no usable backup key")

func readKit(raw []byte) (kitHead, error) {
	var k kitHead
	if len(raw) > maxKit || json.Unmarshal(raw, &k) != nil || k.Version != 1 || !kitContextRe.MatchString(k.Account.Context) || !accountRe.MatchString(k.Account.Username) {
		return k, errBadKit
	}
	return k, nil
}

type backupsArgs struct {
	Account  string          `json:"account,omitempty"`
	Undo     bool            `json:"undo,omitempty"`
	Have     string          `json:"have,omitempty"`
	Job      string          `json:"job,omitempty"`
	As       string          `json:"as,omitempty"`
	Snapshot string          `json:"snapshot,omitempty"`
	Kit      json.RawMessage `json:"kit,omitempty"`
}

type backupsKits struct {
	Rev  string            `json:"rev"`
	Same bool              `json:"same,omitempty"`
	Kits []json.RawMessage `json:"kits,omitempty"`
	// Failed are contexts of accounts without a kit in this answer, the master keeps what it has
	Failed   []string        `json:"failed,omitempty"`
	Accounts json.RawMessage `json:"accounts,omitempty"`
}

// backupsStopped says if the account is there at all, one that is gone needs no stopping
type backupsStopped struct {
	Gone bool `json:"gone,omitempty"`
}

func (m *Manager) backupsRun(wait time.Duration, stdin []byte, args ...string) ([]byte, error) {
	if m.Backups == nil {
		return nil, errors.New(errNoBackupsHere)
	}
	ctx, cancel := context.WithTimeout(context.Background(), wait)
	defer cancel()
	return m.Backups.Output(ctx, backupsActor, stdin, args...)
}

// backupsAction is the part of handleAction for account backups, ok is false for any other action
func (m *Manager) backupsAction(action string, raw json.RawMessage) (out any, ok bool, err error) {
	if !strings.HasPrefix(action, "backups_") {
		return nil, false, nil
	}
	var a backupsArgs
	if len(raw) > 0 && json.Unmarshal(raw, &a) != nil {
		return nil, true, errors.New("invalid request")
	}
	switch action {
	case "backups_accounts":
		out, err = m.backupsAccounts()
		return out, true, err
	case "backups_kits":
		out, err = m.backupsKits(a.Have)
		return out, true, err
	case "backups_recover_state":
		if !tagRe.MatchString(a.Job) {
			return nil, true, errors.New("invalid job")
		}
		return readRecoverState(a.Job), true, nil
	}
	if !accountRe.MatchString(a.Account) {
		return nil, true, errors.New("invalid account")
	}
	switch action {
	case "backups_stop":
		out, err = m.backupsStop(a.Account, a.Undo)
	case "backups_handoff":
		var kit []byte
		if kit, err = m.backupsRun(handoffWait-30*time.Second, nil, "backups-handoff", "--account="+a.Account, "--json"); err == nil {
			_, err = readKit(kit)
			out = json.RawMessage(kit)
		}
	case "backups_takeover":
		out, err = map[string]bool{"ok": true}, m.backupsTakeover(a.Account, a.Kit)
	case "backups_recover":
		out, err = map[string]bool{"ok": true}, startRecover(a)
	default:
		return nil, false, nil
	}
	return out, true, err
}

func (m *Manager) backupsAccounts() (json.RawMessage, error) {
	out, err := m.backupsRun(backupsListWait, nil, "backups-accounts", "--json")
	if err != nil {
		return nil, err
	}
	var list []json.RawMessage
	if json.Unmarshal(out, &list) != nil {
		return nil, errors.New("the list of accounts could not be read")
	}
	return json.Marshal(list)
}

// backupsKits gives the kits of every account, only when they differ from what the master has
func (m *Manager) backupsKits(have string) (backupsKits, error) {
	accounts, err := m.backupsAccounts()
	if err != nil {
		return backupsKits{}, err
	}
	res := backupsKits{Accounts: accounts}
	all, err := m.backupsRun(time.Minute, nil, "backups-kit", "--all", "--json")
	if err != nil {
		return backupsKits{}, err
	}
	if json.Unmarshal(all, &res.Kits) != nil {
		return backupsKits{}, errBadKit
	}
	made := map[string]bool{}
	for _, raw := range res.Kits {
		if k, err := readKit(raw); err == nil {
			made[k.Account.Context] = true
		}
	}
	// an account without a kit was never backed up or its kit failed, neither means that it was deleted
	var rows []struct{ Context string }
	_ = json.Unmarshal(accounts, &rows)
	for _, r := range rows {
		if !made[r.Context] {
			res.Failed = append(res.Failed, r.Context)
		}
	}
	slices.Sort(res.Failed)
	h := sha256.New()
	for _, k := range res.Kits {
		fmt.Fprintf(h, "%d\x00%s", len(k), k)
	}
	fmt.Fprintf(h, "%q", res.Failed)
	if res.Rev = hex.EncodeToString(h.Sum(nil)); res.Rev == have {
		res.Same, res.Kits = true, nil
	}
	return res, nil
}

// backupsStop turns an account's backups off here the way a handoff does, undo turns them on again as they were
func (m *Manager) backupsStop(account string, undo bool) (backupsStopped, error) {
	there, err := m.hasAccount(account)
	if err != nil {
		return backupsStopped{}, err
	}
	if !there {
		return backupsStopped{Gone: true}, nil
	}
	args := []string{"backups-handoff", "--account=" + account, "--json"}
	if undo {
		args = append(args, "--undo")
	}
	_, err = m.backupsRun(handoffWait-30*time.Second, nil, args...)
	return backupsStopped{}, err
}

func (m *Manager) backupsTakeover(account string, kit []byte) error {
	k, err := readKit(kit)
	if err != nil || k.Account.Username != account {
		return errors.New("the kit is not for this account")
	}
	if k.Key != nil {
		_, err = m.backupsRun(takeoverWait-time.Minute, kit, "backups-takeover", "--account="+account, "--json")
		return err
	}
	// never backed up, so this server starts on its own
	if _, err := m.backupsStop(account, true); err != nil {
		return err
	}
	if k.Enrolled.Enabled {
		_, _ = m.backupsRun(time.Minute, nil, "backups-enable", "--account="+account)
	}
	return nil
}

// BackupsServer is what one server of the cluster says about its accounts
type BackupsServer struct {
	ID       string          `json:"id"`
	Name     string          `json:"name"`
	State    string          `json:"state"` // ok, unreachable, older, paused or error
	Error    string          `json:"error,omitempty"`
	SeenAt   time.Time       `json:"seen_at,omitzero"`
	Known    int             `json:"known_accounts,omitempty"`
	Accounts json.RawMessage `json:"accounts"`
}

// BackupsOfServers asks every server at once. One that doesn't answer stays in the list, an empty place would look like all is well
func (m *Manager) BackupsOfServers() []BackupsServer {
	nodes := m.State().Nodes
	out := make([]BackupsServer, len(nodes)+1)
	ask := func(i int, id, name string) {
		s := BackupsServer{ID: id, Name: name, State: "ok"}
		ctx, cancel := context.WithTimeout(context.Background(), backupsListWait)
		defer cancel()
		err := m.callContext(ctx, id, "backups_accounts", nil, &s.Accounts)
		switch {
		case err == nil:
		case oldServer(err):
			s.State = "older"
		case id == LocalNode || answered(err):
			s.State, s.Error = "error", strings.TrimPrefix(err.Error(), name+": ")
		default:
			s.State = "unreachable"
		}
		out[i] = s
	}
	var wg sync.WaitGroup
	wg.Go(func() { ask(0, LocalNode, m.displayName()) })
	for i, n := range nodes {
		if n.Paused {
			out[i+1] = BackupsServer{ID: n.ID, Name: n.Name, State: "paused"}
			continue
		}
		if h, ok := m.nodeHealth(n.ID); ok && !h.Online {
			out[i+1] = BackupsServer{ID: n.ID, Name: n.Name, State: "unreachable"}
			continue
		}
		wg.Go(func() { ask(i+1, n.ID, n.Name) })
	}
	wg.Wait()
	for i := range out {
		if out[i].State != "unreachable" {
			continue
		}
		if k, err := loadKitServer(out[i].ID); err == nil {
			out[i].SeenAt, out[i].Known = k.At, len(k.Accounts)
		}
	}
	return out
}

// backupsTick is run by the master with every health check
func (m *Manager) backupsTick() {
	m.settleStops()
	m.settleMoves()
	m.collectKits()
	m.startRecoveries()
}

// due is true when key wasn't tried for a while
func (m *Manager) due(key string, every time.Duration) bool {
	m.backupsMu.Lock()
	defer m.backupsMu.Unlock()
	if m.backupsAt == nil {
		m.backupsAt = map[string]time.Time{}
	}
	if time.Since(m.backupsAt[key]) < every {
		return false
	}
	m.backupsAt[key] = time.Now()
	return true
}

func (m *Manager) dueNow(key string) {
	m.backupsMu.Lock()
	delete(m.backupsAt, key)
	m.backupsMu.Unlock()
}

func removeIfThere(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
