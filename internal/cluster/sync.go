package cluster

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"openadmin/internal/config"
	"openadmin/internal/iplookup"
)

const (
	GroupCore        = "core"
	GroupSecrets     = "secrets"
	GroupNameservers = "nameservers"

	filePrefix = "file:"
	followPoll = 5 * time.Minute
	keepBackup = 10
)

// ini files are synced key by key because they mix shared values with per-server ones like the license
var (
	iniCoreSections = map[string]map[string]bool{
		"openpanel": {"USERS": true, "LOGS": true, "STATS": true, "DOCKER": true, "SECURITY": true, "FILES": true, "DATABASES": true},
		"admin":     {"USERS": true, "RESELLERS": true, "PANEL": true},
	}
	iniCoreKeys = map[string]bool{
		"openpanel:DEFAULT.dir": true, "openpanel:DEFAULT.brand_name": true, "openpanel:DEFAULT.logo": true, "openpanel:DEFAULT.favicon": true,
		"openpanel:DEFAULT.logout_url": true, "openpanel:DEFAULT.enabled_modules": true,
		"openpanel:PANEL.autoupdate": true, "openpanel:PANEL.autopatch": true, "openpanel:PANEL.template": true,
		"openpanel:PANEL.screenshots": true, "openpanel:PANEL.favicons": true, "openpanel:PANEL.temporary_links": true, "openpanel:PANEL.public_ip_url": true, "openpanel:PANEL.country_url": true, "openpanel:PANEL.eol_url": true, "openpanel:PANEL.pagespeed_check": true, "openpanel:PANEL.vulnerability_check": true, "openpanel:PANEL.image_versions": true, "openpanel:PANEL.suffix_list": true, "openpanel:PANEL.cloudflare_ranges": true, "openpanel:PANEL.usage_stats": true, "openpanel:PANEL.usage_stats_share": true, "openpanel:PANEL.favorites_items": true,
		"openpanel:PANEL.terminal_timeout": true, "openpanel:PANEL.menu_style": true, "openpanel:PANEL.applications_dashboard_items": true,
	}
	iniSecretSections = map[string]map[string]bool{
		"openpanel": {"SMTP": true, "CAPTCHA": true, "AI": true},
		"admin":     {"CLOUDFLARE": true},
	}
	iniNever = map[string]bool{"openpanel:SMTP.mail_security_token": true}
	iniNS    = map[string]bool{"openpanel:DEFAULT.ns1": true, "openpanel:DEFAULT.ns2": true, "openpanel:DEFAULT.ns3": true, "openpanel:DEFAULT.ns4": true}

	fileGlobs = []string{
		"/etc/openpanel/openpanel/features/*.txt",
		"/etc/openpanel/openpanel/custom_code/*",
		"/etc/openpanel/openpanel/conf/blacklist_useragents.txt",
		"/etc/openpanel/openpanel/conf/domain_restriction.txt",
		"/etc/openpanel/openadmin/config/forbidden_usernames.txt",
		"/etc/openpanel/openadmin/config/notifications.ini",
		"/etc/openpanel/bind9/zone_template.txt",
		"/etc/openpanel/bind9/zone_template_ipv6.txt",
		imunifyPatternsPath,
	}
	// files that hold a key, they go with the secrets group and are masked in the diff
	secretFileGlobs = []string{
		"/etc/openpanel/openpanel/service/pagespeed.api",
	}
)

func iniPath(file string) string {
	if file == "admin" {
		return config.AdminConfigPath
	}
	return config.OpenpanelConfigPath
}

// classify says which group a key belongs to, "" means it never leaves this server, apply checks it too so a bad master can't write anywhere else
func classify(key string) string {
	if key == imunifyIgnoreKey || isImunifySetting(key) {
		return GroupCore
	}
	if e, _, ok := extraOf(key); ok {
		return e.Group
	}
	if path, ok := strings.CutPrefix(key, filePrefix); ok {
		if filepath.Clean(path) != path {
			return ""
		}
		if matchesAny(versionedGlobs, path) || matchesAny(hostingGlobs, path) {
			return GroupHosting
		}
		for _, g := range fileGlobs {
			if ok, _ := filepath.Match(g, path); ok {
				return GroupCore
			}
		}
		for _, g := range secretFileGlobs {
			if ok, _ := filepath.Match(g, path); ok {
				return GroupSecrets
			}
		}
		return ""
	}
	file, rest, ok := strings.Cut(key, ":")
	if !ok || (file != "openpanel" && file != "admin") {
		return ""
	}
	section, _, ok := strings.Cut(rest, ".")
	if !ok || iniNever[key] {
		return ""
	}
	switch {
	case iniNS[key]:
		return GroupNameservers
	case iniCoreKeys[key], iniCoreSections[file][section]:
		return GroupCore
	case iniSecretSections[file][section]:
		return GroupSecrets
	}
	return ""
}

// Snapshot is every shareable value of a server
type Snapshot struct {
	Rev    string            `json:"rev"`
	Values map[string]string `json:"values"`
	// Version is empty from masters older than 2.2.1
	Version string `json:"version,omitempty"`
}

// BuildSnapshot has everything, coreSnapshot only what is cheap enough to read every few seconds
func BuildSnapshot() (*Snapshot, error) { return buildSnapshot(true) }
func coreSnapshot() (*Snapshot, error)  { return buildSnapshot(false) }

func buildSnapshot(all bool) (*Snapshot, error) {
	values := map[string]string{}
	for _, file := range []string{"openpanel", "admin"} {
		for section, kv := range config.Load(iniPath(file)) {
			for k, v := range kv {
				key := file + ":" + section + "." + k
				if classify(key) != "" {
					values[key] = v
				}
			}
		}
	}
	globs := slices.Concat(fileGlobs, secretFileGlobs)
	if all {
		globs = slices.Concat(globs, hostingGlobs, versionedGlobs)
		readExtras(values)
	}
	for _, g := range globs {
		matches, err := filepath.Glob(g)
		if err != nil {
			return nil, err
		}
		for _, path := range matches {
			if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() || info.Size() > 2<<20 {
				continue
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return nil, err
			}
			values[filePrefix+path] = string(raw)
		}
	}
	if v, ok := imunifyIgnoreValue(); ok {
		values[imunifyIgnoreKey] = v
	}
	if settings, ok := imunifySettingValues(); ok {
		maps.Copy(values, settings)
	}
	return &Snapshot{Rev: snapshotRev(values), Values: values}, nil
}

func snapshotRev(values map[string]string) string {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	for _, k := range keys {
		fmt.Fprintf(h, "%s\x00%s\x00", k, values[k])
	}
	return hex.EncodeToString(h.Sum(nil))[:16]
}

type Change struct {
	Key    string `json:"key"`
	Group  string `json:"group"`
	Old    string `json:"old"`
	New    string `json:"new"`
	Pinned bool   `json:"pinned,omitempty"`
}

func hasString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// diff lists what applying remote would change, keys missing on the master are left alone
func diff(local, remote map[string]string, groups, pinned []string) []Change {
	changes := []Change{}
	for k, v := range remote {
		group := classify(k)
		if group == "" || !hasString(groups, group) || local[k] == v {
			continue
		}
		c := Change{Key: k, Group: group, Old: local[k], New: v, Pinned: isPinned(pinned, k)}
		changes = append(changes, c)
	}
	sort.Slice(changes, func(i, j int) bool { return changes[i].Key < changes[j].Key })
	return changes
}

// masked keeps secrets out of the preview, showing that one changed is enough
func masked(changes []Change) []Change {
	for i := range changes {
		c := &changes[i]
		if c.Group == GroupSecrets {
			if c.Old != "" {
				c.Old = "********"
			}
			if c.New != "" {
				c.New = "********"
			}
		}
		if strings.HasPrefix(c.Key, filePrefix) || (c.Key != imunifyIgnoreKey && strings.Contains(c.Old+c.New, "\n")) {
			c.Old = fmt.Sprintf("(%d bytes)", len(c.Old))
			c.New = fmt.Sprintf("(%d bytes)", len(c.New))
		}
		if c.Key == imunifyIgnoreKey {
			c.Old, c.New = strings.ReplaceAll(c.Old, "\n", ", "), strings.ReplaceAll(c.New, "\n", ", ")
		}
	}
	return changes
}

func (m *Manager) fetchMasterSnapshot() (*Snapshot, error) {
	st := m.State()
	if st.Role != RoleSlave {
		return nil, errors.New("this server is not a slave")
	}
	req, err := http.NewRequest(http.MethodGet, st.MasterURL+"/_cluster/snapshot", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Cluster "+st.NodeID+":"+st.NodeSecret)
	resp, err := m.client(m.masterNode(st)).Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not reach the master: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRPCBody*4))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("master answered: %s", strings.TrimSpace(string(body)))
	}
	var snap Snapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		return nil, errors.New("master sent an unreadable snapshot")
	}
	m.ownPublicIP(snap.Values)
	return &snap, nil
}

// ownPublicIP: a master that doesn't ask a service has its own address in the setting, here it has to be this server's
func (m *Manager) ownPublicIP(values map[string]string) {
	const key = "openpanel:PANEL." + iplookup.IPKey
	if v := values[key]; iplookup.FixedIP(v) == "" && !iplookup.Off(v) {
		return
	}
	own := iplookup.FixedIP(config.Load(config.OpenpanelConfigPath).Get("PANEL", iplookup.IPKey, ""))
	if own == "" {
		if ip := net.ParseIP(m.PublicIP); ip != nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
			own = ip.String()
		}
	}
	if own == "" {
		delete(values, key)
		return
	}
	values[key] = own
}

// PreviewPull shows what a sync from the master would change on this slave
func (m *Manager) PreviewPull(groups []string) ([]Change, error) {
	remote, err := m.fetchMasterSnapshot()
	if err != nil {
		return nil, err
	}
	local, err := BuildSnapshot()
	if err != nil {
		return nil, err
	}
	st := m.State()
	if len(groups) == 0 {
		groups = st.Groups
	}
	fit(local.Values, remote.Values, remote.Version == m.Version)
	values, _ := mergeFromMaster(local.Values, remote.Values, st.FromMaster)
	return masked(diff(local.Values, values, groups, st.Pinned)), nil
}

type SyncResult struct {
	Applied int    `json:"applied"`
	Skipped int    `json:"skipped"`
	Message string `json:"message"`
	// Services says which panels reload for it, "" when everything applied live
	Services string `json:"services,omitempty"`
}

// Pull applies the master's settings here, pinned keys stay as they are
func (m *Manager) Pull(groups []string) (SyncResult, error) {
	st := m.State()
	if len(groups) == 0 {
		groups = st.Groups
	}
	remote, err := m.fetchMasterSnapshot()
	if err != nil {
		return SyncResult{}, m.recordSync(st.LastRev, err)
	}
	DropImunifyCache()
	local, err := BuildSnapshot()
	if err != nil {
		return SyncResult{}, m.recordSync(st.LastRev, err)
	}
	fit(local.Values, remote.Values, remote.Version == m.Version)
	values, fromMaster := mergeFromMaster(local.Values, remote.Values, st.FromMaster)
	changes := diff(local.Values, values, groups, st.Pinned)
	res := SyncResult{}
	var apply []Change
	for _, c := range changes {
		if c.Pinned {
			res.Skipped++
		} else {
			apply = append(apply, c)
		}
	}
	res.Applied = len(apply)
	rev, failed, listFailed := m.fitRev(remote), "", false
	if len(apply) > 0 {
		var ie imunifyError
		var xe extrasError
		err := applyChanges(apply, st.FromMaster)
		if errors.As(err, &xe) {
			res.Applied -= xe.failed
			rev, failed = "", ", "+strings.ReplaceAll(xe.Error(), "\n", ", ")
		}
		if errors.As(err, &ie) {
			res.Applied -= ie.failed
			rev, failed, listFailed = "", failed+", "+ie.Error(), ie.list != nil
		} else if err != nil && len(xe.errs) == 0 {
			return SyncResult{}, m.recordSync(st.LastRev, err)
		}
		res.Services = planApply(apply).run()
	}
	_, listRead := local.Values[imunifyIgnoreKey]
	if _, settingsRead := local.Values[imunifyPrefix+"MALWARE_SCAN_SCHEDULE.interval"]; imunifyInstalled() && (!listRead || !settingsRead) {
		// ImunifyAV didn't answer, follow mode tries again
		rev = ""
	}
	res.Message = fmt.Sprintf("%d setting(s) applied, %d pinned and kept", res.Applied, res.Skipped) + failed
	if res.Applied > 0 {
		Notify("Settings synced from the master", res.Message+".", "info")
	}
	_ = m.update(func(s *State) error {
		s.LastRev, s.LastSyncAt, s.LastSyncMsg = rev, time.Now(), res.Message
		owned := map[string][]string{}
		for k, v := range s.FromMaster {
			owned[k] = v
		}
		for k, v := range fromMaster {
			if !hasString(s.Pinned, k) && (k != imunifyIgnoreKey || !listFailed) {
				owned[k] = v
			}
		}
		s.FromMaster = owned
		return nil
	})
	return res, nil
}

func (m *Manager) recordSync(rev string, cause error) error {
	Notify("Settings sync from the master failed", cause.Error(), "warning")
	_ = m.update(func(s *State) error {
		s.LastRev, s.LastSyncAt, s.LastSyncMsg = rev, time.Now(), "failed: "+cause.Error()
		return nil
	})
	return cause
}

func backupDir() string { return filepath.Join(Dir, "backups") }

// backup copies every file a change touches, a file that didn't exist yet is listed so rollback removes it
func backup(paths []string, imunify *imunifyBackup, extras map[string]string, before map[string][]string) error {
	dir := filepath.Join(backupDir(), time.Now().Format("20060102-150405.000"))
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	var missing []string
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if errors.Is(err, os.ErrNotExist) {
			missing = append(missing, p)
			continue
		}
		if err != nil {
			return err
		}
		dst := filepath.Join(dir, "files", p)
		if err := os.MkdirAll(filepath.Dir(dst), 0700); err != nil {
			return err
		}
		if err := os.WriteFile(dst, raw, 0600); err != nil {
			return err
		}
	}
	if err := writeJSONFile(filepath.Join(dir, "missing.json"), missing); err != nil {
		return err
	}
	if err := writeJSONFile(filepath.Join(dir, fromMasterName), before); err != nil {
		return err
	}
	if len(extras) > 0 {
		if err := writeJSONFile(filepath.Join(dir, extrasName), extras); err != nil {
			return err
		}
	}
	if imunify != nil {
		if err := writeJSONFile(filepath.Join(dir, imunifyBackupName), imunify); err != nil {
			return err
		}
	}
	entries, err := os.ReadDir(backupDir())
	if err == nil && len(entries) > keepBackup {
		for _, e := range entries[:len(entries)-keepBackup] {
			os.RemoveAll(filepath.Join(backupDir(), e.Name()))
		}
	}
	return nil
}

// applyChanges writes the changes, before is what the master owned in the merged lists until now, undo needs it
func applyChanges(changes []Change, before map[string][]string) error {
	touched := map[string]bool{}
	var ignored *Change
	was, settings, extras := map[string]string{}, map[string]string{}, map[string]string{}
	for _, c := range changes {
		if classify(c.Key) == "" {
			return fmt.Errorf("refusing to sync %q", c.Key)
		}
		if c.Key == imunifyIgnoreKey {
			ignored = &c
			continue
		}
		if isImunifySetting(c.Key) {
			was[c.Key], settings[c.Key] = c.Old, c.New
			continue
		}
		if _, _, ok := extraOf(c.Key); ok {
			extras[c.Key] = c.Old
			continue
		}
		if path, ok := strings.CutPrefix(c.Key, filePrefix); ok {
			touched[path] = true
		} else {
			file, _, _ := strings.Cut(c.Key, ":")
			touched[iniPath(file)] = true
		}
	}
	paths := make([]string, 0, len(touched))
	for p := range touched {
		paths = append(paths, p)
	}
	var imunify *imunifyBackup
	if ignored != nil || len(settings) > 0 {
		imunify = &imunifyBackup{Settings: was}
		if ignored != nil {
			imunify.Old, imunify.New = ignored.Old, ignored.New
		}
	}
	if err := backup(paths, imunify, extras, before); err != nil {
		return fmt.Errorf("could not back up current settings: %w", err)
	}

	loaded := map[string]config.Data{}
	for _, c := range changes {
		if _, _, ok := extraOf(c.Key); ok || c.Key == imunifyIgnoreKey || isImunifySetting(c.Key) {
			continue
		}
		if path, ok := strings.CutPrefix(c.Key, filePrefix); ok {
			if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
				return err
			}
			if err := os.WriteFile(path, []byte(c.New), 0644); err != nil {
				return err
			}
			continue
		}
		file, rest, _ := strings.Cut(c.Key, ":")
		section, key, _ := strings.Cut(rest, ".")
		if loaded[file] == nil {
			loaded[file] = config.Load(iniPath(file))
		}
		loaded[file].Set(section, key, c.New)
	}
	for file, data := range loaded {
		if err := config.Save(iniPath(file), data); err != nil {
			return err
		}
	}
	extrasErr := applyExtras(changes)
	// last, so a stopped ImunifyAV doesn't keep the other settings from applying
	var ie imunifyError
	if ignored != nil {
		if ie.list = changeImunifyIgnored(ignored.Old, ignored.New); ie.list != nil {
			ie.failed++
		}
	}
	if len(settings) > 0 {
		if ie.settings = changeImunifySettings(settings); ie.settings != nil {
			ie.failed += len(settings)
		}
	}
	if ie.failed > 0 {
		return errors.Join(extrasErr, ie)
	}
	return extrasErr
}

// Rollback restores the newest backup and says which panels reload for it
func (m *Manager) Rollback() (name, services string, err error) {
	entries, err := os.ReadDir(backupDir())
	if err != nil || len(entries) == 0 {
		return "", "", errors.New("there is no backup to restore")
	}
	before, err := BuildSnapshot()
	if err != nil {
		return "", "", err
	}
	latest := filepath.Join(backupDir(), entries[len(entries)-1].Name())
	root := filepath.Join(latest, "files")
	err = filepath.WalkDir(root, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil || d.IsDir() {
			return walkErr
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(strings.TrimPrefix(p, root), raw, 0644)
	})
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", "", err
	}
	if raw, err := os.ReadFile(filepath.Join(latest, "missing.json")); err == nil {
		var missing []string
		_ = json.Unmarshal(raw, &missing)
		for _, p := range missing {
			if classify(filePrefix+p) != "" {
				os.Remove(p)
			}
		}
	}
	listErr := errors.Join(undoExtras(latest), undoImunify(latest))
	var fromMaster map[string][]string
	raw, ownedErr := os.ReadFile(filepath.Join(latest, fromMasterName))
	if ownedErr == nil {
		ownedErr = json.Unmarshal(raw, &fromMaster)
	}
	if err := os.RemoveAll(latest); err != nil {
		return "", "", err
	}
	_ = m.update(func(s *State) error {
		s.LastRev, s.LastSyncAt, s.LastSyncMsg = "", time.Now(), "last sync undone"
		// backups from before 2.1.0 don't have it
		if ownedErr == nil {
			s.FromMaster = fromMaster
		}
		return nil
	})
	after, err := BuildSnapshot()
	if err != nil {
		return "", "", err
	}
	return filepath.Base(latest), planApply(snapshotChanges(before.Values, after.Values)).run(), listErr
}

// UnsyncedCount is how many shared values changed on the master since the last push
func (m *Manager) UnsyncedCount() int {
	st := m.State()
	if st.Role != RoleMaster || st.LastSynced == nil {
		return 0
	}
	snap, err := coreSnapshot()
	if err != nil {
		return 0
	}
	return len(diff(st.LastSynced, snap.Values, []string{GroupCore}, nil))
}

// markSyncedIfCaughtUp takes the current values as the baseline once every live slave already has them, a slave that pulled or follows never goes through a push
func (m *Manager) markSyncedIfCaughtUp() {
	if m.UnsyncedCount() == 0 {
		return
	}
	nodes := m.LiveNodes()
	if len(nodes) == 0 {
		return
	}
	for _, n := range nodes {
		changes, err := m.PreviewPush(n.ID, []string{GroupCore})
		if err != nil {
			return
		}
		for _, c := range changes {
			// a pinned key differs on purpose and is never pushed
			if !c.Pinned {
				return
			}
		}
	}
	m.MarkSynced()
}

// MarkSynced records the current values as the baseline once a push went through
func (m *Manager) MarkSynced() {
	snap, err := coreSnapshot()
	if err != nil {
		return
	}
	_ = m.update(func(s *State) error {
		s.LastSynced = snap.Values
		return nil
	})
}

// SetSlaveSettings saves this slave's sync mode and pinned keys
func (m *Manager) SetSlaveSettings(mode string, pinned, groups []string) error {
	if mode != ModeManual && mode != ModeFollow {
		return errors.New("unknown sync mode")
	}
	return m.update(func(s *State) error {
		if s.Role != RoleSlave {
			return errors.New("this server is not a slave")
		}
		s.Mode, s.Pinned = mode, pinned
		if len(groups) > 0 {
			s.Groups = groups
		}
		return nil
	})
}

// Watched is called while somebody looks at the servers, they are checked more often then
func (m *Manager) Watched() { m.watchedAt.Store(time.Now().Unix()) }

// pause is the time between two checks
func (m *Manager) pause() {
	for range 6 {
		time.Sleep(5 * time.Second)
		if time.Now().Unix()-m.watchedAt.Load() < 30 {
			return
		}
	}
}

// RunBackground keeps node health fresh on a master and pulls settings on a slave in follow mode
func (m *Manager) RunBackground() {
	go func() {
		lastFollow := time.Time{}
		for !m.retired.Load() {
			st := m.State()
			switch st.Role {
			case RoleMaster:
				if m.IsMaster() {
					m.refreshHealth()
					m.rolloutTick(time.Now())
					m.syncWaitingMoves()
				}
			case RoleSlave:
				if st.Mode == ModeFollow && time.Since(lastFollow) >= followPoll {
					lastFollow = time.Now()
					if remote, err := m.fetchMasterSnapshot(); err == nil && m.fitRev(remote) != st.LastRev {
						_, _ = m.Pull(nil)
					}
				}
			}
			m.pause()
		}
	}()
}
