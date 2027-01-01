package cluster

// ImunifyAV's two ignore lists, its own database and ignored.txt, are merged so paths a slave added itself stay

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	imunifyIgnoreKey    = "imunify:ignore_list"
	imunifyPatternsPath = "/etc/sysconfig/imunify360/malware-filters-admin-conf/ignored.txt"
	imunifyBackupName   = "imunify-ignore.json"
	fromMasterName      = "from-master.json"
	imunifyCacheTTL     = time.Minute
)

// mergedKeys are lists with one entry per line that go through mergeFromMaster
var mergedKeys = []string{imunifyIgnoreKey, filePrefix + imunifyPatternsPath}

// a path inside one account's home stays on its server, the same username can be another customer elsewhere
var (
	oneAccountRe = regexp.MustCompile(`^/home\d*/[^/*?\[]+(/|$)`)
	// the same for ignored.txt, where + stands for /home and a name without regex signs is one account
	oneAccountPatternRe = regexp.MustCompile(`^(\^?/home\d*/|\^?\+/?)[A-Za-z0-9_-]+(/|\$|$)`)
)

const maxPattern = 4096

var imunifyAgent = func(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, "imunify360-agent", args...).Output()
	var exit *exec.ExitError
	if errors.As(err, &exit) && len(exit.Stderr) > 0 {
		err = errors.New(strings.TrimSpace(string(exit.Stderr)))
	}
	return out, err
}

var imunifyInstalled = func() bool {
	_, err := exec.LookPath("imunify360-agent")
	return err == nil
}

// imunifyIgnored is every ignored path with its id, delete only takes ids
func imunifyIgnored() (map[string]int64, error) {
	out, err := imunifyAgent("malware", "ignore", "list", "--limit", "100000", "--json")
	if err != nil {
		return nil, err
	}
	var reply struct {
		Items []struct {
			ID   int64  `json:"id"`
			Path string `json:"path"`
			Type string `json:"resource_type"`
		} `json:"items"`
	}
	if err := json.Unmarshal(out, &reply); err != nil {
		return nil, errors.New("ImunifyAV sent an unreadable ignore list")
	}
	paths := map[string]int64{}
	for _, it := range reply.Items {
		if it.Type == "file" && sharedIgnorePath(it.Path) {
			paths[it.Path] = it.ID
		}
	}
	return paths, nil
}

// imunifyError is a sync where only ImunifyAV's ignore list or settings failed
type imunifyError struct {
	list, settings error
	// the account backup settings fail the same way, without stopping the rest
	backups error
	failed  int
}

func (e imunifyError) Error() string {
	var parts []string
	if e.list != nil {
		parts = append(parts, "ImunifyAV ignore list failed: "+e.list.Error())
	}
	if e.settings != nil {
		parts = append(parts, "ImunifyAV settings failed: "+e.settings.Error())
	}
	if e.backups != nil {
		parts = append(parts, "account backup settings failed: "+e.backups.Error())
	}
	return strings.Join(parts, ", ")
}

// followRev also changes when ImunifyAV gets installed here, so follow mode picks up its lists then
func followRev(rev string) string {
	if imunifyInstalled() {
		return rev + "-imunify"
	}
	return rev
}

func sharedIgnorePath(p string) bool {
	return strings.HasPrefix(p, "/") && !strings.ContainsAny(p, "\r\n") && !oneAccountRe.MatchString(p)
}

// sharedPattern is a line of ignored.txt that may come from the master
func sharedPattern(p string) bool {
	return len(p) <= maxPattern && !strings.ContainsFunc(p, unicode.IsControl) && !oneAccountPatternRe.MatchString(p)
}

// agentCache keeps an answer for a minute since the agent takes about a second
type agentCache[T any] struct {
	sync.Mutex
	value T
	ok    bool
	until time.Time
}

func (c *agentCache[T]) get(read func() (T, error)) (T, bool) {
	c.Lock()
	defer c.Unlock()
	if !time.Now().Before(c.until) {
		v, err := read()
		c.value, c.ok, c.until = v, err == nil, time.Now().Add(imunifyCacheTTL)
	}
	return c.value, c.ok
}

func (c *agentCache[T]) drop() {
	c.Lock()
	c.until = time.Time{}
	c.Unlock()
}

var imunifyCache agentCache[string]

// DropImunifyCache makes the next sync ask ImunifyAV again, called after changes in its GUI
func DropImunifyCache() {
	imunifyCache.drop()
	imunifyConfigCache.drop()
}

// imunifyIgnoreValue is the GUI list one path per line, not ok without ImunifyAV
func imunifyIgnoreValue() (string, bool) {
	if !imunifyInstalled() {
		return "", false
	}
	return imunifyCache.get(func() (string, error) {
		paths, err := imunifyIgnored()
		list := make([]string, 0, len(paths))
		for p := range paths {
			list = append(list, p)
		}
		sort.Strings(list)
		return strings.Join(list, "\n"), err
	})
}

// changeImunifyIgnored adds and removes only what differs between old and want, a path added here in the meantime stays; no rescan for a removed path
func changeImunifyIgnored(old, want string) error {
	defer DropImunifyCache()
	have, err := imunifyIgnored()
	if err != nil {
		return err
	}
	was, keep := entries(old), entries(want)
	var add, ids []string
	for _, p := range keep {
		if _, ok := have[p]; !ok && !hasString(was, p) && sharedIgnorePath(p) {
			add = append(add, p)
		}
	}
	for _, p := range was {
		if id, ok := have[p]; ok && !hasString(keep, p) {
			ids = append(ids, strconv.FormatInt(id, 10))
		}
	}
	if len(add) > 0 {
		if _, err := imunifyAgent(append([]string{"malware", "ignore", "add"}, add...)...); err != nil {
			return err
		}
	}
	if len(ids) > 0 {
		if _, err := imunifyAgent(append([]string{"malware", "ignore", "delete", "--skip-rescan"}, ids...)...); err != nil {
			return err
		}
	}
	return nil
}

// entries are the lines of a list without comments and empty ones
func entries(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

// mergeList adds the master's entries that shared accepts and drops ones that came from the master before and are gone there now, from is what the master owns after it
func mergeList(local, master string, before []string, shared func(string) bool) (merged string, from []string) {
	onMaster, here := map[string]bool{}, map[string]bool{}
	for _, e := range entries(master) {
		onMaster[e] = true
	}
	var lines []string
	if local != "" {
		for _, l := range strings.Split(strings.TrimRight(local, "\n"), "\n") {
			e := strings.TrimSpace(l)
			if hasString(before, e) && !onMaster[e] {
				continue
			}
			here[e] = true
			lines = append(lines, l)
		}
	}
	for _, e := range entries(master) {
		if !shared(e) {
			continue
		}
		if !here[e] {
			here[e] = true
			lines = append(lines, e)
			from = append(from, e)
		} else if hasString(before, e) && !hasString(from, e) {
			from = append(from, e)
		}
	}
	merged = strings.Join(lines, "\n")
	if strings.HasSuffix(local, "\n") && merged != "" {
		merged += "\n"
	}
	return merged, from
}

// mergeFromMaster replaces the master's lists in remote with what they become here, lists this server can't use are left out
func mergeFromMaster(local, remote map[string]string, before map[string][]string) (map[string]string, map[string][]string) {
	out := make(map[string]string, len(remote))
	for k, v := range remote {
		out[k] = v
	}
	dropUnusableSettings(local, out)
	from := map[string][]string{}
	for _, k := range mergedKeys {
		master, ok := remote[k]
		if !ok {
			continue
		}
		mine, ok := local[k]
		if !ok {
			// no ImunifyAV here, or it doesn't answer
			delete(out, k)
			continue
		}
		shared := sharedPattern
		if k == imunifyIgnoreKey {
			shared = sharedIgnorePath
		}
		merged, owned := mergeList(mine, master, before[k], shared)
		if k == imunifyIgnoreKey {
			paths := entries(merged)
			sort.Strings(paths)
			merged = strings.Join(paths, "\n")
		}
		out[k], from[k] = merged, owned
	}
	return out, from
}

// imunifyBackup is what a sync did to the GUI list, and the settings from before it
type imunifyBackup struct {
	Old      string            `json:"old"`
	New      string            `json:"new"`
	Settings map[string]string `json:"settings,omitempty"`
}

// undoImunify takes back what a sync did in ImunifyAV, nothing when it didn't change it
func undoImunify(dir string) error {
	raw, err := os.ReadFile(filepath.Join(dir, imunifyBackupName))
	if err != nil {
		return nil //nolint:nilerr // this sync didn't change ImunifyAV
	}
	var b imunifyBackup
	if err := json.Unmarshal(raw, &b); err != nil {
		return err
	}
	var listErr, settingsErr error
	if b.Old != b.New {
		listErr = changeImunifyIgnored(b.New, b.Old)
	}
	if len(b.Settings) > 0 {
		settingsErr = changeImunifySettings(b.Settings)
	}
	if listErr != nil || settingsErr != nil {
		return fmt.Errorf("other settings are restored, but %w", imunifyError{list: listErr, settings: settingsErr})
	}
	return nil
}
