package cluster

// ImunifyAV's ignore lists: the one from its GUI lives in ImunifyAV's own database, ignored.txt holds regexes for its real-time scanner.
// Both are merged instead of replaced, so paths a slave added itself stay and only ones that came from the master are removed again.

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
var oneAccountRe = regexp.MustCompile(`^/home\d*/[^/*?\[]+(/|$)`)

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

// imunifyError is a sync where only ImunifyAV's list failed
type imunifyError struct{ err error }

func (e imunifyError) Error() string { return "ImunifyAV ignore list failed: " + e.err.Error() }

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

var imunifyCache struct {
	sync.Mutex
	value string
	ok    bool
	until time.Time
}

// DropImunifyCache makes the next sync read the GUI list again, called after changes in ImunifyAV's GUI
func DropImunifyCache() {
	imunifyCache.Lock()
	imunifyCache.until = time.Time{}
	imunifyCache.Unlock()
}

// imunifyIgnoreValue is the GUI list one path per line, kept for a minute since the agent takes about a second, not ok without ImunifyAV
func imunifyIgnoreValue() (string, bool) {
	if !imunifyInstalled() {
		return "", false
	}
	imunifyCache.Lock()
	defer imunifyCache.Unlock()
	if time.Now().Before(imunifyCache.until) {
		return imunifyCache.value, imunifyCache.ok
	}
	paths, err := imunifyIgnored()
	list := make([]string, 0, len(paths))
	for p := range paths {
		list = append(list, p)
	}
	sort.Strings(list)
	imunifyCache.value, imunifyCache.ok = strings.Join(list, "\n"), err == nil
	imunifyCache.until = time.Now().Add(imunifyCacheTTL)
	return imunifyCache.value, imunifyCache.ok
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

// mergeList adds the master's entries to local and drops ones that came from the master before and are gone there now, from is what the master owns after it
func mergeList(local, master string, before []string) (merged string, from []string) {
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
		merged, owned := mergeList(mine, master, before[k])
		if k == imunifyIgnoreKey {
			paths := entries(merged)
			sort.Strings(paths)
			merged = strings.Join(paths, "\n")
		}
		out[k], from[k] = merged, owned
	}
	return out, from
}

// imunifyBackup is what a sync did to the GUI list
type imunifyBackup struct {
	Old string `json:"old"`
	New string `json:"new"`
}

// undoImunifyIgnored takes back what a sync did to the GUI list, nothing when it didn't change it
func undoImunifyIgnored(dir string) error {
	raw, err := os.ReadFile(filepath.Join(dir, imunifyBackupName))
	if err != nil {
		return nil //nolint:nilerr // this sync didn't change the list
	}
	var b imunifyBackup
	if err := json.Unmarshal(raw, &b); err != nil {
		return err
	}
	if err := changeImunifyIgnored(b.New, b.Old); err != nil {
		return fmt.Errorf("settings are restored, but not the ImunifyAV ignore list: %w", err)
	}
	return nil
}
