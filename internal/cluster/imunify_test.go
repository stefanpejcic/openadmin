package cluster

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"openadmin/internal/config"
)

// fakeImunify answers like the agent, with the paths it ignores
func fakeImunify(t *testing.T, paths ...string) (list map[int]string, fail *bool) {
	t.Helper()
	list, fail = map[int]string{}, new(bool)
	for i, p := range paths {
		list[i+1] = p
	}
	oldAgent, oldInstalled := imunifyAgent, imunifyInstalled
	t.Cleanup(func() { imunifyAgent, imunifyInstalled = oldAgent, oldInstalled; DropImunifyCache() })
	DropImunifyCache()
	imunifyInstalled = func() bool { return true }
	imunifyAgent = func(args ...string) ([]byte, error) {
		if *fail {
			return nil, errors.New("agent is not running")
		}
		if args[0] == "config" {
			return nil, errors.New("no settings in this test")
		}
		switch args[2] {
		case "list":
			items := []map[string]any{}
			for id, p := range list {
				items = append(items, map[string]any{"id": id, "path": p, "resource_type": "file"})
			}
			return json.Marshal(map[string]any{"items": items})
		case "add":
			for _, p := range args[3:] {
				list[len(list)+100] = p
			}
		case "delete":
			for _, id := range args[4:] {
				n, err := strconv.Atoi(id)
				if err != nil {
					return nil, fmt.Errorf("bad id %q", id)
				}
				delete(list, n)
			}
		}
		return nil, nil
	}
	return list, fail
}

func has(list map[int]string, p string) bool {
	for _, v := range list {
		if v == p {
			return true
		}
	}
	return false
}

func anyEntry(string) bool { return true }

func TestMergeListKeepsLocalEntries(t *testing.T) {
	merged, from := mergeList("# note\nmine\nboth\n", "both\nnew\n", nil, anyEntry)
	if merged != "# note\nmine\nboth\nnew\n" || !slices.Equal(from, []string{"new"}) {
		t.Fatalf("add: %q %v", merged, from)
	}
	merged, from = mergeList(merged, "", from, anyEntry)
	if merged != "# note\nmine\nboth\n" || len(from) != 0 {
		t.Fatalf("remove: %q %v", merged, from)
	}
	merged, from = mergeList("a\n", "a\n", []string{"a"}, anyEntry)
	if merged != "a\n" || !slices.Equal(from, []string{"a"}) {
		t.Fatalf("unchanged: %q %v", merged, from)
	}
}

func TestOneAccountsPathsStayLocal(t *testing.T) {
	for p, want := range map[string]bool{
		"/home/*/docker-data/overlay": true, "/proc": true, "/opt/x": true, "/home": true,
		"/home/pera": false, "/home/pera/docker-data/x": false, "relative": false, "/a\nb": false,
	} {
		if got := sharedIgnorePath(p); got != want {
			t.Errorf("%q: got %v", p, got)
		}
	}
}

func TestImunifyListSync(t *testing.T) {
	list, fail := fakeImunify(t, "/proc", "/mine", "/home/pera/x")
	Dir = t.TempDir()
	oldO, oldA := config.OpenpanelConfigPath, config.AdminConfigPath
	defer func() { config.OpenpanelConfigPath, config.AdminConfigPath = oldO, oldA }()
	config.OpenpanelConfigPath, config.AdminConfigPath = filepath.Join(Dir, "o"), filepath.Join(Dir, "a")

	pull := func(master string, before map[string][]string) ([]Change, map[string][]string) {
		local, err := BuildSnapshot()
		if err != nil {
			t.Fatal(err)
		}
		values, from := mergeFromMaster(local.Values, map[string]string{imunifyIgnoreKey: master}, before)
		return diff(local.Values, values, []string{GroupCore}, nil), from
	}

	changes, from := pull("/proc\n/shared", nil)
	// added after the sync read the list
	list[50] = "/meanwhile"
	if len(changes) != 1 {
		t.Fatalf("changes %+v", changes)
	}
	if err := new(Manager).applyChanges(changes, nil); err != nil {
		t.Fatal(err)
	}
	if !has(list, "/shared") || !has(list, "/meanwhile") || !has(list, "/mine") || !has(list, "/home/pera/x") {
		t.Fatalf("after add: %v", list)
	}
	if again, _ := pull("/proc\n/shared", from); len(again) != 0 {
		t.Fatalf("still differs after a sync: %+v", again)
	}

	changes, _ = pull("/proc", from)
	if err := new(Manager).applyChanges(changes, nil); err != nil {
		t.Fatal(err)
	}
	if has(list, "/shared") || !has(list, "/mine") || !has(list, "/home/pera/x") {
		t.Fatalf("after remove: %v", list)
	}

	dirs, _ := os.ReadDir(backupDir())
	if err := undoImunify(filepath.Join(backupDir(), dirs[len(dirs)-1].Name())); err != nil || !has(list, "/shared") {
		t.Fatalf("undo: %v %v", err, list)
	}

	// the other settings still apply when ImunifyAV is stopped
	*fail = true
	err := new(Manager).applyChanges([]Change{{Key: imunifyIgnoreKey, New: "/x"}, {Key: "openpanel:USERS.session_duration", New: "7"}}, nil)
	var ie imunifyError
	if !errors.As(err, &ie) || config.Load(config.OpenpanelConfigPath).Get("USERS", "session_duration", "") != "7" {
		t.Fatalf("got %v", err)
	}
}

func TestImunifyListsSkippedWithoutIt(t *testing.T) {
	values, from := mergeFromMaster(map[string]string{}, map[string]string{imunifyIgnoreKey: "/a", filePrefix + imunifyPatternsPath: "b", "admin:USERS.x": "1"}, nil)
	if len(values) != 1 || len(from) != 0 {
		t.Fatalf("got %v %v", values, from)
	}
	if !strings.HasPrefix(imunifyPatternsPath, "/etc/sysconfig/imunify360/") {
		t.Fatal("patterns path moved")
	}
}

func TestUndoRestoresWhatTheMasterOwned(t *testing.T) {
	list, _ := fakeImunify(t, "/shared", "/mine")
	Dir = t.TempDir()
	oldO, oldA := config.OpenpanelConfigPath, config.AdminConfigPath
	defer func() { config.OpenpanelConfigPath, config.AdminConfigPath = oldO, oldA }()
	config.OpenpanelConfigPath, config.AdminConfigPath = filepath.Join(Dir, "o"), filepath.Join(Dir, "a")

	owned := map[string][]string{imunifyIgnoreKey: {"/shared"}}
	if err := new(Manager).applyChanges([]Change{{Key: imunifyIgnoreKey, Old: "/mine\n/shared", New: "/mine"}}, owned); err != nil {
		t.Fatal(err)
	}
	if has(list, "/shared") {
		t.Fatalf("not removed: %v", list)
	}
	m := &Manager{loaded: true, state: State{Role: RoleSlave}}
	if _, services, err := m.Rollback(); err != nil || services != "" {
		t.Fatalf("undo: %q %v", services, err)
	}
	if !has(list, "/shared") || !slices.Equal(m.State().FromMaster[imunifyIgnoreKey], []string{"/shared"}) {
		t.Fatalf("after undo: %v %v", list, m.State().FromMaster)
	}
}
