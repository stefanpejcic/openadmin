package cluster

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"openadmin/internal/config"
)

// fakeImunifyConfig answers like the agent with these settings, updates holds what it was asked to change
func fakeImunifyConfig(t *testing.T, items map[string]map[string]any) (updates *[]string, fail *bool) {
	t.Helper()
	updates, fail = &[]string{}, new(bool)
	oldAgent, oldInstalled := imunifyAgent, imunifyInstalled
	t.Cleanup(func() { imunifyAgent, imunifyInstalled = oldAgent, oldInstalled; DropImunifyCache() })
	DropImunifyCache()
	imunifyInstalled = func() bool { return true }
	imunifyAgent = func(args ...string) ([]byte, error) {
		switch args[0] + " " + args[1] {
		case "config show":
			return json.Marshal(map[string]any{"items": items, "license": map[string]any{"id": "SECRET"}})
		case "config update":
			if *fail {
				return nil, errors.New("agent is not running")
			}
			*updates = append(*updates, args[2])
			var u map[string]map[string]any
			if err := json.Unmarshal([]byte(args[2]), &u); err != nil {
				return nil, err
			}
			for section, kv := range u {
				maps.Copy(items[section], kv)
			}
			return nil, nil
		}
		return []byte(`{"items": []}`), nil
	}
	return updates, fail
}

func serverConfig() map[string]map[string]any {
	return map[string]map[string]any{
		"MALWARE_SCANNING":       {"default_action": "notify", "crontabs": true, "max_mrs_upload_file": 104857600, "hyperscan": true, "parallel_scans_limit": 1},
		"MALWARE_SCAN_SCHEDULE":  {"interval": "month", "hour": 3, "day_of_week": 0, "day_of_month": 1},
		"MALWARE_SCAN_INTENSITY": {"cpu": 2, "ram": 1024},
		"RESOURCE_MANAGEMENT":    {"ram_limit": 500},
		"ADMIN_CONTACTS":         {"emails": []string{"admin@example.com"}},
		"PERMISSIONS":            {"allow_malware_scan": true, "support_form": nil},
	}
}

func tempConfigs(t *testing.T) {
	t.Helper()
	oldDir, oldO, oldA := Dir, config.OpenpanelConfigPath, config.AdminConfigPath
	t.Cleanup(func() { Dir, config.OpenpanelConfigPath, config.AdminConfigPath = oldDir, oldO, oldA })
	Dir = t.TempDir()
	config.OpenpanelConfigPath, config.AdminConfigPath = filepath.Join(Dir, "o"), filepath.Join(Dir, "a")
}

func TestOnlySharedImunifySettingsLeaveTheServer(t *testing.T) {
	fakeImunifyConfig(t, serverConfig())
	tempConfigs(t)
	snap, err := BuildSnapshot()
	if err != nil {
		t.Fatal(err)
	}
	if snap.Values["imunify:MALWARE_SCANNING.max_mrs_upload_file"] != "104857600" || snap.Values["imunify:PERMISSIONS.allow_malware_scan"] != "true" {
		t.Fatalf("got %v", snap.Values)
	}
	for k, v := range snap.Values {
		for _, never := range []string{"INTENSITY", "RESOURCE", "CONTACTS", "hyperscan", "parallel", "license", "support_form"} {
			if strings.Contains(k, never) || strings.Contains(v, "SECRET") {
				t.Errorf("%s=%s was shared", k, v)
			}
		}
	}
	for _, k := range []string{"imunify:RESOURCE_MANAGEMENT.ram_limit", "imunify:ADMIN_CONTACTS.emails", "imunify:x", "imunify:"} {
		if classify(k) != "" {
			t.Errorf("%s would be applied", k)
		}
	}
}

func TestBadImunifySettingsAreLeftOut(t *testing.T) {
	local := map[string]string{}
	for name := range imunifySettings {
		local[imunifyPrefix+name] = "x"
	}
	delete(local, "imunify:MALWARE_SCANNING.crontabs")
	for k, v := range map[string]string{
		"imunify:MALWARE_SCANNING.default_action": "rm -rf", "imunify:MALWARE_SCAN_SCHEDULE.hour": "24", "imunify:MALWARE_SCAN_SCHEDULE.day_of_month": "0",
		"imunify:MALWARE_SCANNING.rapid_scan": "yes", "imunify:MALWARE_SCANNING.max_mrs_upload_file": "-1", "imunify:MALWARE_SCANNING.detect_elf": "",
		// not in the ImunifyAV on this server
		"imunify:MALWARE_SCANNING.crontabs": "true",
	} {
		if values, _ := mergeFromMaster(local, map[string]string{k: v}, nil); len(values) != 0 {
			t.Errorf("%s=%q was accepted", k, v)
		}
		if k != "imunify:MALWARE_SCANNING.crontabs" && changeImunifySettings(map[string]string{k: v}) == nil {
			t.Errorf("%s=%q was sent to the agent", k, v)
		}
	}
	good := map[string]string{"imunify:MALWARE_SCAN_SCHEDULE.hour": "0", "imunify:MALWARE_SCANNING.default_action": "cleanup"}
	if values, _ := mergeFromMaster(local, good, nil); !maps.Equal(values, good) {
		t.Fatalf("got %v", values)
	}
}

func TestPullImunifySettings(t *testing.T) {
	items := serverConfig()
	updates, fail := fakeImunifyConfig(t, items)
	tempConfigs(t)
	oldRun := runDetached
	defer func() { runDetached = oldRun }()
	runDetached = func(s string) { t.Errorf("a settings change ran %q", s) }

	remote := map[string]string{"imunify:MALWARE_SCAN_SCHEDULE.interval": "week", "imunify:MALWARE_SCAN_SCHEDULE.hour": "5", "imunify:MALWARE_SCANNING.default_action": "cleanup", "imunify:RESOURCE_MANAGEMENT.ram_limit": "9"}
	master := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(Snapshot{Rev: "r1", Values: remote})
	}))
	defer master.Close()
	m := &Manager{loaded: true, state: State{Role: RoleSlave, MasterURL: master.URL, MasterSPKI: spkiPin(master.Certificate()), Groups: []string{GroupCore}, Mode: ModeFollow, Pinned: []string{"imunify:MALWARE_SCANNING.default_action"}}}

	*fail = true
	res, err := m.Pull(nil)
	if err != nil || res.Applied != 0 || !strings.Contains(res.Message, "ImunifyAV settings failed") || m.State().LastRev != "" {
		t.Fatalf("stopped agent: %+v %v rev %q", res, err, m.State().LastRev)
	}
	*fail = false
	res, err = m.Pull(nil)
	if err != nil || res.Applied != 2 || res.Skipped != 1 || res.Services != "" || m.State().LastRev != "r1-imunify" {
		t.Fatalf("got %+v %v rev %q", res, err, m.State().LastRev)
	}
	if len(*updates) != 1 || (*updates)[0] != `{"MALWARE_SCAN_SCHEDULE":{"hour":5,"interval":"week"}}` {
		t.Fatalf("agent got %v", *updates)
	}
	if res, err = m.Pull(nil); err != nil || res.Applied != 0 || len(*updates) != 1 {
		t.Fatalf("second pull: %+v %v", res, err)
	}
	if _, services, err := m.Rollback(); err != nil || services != "" {
		t.Fatalf("undo: %q %v", services, err)
	}
	if s := items["MALWARE_SCAN_SCHEDULE"]; s["interval"] != "month" || s["hour"] != float64(3) {
		t.Fatalf("after undo: %v", s)
	}

	m.state.Pinned = []string{imunifySettingsPin}
	if res, err = m.Pull(nil); err != nil || res.Applied != 0 || res.Skipped != 3 {
		t.Fatalf("all pinned: %+v %v", res, err)
	}
	imunifyInstalled = func() bool { return false }
	if res, err = m.Pull(nil); err != nil || res.Applied != 0 || m.State().LastRev != "r1" {
		t.Fatalf("without ImunifyAV: %+v %v", res, err)
	}
}

func TestOneAccountsPatternsStayLocal(t *testing.T) {
	for p, want := range map[string]bool{
		"^/home/(.*)/docker-data/image/(.*)": true, `^/home/[^/]+/www/\.cache`: true, `+[^/]+/www/\.cache`: true, "/another/folder": true, "^/home/.*/x": true,
		"^/home/pera/docker-data/x": false, "/home/pera": false, "^/home/pera$": false, "+pera/www": false, "^/home2/pera/": false, "^/a\x00b": false, strings.Repeat("a", maxPattern+1): false,
	} {
		if got := sharedPattern(p); got != want {
			t.Errorf("%.40q: got %v", p, got)
		}
	}
	key := filePrefix + imunifyPatternsPath
	values, from := mergeFromMaster(map[string]string{key: "mine\n"}, map[string]string{key: "^/home/pera/x\nshared\n"}, nil)
	if values[key] != "mine\nshared\n" || !slices.Equal(from[key], []string{"shared"}) {
		t.Fatalf("got %q %v", values[key], from[key])
	}
	// one that came before this rule stays and becomes the slave's own
	values, from = mergeFromMaster(map[string]string{key: "^/home/pera/x\n"}, map[string]string{key: "^/home/pera/x\n"}, map[string][]string{key: {"^/home/pera/x"}})
	if values[key] != "^/home/pera/x\n" || len(from[key]) != 0 {
		t.Fatalf("got %q %v", values[key], from[key])
	}
}
