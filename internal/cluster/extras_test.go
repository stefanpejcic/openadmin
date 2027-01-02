package cluster

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func fakePlans(t *testing.T, have map[string]string) *error {
	t.Helper()
	var fail error
	old := Extras
	t.Cleanup(func() { Extras = old })
	Extras = []Extra{{Prefix: "plan:", Group: GroupPlans,
		Read: func() map[string]string { return maps.Clone(have) },
		Fit:  func(_, remote map[string]string) { delete(remote, "unusable") },
		Apply: func(v map[string]string) error {
			if fail != nil {
				return fail
			}
			maps.Copy(have, v)
			return nil
		},
		Remove: func(names []string) error {
			for _, n := range names {
				delete(have, n)
			}
			return nil
		}}}
	return &fail
}

func TestExtrasSyncAndUndo(t *testing.T) {
	tempConfigs(t)
	have := map[string]string{"Basic": "disk=5", "Own": "disk=1"}
	fail := fakePlans(t, have)
	remote := Snapshot{Rev: "r1", Version: "2.2.1", Values: map[string]string{"plan:Basic": "disk=10", "plan:New": "disk=20", "plan:unusable": "x"}}
	master := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { json.NewEncoder(w).Encode(remote) }))
	defer master.Close()
	oldNotify := Notify
	Notify = func(string, string, string) {}
	defer func() { Notify = oldNotify }()
	m := &Manager{Version: "2.2.1", loaded: true, state: State{Role: RoleSlave, MasterURL: master.URL, MasterSPKI: spkiPin(master.Certificate()), Groups: []string{GroupCore}}}

	// a server that never picked the group keeps its own plans
	if res, err := m.Pull(nil); err != nil || res.Applied != 0 || have["Basic"] != "disk=5" {
		t.Fatal(res, err, have)
	}
	changes, err := m.PreviewPull([]string{GroupPlans})
	if err != nil || len(changes) != 2 {
		t.Fatalf("%+v %v", changes, err)
	}
	*fail = errors.New("plan Basic failed: no database")
	if res, err := m.Pull([]string{GroupPlans}); err != nil || res.Applied != 1 || !strings.Contains(res.Message, "no database") || m.State().LastRev != "" {
		t.Fatal(res, err, m.State().LastRev)
	}
	*fail = nil
	if res, err := m.Pull([]string{GroupPlans}); err != nil || res.Applied != 2 || have["Basic"] != "disk=10" || have["New"] != "disk=20" || have["Own"] != "disk=1" {
		t.Fatal(res, err, have)
	}
	if _, _, err := m.Rollback(); err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"Basic": "disk=5", "Own": "disk=1"}; !maps.Equal(have, want) {
		t.Fatalf("undo left %v", have)
	}
}

func TestTemplatesOnlyBetweenSameVersions(t *testing.T) {
	tpl, ini, other := filePrefix+"/etc/openpanel/varnish/default.vcl", filePrefix+"/etc/openpanel/php/ini/8.5.ini", filePrefix+"/etc/openpanel/php/ini/8.9.ini"
	reason := filePrefix + "/etc/openpanel/caddy/templates/suspended/unpaid.html"
	for _, k := range []string{tpl, ini, reason} {
		if classify(k) != GroupHosting {
			t.Errorf("%s is in %q", k, classify(k))
		}
	}
	for _, k := range []string{filePrefix + "/etc/openpanel/php/ini/../../caddy/Caddyfile", filePrefix + "/etc/openpanel/docker/compose/2.0/docker-compose.yml", filePrefix + "/root/.env"} {
		if classify(k) != "" {
			t.Errorf("%s must not sync as a file", k)
		}
	}
	local := map[string]string{tpl: "a", ini: "a"}
	remote := func() map[string]string { return map[string]string{tpl: "b", ini: "b", other: "b", reason: "b"} }
	same, older := remote(), remote()
	fit(local, same, true)
	if len(same) != 3 || same[other] != "" {
		t.Fatalf("a PHP version this server doesn't have came along: %v", same)
	}
	fit(local, older, false)
	if len(older) != 1 || older[reason] == "" {
		t.Fatalf("other version: %v", older)
	}
	m := &Manager{Version: "2.2.1"}
	if m.fitRev(&Snapshot{Rev: "x", Version: "2.2.1"}) == m.fitRev(&Snapshot{Rev: "x", Version: "2.2.2"}) {
		t.Fatal("follow mode has to sync again after an update")
	}
}

func TestOnlySharedActionsGoToOtherServers(t *testing.T) {
	for _, c := range []struct {
		path, action string
		one          bool
	}{
		{"/security/bot-control", "set_rate_limit", false}, {"/security/bot-control", "apply_all", false}, {"/security/bot-control", "", true}, {"/security/bot-control", "set_policy", true},
		{"/security/smtp-restrictions", "on", false}, {"/security/smtp-restrictions", "off", false}, {"/security/smtp-restrictions", "allow", true}, {"/settings/php", "", false},
	} {
		r := httptest.NewRequest("POST", c.path, strings.NewReader(url.Values{"action": {c.action}, "user": {"ana"}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if got := oneServerAction(httptest.NewRecorder(), r); got != c.one {
			t.Errorf("%s %q: %v", c.path, c.action, got)
		}
		if r.PostFormValue("user") != "ana" {
			t.Errorf("%s: the form is gone after the check", c.path)
		}
	}
	for _, p := range []string{"/security/bot-control", "/security/smtp-restrictions"} {
		if !applyPage(p) || !perServerDefault[p] {
			t.Errorf("%s has no choice of servers", p)
		}
	}
}
