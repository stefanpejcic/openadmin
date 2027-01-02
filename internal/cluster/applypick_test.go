package cluster

import (
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"

	"openadmin/internal/admindb"
)

func TestApplyTargetsReadsThePickedServers(t *testing.T) {
	for value, want := range map[string]struct {
		targets map[string]bool
		ok      bool
	}{
		"":             {nil, false},
		"1":            {nil, true},
		"aa":           {map[string]bool{"aa": true}, true},
		"aa.local":     {map[string]bool{"aa": true, LocalNode: true}, true},
		"here":         {map[string]bool{}, false},
		"here.aa..bb.": {map[string]bool{"aa": true, "bb": true}, true},
	} {
		r := httptest.NewRequest(http.MethodPost, "/settings/php", nil)
		if value != "" {
			r.AddCookie(&http.Cookie{Name: applyCookie, Value: value})
		}
		if targets, ok := applyTargets(r, "here"); ok != want.ok || !reflect.DeepEqual(targets, want.targets) {
			t.Errorf("%q: got %v %v, want %v %v", value, targets, ok, want.targets, want.ok)
		}
	}
}

func TestReplayOnlyReachesThePickedServers(t *testing.T) {
	Dir = t.TempDir()
	// nothing listens there, the result still names every server that was tried
	m := &Manager{loaded: true, Hostname: "stefan", state: State{Role: RoleMaster, SeedHex: strings.Repeat("aa", 32), Nodes: []Node{
		{ID: "a", Name: "ana", URL: "https://127.0.0.1:1"}, {ID: "b", Name: "petar", URL: "https://127.0.0.1:1"}, {ID: "c", Name: "lazar", URL: "https://127.0.0.1:1", Paused: true},
	}}}
	for i, tc := range []struct {
		active  string
		targets map[string]bool
		want    []string
	}{
		{LocalNode, nil, []string{"ana", "petar"}},
		{LocalNode, map[string]bool{"b": true}, []string{"petar"}},
		{LocalNode, map[string]bool{"b": true, "gone": true}, []string{"petar"}},
		{LocalNode, map[string]bool{"b": true, "c": true}, []string{"lazar", "petar"}},
		{"a", nil, []string{"petar", "stefan"}},
		{"a", map[string]bool{LocalNode: true}, []string{"stefan"}},
		{"a", map[string]bool{"b": true}, []string{"petar"}},
	} {
		u := &admindb.User{ID: int64(9000 + i)}
		m.replayAll(httptest.NewRequest(http.MethodPost, "/settings/php", nil), replayRequest{path: "/settings/php"}, tc.active, tc.targets, u, http.NotFoundHandler())
		results, pending := applyTake(u.ID)
		var got []string
		for _, r := range results {
			got = append(got, r.Server)
		}
		slices.Sort(got)
		if pending || !slices.Equal(got, tc.want) {
			t.Errorf("from %s to %v: got %v pending %v, want %v", tc.active, tc.targets, got, pending, tc.want)
		}
	}
}

func TestApplyPickerLocksThisServer(t *testing.T) {
	Dir = t.TempDir()
	m := &Manager{loaded: true, Hostname: "stefan", health: map[string]NodeHealth{"a": {Online: true}, "b": {}}, state: State{Role: RoleMaster, Nodes: []Node{
		{ID: "a", Name: "ana"}, {ID: "b", Name: "<petar>"}, {ID: "c", Name: "lazar", Paused: true},
	}}}
	out := m.applyPicker(LocalNode, true)
	for _, want := range []string{`data-server="local" data-name="stefan" checked disabled data-this>`, `data-server="a" data-name="ana" checked>`, `data-server="b" data-name="&lt;petar&gt;" checked>`, "gets the change when it&#39;s back", ">Apply on all servers<"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in %s", want, out)
		}
	}
	if strings.Contains(out, "lazar") {
		t.Error("a paused server can't be picked")
	}
	out = m.applyPicker("a", false)
	if !strings.Contains(out, `data-name="stefan">`) || !strings.Contains(out, `data-name="ana" checked disabled data-this>`) || !strings.Contains(out, ">Apply only on this server<") {
		t.Errorf("on a slave only that server starts picked: %s", out)
	}
	m.state.Nodes = m.state.Nodes[2:]
	if out := m.applyPicker(LocalNode, true); out != "" {
		t.Errorf("no other server to pick: %s", out)
	}
}
