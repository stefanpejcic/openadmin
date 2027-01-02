package cluster

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
	"time"
)

func TestLockReachesSlave(t *testing.T) {
	Dir = t.TempDir()
	m := &Manager{}
	if err := m.update(func(s *State) error { *s = State{Role: RoleSlave, NodeID: "n1", MasterURL: "https://m"}; return nil }); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("POST", "/server/cluster/leave", nil)
	if !m.MayLeave(r) {
		t.Fatal("an old slave isn't locked until its master says so")
	}
	m.applyStatusArgs(json.RawMessage(`{"cluster_size":3}`))
	if m.State().Locked {
		t.Fatal("a master that doesn't know the lock must not turn it on")
	}
	m.applyStatusArgs(json.RawMessage(`{"locked":true}`))
	if !m.State().Locked {
		t.Fatal("the lock didn't arrive")
	}
	m.applyStatusArgs(json.RawMessage(`{"locked":false}`))
	if m.State().Locked || !m.MayLeave(r) {
		t.Fatal("unlocking didn't arrive")
	}
}

func TestTerminalPassWorksOnce(t *testing.T) {
	m := &Manager{passes: map[string]terminalPass{
		"a": {user: 1, node: "n1", expires: time.Now().Add(time.Minute)},
		"b": {user: 1, node: "n1", expires: time.Now().Add(-time.Second)},
		"c": {user: 1, node: "n1", expires: time.Now().Add(time.Minute)},
	}}
	if m.takePass("", 1, "n1") || m.takePass("b", 1, "n1") || m.takePass("c", 2, "n1") || m.takePass("c", 1, "n1") {
		t.Fatal("empty, old or someone else's pass worked")
	}
	if !m.takePass("a", 1, "n1") || m.takePass("a", 1, "n1") {
		t.Fatal("a pass works exactly once")
	}
}
