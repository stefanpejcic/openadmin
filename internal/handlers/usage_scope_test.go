package handlers

import (
	"sync/atomic"
	"testing"

	"openadmin/internal/paneldb"
)

func TestUsageOfUsersKeepsOnlyOwnAccounts(t *testing.T) {
	users := []paneldb.RowMap{
		{"username": "alice", "server": "alice"},
		{"username": "SUSPENDED_20260101000000_carol", "server": "carolctx"},
	}
	stats := map[string]map[string]interface{}{"alice": {"a": 1}, "bob": {"a": 2}, "carol": {"a": 3}}
	disk := map[string]diskUsage{"alice": {DiskUsed: 1}, "bob": {DiskUsed: 2}, "carolctx": {DiskUsed: 3}}
	s, d := usageOfUsers(users, stats, disk)
	if len(s) != 2 || s["bob"] != nil || s["carol"] == nil {
		t.Fatalf("stats: %v", s)
	}
	if _, ok := d["bob"]; ok || len(d) != 2 {
		t.Fatalf("disk: %v", d)
	}
}

func TestSystemdStatusesByNameLooksUpAliasesOnce(t *testing.T) {
	origExists, origActive := systemdUnitExists, systemdActiveRun
	t.Cleanup(func() { systemdUnitExists, systemdActiveRun = origExists, origActive })
	var lookups atomic.Int32
	systemdUnitExists = func(unit string) bool {
		lookups.Add(1)
		return unit == "cron" || unit == "sshd"
	}
	systemdActiveRun = func(units []string) map[string]bool {
		want := []string{"podman.socket", "cron", "sshd", "nftables"}
		for i := range want {
			if units[i] != want[i] {
				t.Fatalf("got units %v", units)
			}
		}
		return map[string]bool{"podman.socket": true, "cron": true}
	}
	cache := systemdStatusesByName([]string{"podman", "crond", "sshd", "nftables"})
	for name, want := range map[string]bool{"podman": true, "crond": true, "sshd": false, "nftables": false} {
		if up, ok := cache[name]; !ok || up != want {
			t.Errorf("%s: got %v", name, up)
		}
	}
	if n := lookups.Load(); n != 3 {
		t.Errorf("%d unit lookups", n)
	}
}
