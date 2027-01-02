package cluster

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTakeAlerts(t *testing.T) {
	Dir = t.TempDir()
	path := filepath.Join(Dir, "outbox.jsonl")
	if got, err := takeAlerts(nil); err != nil || got == nil || len(got) != 0 || outboxWaits() {
		t.Fatal(got, err)
	}
	os.WriteFile(path, []byte(`{"id":"a","subject":"one","body":"1","items":[]}`+"\nbroken\n"+`{"id":"b","subject":"two","body":"2","items":[]}`+"\n"), 0600)
	if got, err := takeAlerts(nil); err != nil || len(got) != 2 || !outboxWaits() {
		t.Fatal(got, err)
	}
	// nothing is lost when the master asks twice, only what it confirmed goes away
	if got, _ := takeAlerts([]string{"a"}); len(got) != 1 || got[0].ID != "b" {
		t.Fatal(got)
	}
	if raw, _ := os.ReadFile(path); strings.Contains(string(raw), "one") || strings.Contains(string(raw), "broken") {
		t.Fatalf("%s", raw)
	}
	if got, _ := takeAlerts([]string{"b"}); len(got) != 0 || outboxWaits() {
		t.Fatal(got)
	}
}

func TestMasterSeen(t *testing.T) {
	Dir = t.TempDir()
	masterSeen(true)
	if _, err := os.Stat(filepath.Join(Dir, "master_seen")); err != nil {
		t.Fatal(err)
	}
	masterSeen(false)
	if _, err := os.Stat(filepath.Join(Dir, "master_seen")); err == nil {
		t.Fatal("a master that can't send must leave it to the slave")
	}
}
