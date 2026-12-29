package handlers

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func withMounts(t *testing.T, usage map[string][2]int64) {
	orig := mountUsage
	mountUsage = func(p string) (int64, int64) { return usage[p][0], usage[p][1] }
	t.Cleanup(func() { mountUsage = orig })
}

func TestParseServerDisks(t *testing.T) {
	withMounts(t, map[string][2]int64{"/": {70, 100}, "/boot": {1, 10}, "/backup": {5, 400}})
	array := `{"name":"md126","type":"raid10","size":900,"rota":false,"mountpoint":null,"children":[{"name":"md126p2","type":"md","size":1,"rota":false,"mountpoint":"/boot"},{"name":"md126p3","type":"md","size":1,"rota":false,"mountpoint":"/"},{"name":"md126p5","type":"md","size":1,"rota":false,"mountpoint":"[SWAP]"}]}`
	disk := func(name, rota, children string) string {
		return fmt.Sprintf(`{"name":%q,"type":"disk","size":480,"rota":%s,"mountpoint":null,"children":[%s]}`, name, rota, children)
	}
	raw := `{"blockdevices":[` + strings.Join([]string{disk("sda", "false", array), disk("sdb", "false", array), disk("sdc", "true", `{"name":"sdc1","type":"part","size":1,"rota":true,"mountpoint":"/backup"}`),
		`{"name":"loop0","type":"loop","size":5}`, `{"name":"zram0","type":"disk","size":5}`, `{"name":"sdz","type":"disk","size":0}`}, ",") + `]}`
	got, err := parseServerDisks([]byte(raw))
	if err != nil || len(got) != 3 {
		t.Fatalf("%v %+v", err, got)
	}
	if got[0] != (serverDisk{"sda", "SSD", 480, "raid10", true, 71, 110}) || got[2] != (serverDisk{"sdc", "HDD", 480, "", false, 5, 400}) {
		t.Fatalf("%+v", got)
	}
	if got, err = parseServerDisks([]byte(`{"blockdevices":[` + disk("nvme0n1", "false", "") + `]}`)); err != nil || got[0].Type != "NVMe" {
		t.Fatalf("%v %+v", err, got)
	}
	// older lsblk has everything as text
	got, err = parseServerDisks([]byte(`{"blockdevices":[{"name":"vda","type":"disk","size":"100","rota":"1","mountpoint":null,"children":[{"name":"vda2","type":"part","size":"90","rota":"1","mountpoint":"/"}]}]}`))
	if err != nil || len(got) != 1 || got[0].Type != "" || !got[0].Root || got[0].Size != 100 {
		t.Fatalf("%v %+v", err, got)
	}
}

func TestServeDisks(t *testing.T) {
	withMounts(t, nil)
	origRun, origPath := lsblkRun, DiskHealthPath
	t.Cleanup(func() { lsblkRun, DiskHealthPath = origRun, origPath })
	lsblkRun = func() ([]byte, error) {
		return []byte(`{"blockdevices":[{"name":"sda","type":"disk","size":480,"rota":false}]}`), nil
	}
	DiskHealthPath = filepath.Join(t.TempDir(), "h.json")
	get := func() (d struct {
		Disks  []serverDisk
		Health struct {
			Checked string `json:"checked_at"`
			Disks   []map[string]any
		}
	}) {
		rec := httptest.NewRecorder()
		(&Dashboard{}).ServeDisks(rec, httptest.NewRequest("GET", "/", nil))
		if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	if d := get(); len(d.Disks) != 1 || d.Health.Checked != "" {
		t.Fatalf("%+v", d)
	}
	write := func(at time.Time) {
		os.WriteFile(DiskHealthPath, []byte(fmt.Sprintf(`{"checked_at":%d,"disks":[{"name":"sda","temp":31}]}`, at.Unix())), 0o644)
	}
	write(time.Now())
	if d := get(); len(d.Health.Disks) != 1 || d.Health.Disks[0]["temp"] != 31.0 {
		t.Fatalf("%+v", d)
	}
	write(time.Now().Add(-25 * time.Hour))
	if d := get(); len(d.Health.Disks) != 0 {
		t.Fatal("yesterday's health was shown as current")
	}
}

func TestSmartNotification(t *testing.T) {
	n := parseNotification(`{"id":"1","time":"2026-12-29 16:00:00","status":"unread","severity":"critical","category":"resources","source":"sentinel","title":"Disk sdc has 16 unreadable sectors","message":"Disk sdc (ST4000NM0035, serial ZC1) can't read some of its data.","details":{"kind":"smart","disk":"sdc","model":"ST4000NM0035","serial":"ZC1","type":"HDD","size":4000787030016,"temp":44,"hours":50926,"bad_sectors":248,"unreadable":16,"wear":3}}`)
	if key := notificationSettingKey(n); key != "smart" {
		t.Fatalf("setting %q", key)
	}
	var v notifView
	v.fill(n, n.Message)
	if v.Icon != "disk" || v.Value != "sdc" || len(v.Items) < 6 {
		t.Fatalf("%+v", v)
	}
	if text, href := notificationPageLink(n); href != "/server/resource-usage#disk" || text != "Disk health" {
		t.Fatalf("%q %q", text, href)
	}
}

func TestNotifDisk(t *testing.T) {
	wear := int64(92)
	count := func(d *notifArt) (n int) {
		for _, s := range d.Squares {
			if s.Class != "" {
				n++
			}
		}
		return n
	}
	for title, c := range map[string]struct {
		d                     NotificationDetails
		severity, kind, state string
		marked, arcs          int
	}{
		"Disk sda is failing":                   {NotificationDetails{Disk: "sda", Type: "SSD"}, "critical", "SSD", "bad", 99, 0},
		"Disk sda is almost worn out":           {NotificationDetails{Disk: "sda", Type: "SSD", Wear: &wear}, "warning", "SSD", "warn", 91, 0},
		"Disk nvme0n1 had 4 read errors":        {NotificationDetails{Disk: "nvme0n1", Type: "SSD", Unreadable: 4}, "warning", "NVMe", "warn", 4, 0},
		"Disk sdc has 48 unreadable sectors":    {NotificationDetails{Disk: "sdc", Type: "HDD", Unreadable: 48}, "critical", "HDD", "bad", 0, 3},
		"Disk sdc has 3 bad sectors":            {NotificationDetails{Disk: "sdc", Type: "HDD", BadSectors: 3}, "warning", "HDD", "warn", 0, 1},
		"Disk sdd is too hot":                   {NotificationDetails{Disk: "sdd", Type: "HDD"}, "warning", "HDD", "warn", 0, 1},
		"Disk sde disappeared":                  {NotificationDetails{Disk: "sde", Type: "SSD"}, "critical", "SSD", "gone", 0, 0},
		"Disk nvme1n1 has no spare blocks left": {NotificationDetails{Disk: "nvme1n1", Type: "SSD"}, "critical", "NVMe", "bad", 60, 0},
	} {
		got := newNotifDisk(&c.d, title, c.severity)
		if got.Type != c.kind || got.State != c.state || count(got) != c.marked || len(got.Platter) != c.arcs {
			t.Errorf("%s: %s %s, %d squares, %d arcs", title, got.Type, got.State, count(got), len(got.Platter))
		}
	}
}
