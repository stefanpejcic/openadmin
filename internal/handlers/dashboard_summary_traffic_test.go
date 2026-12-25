package handlers

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"encoding/json"
	"os"
)

func TestSummaryTraffic(t *testing.T) {
	old := domainTrafficFile
	domainTrafficFile = filepath.Join(t.TempDir(), "traffic.json")
	t.Cleanup(func() { domainTrafficFile = old })
	first := time.Date(2026, 12, 24, 0, 0, 0, 0, time.Local).Unix() / 3600
	raw, err := json.Marshal(domainTrafficData{Domains: map[string]*domainTraffic{
		"a.com":    {Hours: map[int64][2]int{first: {10, 0}, first + 14: {500, 5}, first + 24: {9999, 9999}, first - 1: {9999, 0}}},
		"b.com":    {Hours: map[int64][2]int{first + 14: {20, 20}}},
		"none.com": {},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(domainTrafficFile, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	day := summaryTrafficFor(nil, "2026-12-24")
	if day == nil || len(day.Sites) != 2 || day.Hours[14] != [2]int{520, 25} {
		t.Fatalf("got %+v", day)
	}
	days := []summaryServerDay{{Name: "srv", Day: &summaryDay{Traffic: day}}}
	v := combinedTraffic(days, "2026-12-24", time.Date(2026, 12, 25, 7, 0, 0, 0, time.Local))
	if v.Graph.Total != 530 || v.PeakHour != "14:00" || v.PeakCount != "520" || v.SiteGraphs["b.com"].Total != 20 {
		t.Errorf("got %+v", v)
	}
	if v.Failing[0].Domain != "b.com" || v.Failing[0].ErrorsLabel() != "20 of 20 requests (100.0%)" || !strings.HasSuffix(v.Failing[0].Link, "?status=5&day=previous") {
		t.Errorf("failing %+v", v.Failing)
	}
	if v := combinedTraffic(days, "2026-12-24", time.Date(2026, 12, 29, 7, 0, 0, 0, time.Local)); strings.Contains(v.Failing[0].Link, "previous") {
		t.Error("an old day isn't in the previous log")
	}
	if summaryTrafficFor(nil, "2026-12-20") != nil {
		t.Error("a day with no counts has no traffic")
	}
}
