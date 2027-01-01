package handlers

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDNSZonesBulkCheckReportsBrokenZones(t *testing.T) {
	origDir, origRun := BindZonesDir, dnsZoneValidateRun
	t.Cleanup(func() { BindZonesDir, dnsZoneValidateRun = origDir, origRun })
	BindZonesDir = t.TempDir()
	for _, d := range []string{"good.example.com", "bad.example.com"} {
		if err := os.WriteFile(filepath.Join(BindZonesDir, d+".zone"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	dnsZoneValidateRun = func(domain, _ string) (string, string, int, error) {
		if domain == "bad.example.com" {
			return "\nzone bad.example.com/IN: has no NS records\n", "", 1, nil
		}
		return "OK", "", 0, nil
	}
	res, ok := dnsZonesBulkBatch("check", "", []string{"good.example.com", "bad.example.com", "none.example.com"})
	if !ok || len(res) != 3 || !res[0].OK || res[1].OK || res[2].OK {
		t.Fatalf("%v %+v", ok, res)
	}
	if res[1].Message != "zone bad.example.com/IN: has no NS records" {
		t.Errorf("message: %q", res[1].Message)
	}
	if _, ok := dnsZonesBulkBatch("delete", "", []string{"good.example.com"}); ok {
		t.Error("delete goes through the route of the domain")
	}
}

func TestDNSZonesBulkRoute(t *testing.T) {
	for _, action := range []string{"reload", "create", "default", "delete"} {
		call, _ := dnsZonesBulkRoute(action, "", "example.com")
		if call == nil || call.Form.Get("dns_action") != action || !dnsAllowedActions[action] {
			t.Errorf("%s: %+v", action, call)
		}
	}
	for _, c := range [][2]string{{"stop", "example.com"}, {"delete", "../x"}, {"create", "abc.onion"}} {
		if call, res := dnsZonesBulkRoute(c[0], "", c[1]); call != nil || res.Message == "" {
			t.Errorf("%v has to be refused", c)
		}
	}
	if dnsZoneBulkSkip("example.com", true) != "create" || dnsZoneBulkSkip("example.com", false) != "check,reload,default,delete" {
		t.Error("skip")
	}
}
