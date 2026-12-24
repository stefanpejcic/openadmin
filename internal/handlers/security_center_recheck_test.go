package handlers

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestSecLayersFor(t *testing.T) {
	for path, want := range map[string]string{
		"/security/waf/rules":            "waf,waf_rules",
		"/api/security/crowdsec/install": "crowdsec",
		"/security/wafer":                "",
		"/settings/updates/update_now":   "panel_updates",
		"/plans/new":                     "",
	} {
		if got := strings.Join(secLayersFor(path), ","); got != want {
			t.Errorf("%s: got %q, want %q", path, got, want)
		}
	}
	// every page a recommendation links to has to refresh something, or be read live on each visit
	live := []string{"/users", "/plans", "/websites", "/security/2fa", "/security/passkeys", "/emails/domain-limits", "/settings/php", "/server/migrate", "/server/reboot", "/terminal", "/path"}
	for _, texts := range []map[string]string{secRecOK} {
		for id, s := range texts {
			for _, m := range secLinkRe.FindAllStringSubmatch(s, -1) {
				p, _, _ := strings.Cut(strings.TrimSuffix(m[2], "/"), "#")
				if len(secLayersFor(p)) == 0 && !slices.Contains(live, p) {
					t.Errorf("%s links to %s, which doesn't refresh any check", id, p)
				}
			}
		}
	}
}

func TestSettingRefreshesOnlyItsPart(t *testing.T) {
	origPath, origRun, origExtra := SecurityCenterCachePath, secLayersRun, secExtraLayers
	secCache.Lock()
	origRep := secCache.report
	secCache.report = &secReport{CheckedAt: "2026-12-24T01:00:00Z", Layers: []secLayer{{ID: "waf", State: "off"}, {ID: "waf_rules", State: "on"}, {ID: "firewall", State: "on"}, {ID: "crowdsec", State: "missing"}}}
	secCache.Unlock()
	SecurityCenterCachePath = filepath.Join(t.TempDir(), "sc.json")
	var asked []string
	secLayersRun = func(ctx context.Context, ids []string) (string, error) {
		asked = append(asked, ids...)
		time.Sleep(50 * time.Millisecond)
		return `{"layers":[{"id":"waf","state":"on"},{"id":"waf_rules","state":"on"},{"id":"firewall","state":"off"}]}`, nil
	}
	secExtraLayers = func(ctx context.Context) []secLayer {
		if secWants(ctx, "cloudflare") {
			t.Error("a partial check asked for a layer it doesn't need")
		}
		return []secLayer{{ID: "crowdsec", State: "on"}, {ID: "flood", State: "on"}}
	}
	t.Cleanup(func() {
		SecurityCenterCachePath, secLayersRun, secExtraLayers = origPath, origRun, origExtra
		secCache.Lock()
		secCache.report = origRep
		secCache.Unlock()
		secRecheck.Lock()
		secRecheck.slow, secRecheck.touched = nil, nil
		secRecheck.Unlock()
	})
	state := func() string {
		if !waitSecurityRecheck(3 * time.Second) {
			t.Fatal("the check didn't finish")
		}
		secCache.Lock()
		defer secCache.Unlock()
		var out []string
		for _, l := range secCache.report.Layers {
			out = append(out, l.ID+"="+l.State)
		}
		slices.Sort(out)
		return strings.Join(out, " ")
	}
	code := http.StatusSeeOther
	h := SecurityRecheckMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) }))
	do := func(method, path string) { h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(method, path, nil)) }

	do("GET", "/security/waf")
	do("POST", "/plans/new")
	code = http.StatusForbidden
	do("POST", "/security/waf")
	if got := state(); got != "crowdsec=missing firewall=on waf=off waf_rules=on" || len(asked) != 0 {
		t.Errorf("nothing was saved, got %s, asked %v", got, asked)
	}
	code = http.StatusSeeOther
	do("POST", "/security/waf")
	if got := state(); got != "crowdsec=missing firewall=on waf=on waf_rules=on" {
		t.Error(got)
	}
	if !slices.Equal(asked, []string{"waf", "waf_rules"}) {
		t.Errorf("asked %v", asked)
	}
	do("POST", "/security/crowdsec")
	if got := state(); got != "crowdsec=on firewall=on waf=on waf_rules=on" {
		t.Error(got)
	}
}
