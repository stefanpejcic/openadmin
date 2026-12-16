package handlers

import (
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const wafTestPatches = `# CVE-2026-145178 - members
SecRule REQUEST_URI "@rx ^/register" \
    "id:41000010,phase:2,deny,\
msg:'x',\
tag:'virtual-patching',tag:'CVE-2026-145178',tag:'wp-members',chain"
    SecRule ARGS_NAMES "@rx ^p$" "t:none"
SecRule ARGS_NAMES "@rx ^bp_" "id:41000011,phase:2,deny,tag:'CVE-2026-145178',tag:'wp-members'"
SecRule ARGS:action "@streq x" "id:41000020,phase:2,deny,tag:'CVE-2026-92614',tag:'wp-events-manager'"
`

func withWAFPatches(t *testing.T, name, content string) {
	t.Helper()
	orig := WAFPatchesDir
	WAFPatchesDir = t.TempDir()
	t.Cleanup(func() { WAFPatchesDir = orig })
	if name == "" {
		return
	}
	os.MkdirAll(filepath.Join(WAFPatchesDir, "wordpress"), 0755)
	os.WriteFile(filepath.Join(WAFPatchesDir, "wordpress", name), []byte(content), 0644)
	os.WriteFile(filepath.Join(WAFPatchesDir, "manifest.json"), []byte(`{"version":"2026.12.16-134"}`), 0644)
}

func TestWAFParsePatches(t *testing.T) {
	got := wafParsePatches(wafTestPatches)
	if len(got) != 2 || got[0].Plugin != "members" || strings.Join(got[0].Rules, ",") != "41000010,41000011" || got[1].CVE != "CVE-2026-92614" {
		t.Fatalf("got %+v", got)
	}
}

func TestServeWAFStatusShowsPatches(t *testing.T) {
	domainsDir, _, _ := withWAFScratch(t)
	withWAFPatches(t, "wordpress.conf", wafTestPatches)
	conf := strings.Replace(wafTestDomainConf, "            Include /etc/openpanel/caddy/coreruleset/rules", "            "+wafPatchesInclude+"\n            Include /etc/openpanel/caddy/coreruleset/rules", 1)
	os.WriteFile(filepath.Join(domainsDir, "example.com.conf"), []byte(conf), 0644)
	srv, client := newWAFTestServer(t, &WAF{})
	_, body := wafGetBody(t, client, srv.URL+"/security/waf")
	for _, want := range []string{"2 CVEs covered on 1 domain ", "version 2026.12.16-134", "events-manager", "41000010, 41000011", `value="patches_disable"`} {
		if !strings.Contains(body, want) {
			t.Fatalf("expected %q in the overview, got %s", want, truncate(body))
		}
	}
}

func TestServeWAFStatusPatchesOffAndMissing(t *testing.T) {
	withWAFScratch(t)
	srv, client := newWAFTestServer(t, &WAF{})
	withWAFPatches(t, "wordpress.conf.disabled", wafTestPatches)
	_, body := wafGetBody(t, client, srv.URL+"/security/waf")
	if !strings.Contains(body, `value="patches_enable"`) || strings.Contains(body, `value="patches_disable"`) || strings.Contains(body, "events-manager") {
		t.Fatalf("expected only the turn on button while off, got %s", truncate(body))
	}
	withWAFPatches(t, "", "")
	if _, body = wafGetBody(t, client, srv.URL+"/security/waf"); !strings.Contains(body, "Download now") {
		t.Fatalf("expected a download button, got %s", truncate(body))
	}
}

func TestServeWAFStatusPatchActionsRunOpenCLI(t *testing.T) {
	withWAFScratch(t)
	withWAFPatches(t, "", "")
	orig := wafOpenCLIOutput
	var got string
	wafOpenCLIOutput = func(args ...string) (string, error) { got = strings.Join(args, " "); return "", nil }
	t.Cleanup(func() { wafOpenCLIOutput = orig })
	srv, client := newWAFTestServer(t, &WAF{})
	for _, a := range []string{"update", "enable", "disable"} {
		wafPost(t, client, srv.URL+"/security/waf", url.Values{"action": {"patches_" + a}})
		if got != "waf ruleset "+a {
			t.Fatalf("%s ran opencli %q", a, got)
		}
	}
}
