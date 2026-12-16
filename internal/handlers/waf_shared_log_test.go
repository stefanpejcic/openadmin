package handlers

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func wafSharedTestEntry(host, uri string) string {
	return `{"transaction":{"server_id":"` + host + `","is_interrupted":true,"request":{"uri":"` + uri + `"}}}`
}

func wafURIs(lines [][]byte) string {
	var out []string
	for _, l := range lines {
		s := string(l)
		i := strings.Index(s, `"uri":"`) + 7
		out = append(out, s[i:i+strings.Index(s[i:], `"`)])
	}
	return strings.Join(out, ",")
}

func TestWAFDomainLogTailsShared(t *testing.T) {
	orig := WAFLogDir
	WAFLogDir = t.TempDir() + "/"
	t.Cleanup(func() { WAFLogDir = orig })
	os.WriteFile(filepath.Join(WAFLogDir, "a.com.log"), []byte(wafSharedTestEntry("a.com", "/old")+"\n"), 0o644)
	os.WriteFile(filepath.Join(WAFLogDir, wafSharedLogName), []byte(strings.Join([]string{
		wafSharedTestEntry("a.com", "/a1"), wafSharedTestEntry("b.com", "/b1"), wafSharedTestEntry("www.A.com", "/a2"),
		wafSharedTestEntry("xa.com", "/x"), wafSharedTestEntry("b.com", "/b2"),
	}, "\n")+"\n"), 0o644)

	got := wafDomainLogTails([]string{"a.com", "b.com", "c.com"}, 10)
	if wafURIs(got["a.com"]) != "/a2,/a1,/old" || wafURIs(got["b.com"]) != "/b2,/b1" || len(got["c.com"]) != 0 {
		t.Fatalf("a=%s b=%s c=%s", wafURIs(got["a.com"]), wafURIs(got["b.com"]), wafURIs(got["c.com"]))
	}
	if got = wafDomainLogTails([]string{"a.com"}, 1); wafURIs(got["a.com"]) != "/a2" {
		t.Fatalf("max 1: %s", wafURIs(got["a.com"]))
	}

	path := filepath.Join(WAFLogDir, wafSharedLogName)
	st, _ := os.Stat(path)
	ino := st.Sys().(*syscall.Stat_t).Ino
	if err := wafPurgeShared("a.com"); err != nil {
		t.Fatal(err)
	}
	st, _ = os.Stat(path)
	if st.Sys().(*syscall.Stat_t).Ino != ino {
		t.Fatal("all.log got a new inode, caddy would keep writing to the old one")
	}
	if got = wafDomainLogTails([]string{"a.com", "b.com"}, 10); wafURIs(got["a.com"]) != "/old" || wafURIs(got["b.com"]) != "/b2,/b1" {
		t.Fatalf("after purge a=%s b=%s", wafURIs(got["a.com"]), wafURIs(got["b.com"]))
	}
}

func TestWAFRemovalsAllLinesSorted(t *testing.T) {
	content := "directives `\n            SecRuleRemoveById 007\n            SecRuleRemoveById 942550\n            SecRuleRemoveById 933150\n            SecRuleRemoveByTag \"example\"\n`\n"
	rules, _ := wafParseRemovals(content)
	if strings.Join(rules, " ") != "933150 942550" {
		t.Fatalf("rules %v", rules)
	}
	out := wafRewriteRemovals(content, append(rules, "1100", "933150"), nil)
	if !strings.Contains(out, "SecRuleRemoveById 007 1100 933150 942550\n") || strings.Count(out, "SecRuleRemoveById") != 1 {
		t.Fatalf("rewrite:\n%s", out)
	}
}
