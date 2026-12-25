package webtemplates

import (
	"os"
	"strings"
	"testing"
)

// IsAdmin is only the super admin, the other administrators have to get the access log link too
func TestDomainRequestsLinkForEveryAdmin(t *testing.T) {
	b, err := os.ReadFile("domains_list.html")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "$root.IsAdmin") || strings.Count(string(b), "{{if not $root.IsReseller}}") < 3 {
		t.Error("the requests link should depend on IsReseller")
	}
}
