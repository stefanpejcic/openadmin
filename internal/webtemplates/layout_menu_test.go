package webtemplates

import (
	"strings"
	"testing"
)

// the menu is in both styles for admins and resellers, only resellers get the usage report
func TestSidebarMenuShown(t *testing.T) {
	for _, style := range []string{"classic", "modern"} {
		for _, reseller := range []bool{false, true} {
			c := Chrome{CurrentPath: "/dashboard", MenuStyle: style, IsReseller: reseller, IsAdmin: !reseller, LicenseType: "Enterprise"}
			c.NavItems, c.PageTabs = BuildModernNav(&c)
			html, err := RenderToString("chrome_sidebar", c)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{`id="tour-main-menu"`, `id="tour-notifications-link"`} {
				if !strings.Contains(html, want) {
					t.Errorf("%s menu, reseller %v: %s is missing", style, reseller, want)
				}
			}
			if got := strings.Contains(html, `href="/reports/usage"`); style == "classic" && got != reseller {
				t.Errorf("classic menu, reseller %v: usage report shown %v", reseller, got)
			}
			if got := strings.Contains(html, `id="tour-recent-menu"`); got == reseller {
				t.Errorf("%s menu, reseller %v: recent links shown %v", style, reseller, got)
			}
		}
	}
}
