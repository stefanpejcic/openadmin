package webtemplates

import (
	"strings"
	"testing"
)

// a condition closed in the wrong place hides the whole menu without any template error
func TestSidebarOfAdminAndReseller(t *testing.T) {
	for _, style := range []string{"classic", "modern"} {
		for _, reseller := range []bool{false, true} {
			c := Chrome{CurrentPath: "/users", IsAdmin: !reseller, IsReseller: reseller, LicenseType: "Enterprise", MenuStyle: style}
			c.NavItems, c.PageTabs = BuildModernNav(&c)
			got, err := RenderToString("chrome_sidebar", c)
			if err != nil {
				t.Fatal(err)
			}
			for _, want := range []string{`id="tour-notifications-link"`, `id="tour-main-menu"`, `href="/users"`, `href="/domains"`, `href="/server/resource-usage"`} {
				if !strings.Contains(got, want) {
					t.Errorf("%s menu, reseller %v: %s is missing", style, reseller, want)
				}
			}
			if style == "classic" && strings.Contains(got, `href="/reports/usage"`) != reseller {
				t.Errorf("reseller %v: the usage report is only for resellers", reseller)
			}
		}
	}
}
