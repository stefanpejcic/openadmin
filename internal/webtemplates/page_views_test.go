package webtemplates

import (
	"strings"
	"testing"
)

// an unknown ?tab= opens the first view
func TestPageViews(t *testing.T) {
	views, open := PageViews("/backups/user", "runs")
	out, err := RenderToString("page_views", map[string]any{"Views": views})
	if err != nil || open != "runs" || !strings.Contains(out, `href="/backups/user?tab=runs" data-view="runs" aria-current="page"`) || strings.Count(out, "aria-current") != 1 {
		t.Errorf("runs isn't the open view: %q %v %s", open, err, out)
	}
	if views, open = PageViews("/services/podman", "nope"); open != "info" || !views[0].Active || views[0].Href != "/services/podman" {
		t.Errorf("unknown view opened %q", open)
	}
}
