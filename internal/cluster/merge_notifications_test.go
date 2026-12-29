package cluster

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

func notifPage(items ...string) string {
	var rows, articles string
	for i, it := range items {
		at, title, _ := strings.Cut(it, "|")
		rows += fmt.Sprintf(`<tr data-n="%d" data-id="x" data-ack><td class="w-10"><input type="checkbox" class="bulk-select-box h-4 w-4" value="%d" :checked="!!bulkSelected[&#34;%d&#34;]" @change="bulkToggle($event.target)"></td><td><button type="button" class="nt-title">%s</button><i data-server-dot hidden></i><time datetime="%s">x</time></td></tr>`, i+1, i+1, i+1, title, at)
		articles += fmt.Sprintf(`<article data-n="%d" data-ack><h2>%s</h2><i data-server-tag hidden></i><a href="/services">Services</a><form method="post" data-ack-form id="notification_%d" action="/notifications/mark_as_read/%d"><button type="submit">Ack</button></form></article>`, i+1, title, i+1, i+1)
	}
	return `<main id="no_margin_for_iframe"><div><input type="search" name="q"></div><table id="notifications_table"><thead><tr><th><input type="checkbox"></th><th>` +
		fmt.Sprintf(`%d notifications · <span id="nt-unread">%d</span> unread`, len(items), len(items)) + `</th></tr></thead><tbody>` + rows + `</tbody></table><div class="nt-panes min-w-0">` + articles + `</div></main>`
}

func TestMergeNotifications(t *testing.T) {
	local := notifPage("2026-12-29 11:00:00|local new", "2026-12-29 09:00:00|local old")
	remote := notifPage("2026-12-29 10:00:00|remote")
	remotes := []remotePage{{id: "n1", name: "pe<tar", body: []byte(remote)}}
	opts := mergeOptions{activeID: LocalNode, colors: map[string]string{}}
	out := string(mergeNotifications([]byte(local), "stefan", remotes, opts, open))

	find := func(re string) (got []string) {
		for _, m := range regexp.MustCompile(re).FindAllStringSubmatch(out, -1) {
			got = append(got, m[1])
		}
		return got
	}
	// both sides in the same order with the same numbers, the page's script goes by both
	if got := strings.Join(find(`<tr [^>]*data-n="([^"]*)"`), " "); got != "1 n1-1 2" {
		t.Errorf("rows: %s", got)
	}
	if got := strings.Join(find(`<article data-n="([^"]*)"`), " "); got != "1 n1-1 2" {
		t.Errorf("notifications: %s", got)
	}
	for _, want := range []string{
		`3 notifications · <span id="nt-unread">3</span> unread`,
		`aria-label="Server pe&lt;tar"`, `</span>pe&lt;tar</span>`, `</span>stefan</span>`,
		`action="` + nodeForwardPrefix + `n1/notifications/mark_as_read/1"`, `action="/notifications/mark_as_read/1"`,
		`href="/open/n1?n=/services"`, `value="` + bulkItemPrefix + `n1:1"`, `id="n1_notification_1"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s", want)
		}
	}
	if strings.Contains(out, "data-server-dot") || strings.Contains(out, "data-server-tag") || strings.Contains(out, ">Server<") {
		t.Error("a placeholder or the old column is left")
	}

	opts.only = "n1"
	one := string(mergeNotifications([]byte(local), "stefan", remotes, opts, open))
	if strings.Contains(one, "local new") || strings.Count(one, "<article") != 1 || !strings.Contains(one, "1 notifications") {
		t.Errorf("only the picked server should show: %s", one)
	}
	if none := string(mergeNotifications([]byte(local), "stefan", nil, opts, open)); !strings.Contains(none, "No notifications here.") {
		t.Error("an empty server needs a text")
	}
	if mergeNotifications([]byte("<main></main>"), "stefan", remotes, opts, open) != nil {
		t.Error("a page without the list stays as it is")
	}
}
