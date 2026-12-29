package cluster

import (
	"bytes"
	"fmt"
	"html"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

var (
	notifRowRe     = regexp.MustCompile(`<tr data-n="([^"]*)"`)
	notifArticleRe = regexp.MustCompile(`(?s)<article data-n="([^"]*)".*?</article>`)
	notifTimeRe    = regexp.MustCompile(`<time datetime="([^"]*)"`)
	notifCountRe   = regexp.MustCompile(`(\d+) notifications?((?: · <span id="nt-unread">)?)(\d*)`)
)

const (
	notifPanes     = `<div class="nt-panes`
	notifDotMark   = `<i data-server-dot hidden></i>`
	notifTagMark   = `<i data-server-tag hidden></i>`
	notifTagClass  = `inline-flex items-center whitespace-nowrap text-xs font-medium text-gray-900 dark:text-gray-50`
	notifDotInList = `<span data-cluster-server class="size-2.5 shrink-0 self-center rounded-xs %s" role="img" aria-label="Server %s" title="%s"></span>`
)

// notifItem is a row of the list on the left and the whole notification on the right
type notifItem struct {
	row, article string
	time         time.Time
	has          bool
}

// notifItems pairs the rows with their notifications, a row without one would open somebody else's
func (o mergeOptions) notifItems(body []byte, id, name string) []notifItem {
	articles := map[string]string{}
	for _, m := range notifArticleRe.FindAllSubmatch(body, -1) {
		articles[string(m[1])] = string(m[0])
	}
	esc := html.EscapeString(name)
	dot := fmt.Sprintf(notifDotInList, ColorClass(o.colors[id]), esc, esc)
	tag := `<span data-cluster-server class="` + notifTagClass + `">` + serverDot(o.colors[id]) + esc + `</span>`
	var out []notifItem
	for _, t := range parseTables(body) {
		if t.id != "notifications_table" {
			continue
		}
		for _, r := range t.rows {
			row := string(body[r.start:r.end])
			m := notifRowRe.FindStringSubmatch(row)
			if m == nil || articles[m[1]] == "" {
				continue
			}
			item := notifItem{row: strings.Replace(row, notifDotMark, dot, 1), article: strings.Replace(articles[m[1]], notifTagMark, tag, 1)}
			if at := notifTimeRe.FindStringSubmatch(row); at != nil {
				item.time, item.has = cellTime(cellSpan{text: at[1]})
			}
			out = append(out, item)
		}
	}
	return out
}

// mergeNotifications puts every server's notifications in one list by time, a colored dot on the left and the server's name on the right say whose it is
func mergeNotifications(page []byte, activeName string, remotes []remotePage, opts mergeOptions, open func(id, href string) string) []byte {
	var table *tableSpan
	for _, t := range parseTables(page) {
		if t.id == "notifications_table" && t.bodyEnd > 0 && t.headRow != nil {
			table = &t
			break
		}
	}
	panes := bytes.Index(page, []byte(notifPanes))
	if table == nil || panes < table.bodyEnd {
		return nil
	}

	var items []notifItem
	total, unread := 0, 0
	count := func(body []byte) {
		if m := notifCountRe.FindSubmatch(body); m != nil {
			n, _ := strconv.Atoi(string(m[1]))
			u, _ := strconv.Atoi(string(m[3]))
			total, unread = total+n, unread+u
		}
	}
	if opts.only == "" || opts.only == opts.activeID {
		items = opts.notifItems(page, opts.activeID, activeName)
		count(page[table.headRow.start:table.headRow.end])
	}
	for _, rp := range remotes {
		for _, t := range parseTables(rp.body) {
			if t.id == "notifications_table" && t.headRow != nil {
				count(rp.body[t.headRow.start:t.headRow.end])
			}
		}
		link := func(href string) string { return open(rp.id, href) }
		for _, item := range opts.notifItems(rp.body, rp.id, rp.name) {
			// servers number their notifications the same way, the script pairs the two sides by data-n
			item.row = strings.Replace(rewriteFragment([]byte(item.row), link, rp.id, false), `<tr data-n="`, `<tr data-cluster-node="`+html.EscapeString(rp.id)+`" data-n="`+html.EscapeString(rp.id)+`-`, 1)
			item.article = strings.Replace(rewriteFragment([]byte(item.article), link, rp.id, false), `<article data-n="`, `<article data-n="`+html.EscapeString(rp.id)+`-`, 1)
			item.article = strings.ReplaceAll(item.article, ` id="notification_`, ` id="`+html.EscapeString(rp.id)+`_notification_`)
			items = append(items, item)
		}
	}
	sort.SliceStable(items, func(a, b int) bool {
		return items[a].has && items[b].has && items[a].time.After(items[b].time)
	})

	var rows, articles strings.Builder
	for _, item := range items {
		rows.WriteString(item.row)
		articles.WriteString(item.article)
	}
	if len(items) == 0 {
		rows.WriteString(`<tr><td colspan="2" class="px-4 py-8 text-center text-sm text-gray-500 dark:text-gray-500">No notifications here.</td></tr>`)
	}

	head := notifCountRe.ReplaceAllString(string(page[table.headRow.start:table.headRow.end]), fmt.Sprintf(`%d notifications`, total)+`${2}`)
	if strings.Contains(head, `<span id="nt-unread">`) {
		head = strings.Replace(head, `<span id="nt-unread">`, `<span id="nt-unread">`+strconv.Itoa(unread), 1)
	} else if unread > 0 {
		head = strings.Replace(head, ` notifications`, ` notifications · <span id="nt-unread">`+strconv.Itoa(unread)+`</span> unread`, 1)
	}

	first := table.bodyEnd
	if len(table.rows) > 0 {
		first = table.rows[0].start
	}
	inPanes := panes + bytes.IndexByte(page[panes:], '>') + 1
	endPanes := inPanes
	if all := notifArticleRe.FindAllIndex(page[inPanes:], -1); len(all) > 0 {
		endPanes += all[len(all)-1][1]
	}

	var out bytes.Buffer
	pos := 0
	if at := filterAnchor(page); at >= 0 && at < table.headRow.start && !opts.noFilter {
		out.Write(page[:at])
		out.WriteString(opts.filterControl())
		pos = at
	}
	out.Write(page[pos:table.headRow.start])
	out.WriteString(head)
	out.Write(page[table.headRow.end:first])
	out.WriteString(rows.String())
	out.Write(page[table.bodyEnd:inPanes])
	out.WriteString(articles.String())
	out.Write(page[endPanes:])
	return fixCounts(out.Bytes(), total, max(len(opts.servers), 1))
}
