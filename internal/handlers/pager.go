package handlers

import (
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

// listLimit is the most rows a list page shows at once, with 500 domains the browser needed seven seconds for the styles alone
var listLimit = 100

// listPager is the bar over a list that didn't fit, nil when all rows are on the page
type listPager struct {
	Total, Found, From, To int
	Base, Query            string
	// Keep are the sort and filters of the page, the search form and the links carry them
	Keep       url.Values
	Prev, Next string
}

// pageRows gives the rows of the page in ?page=, searched by ?q= first since the search box of the page only sees what's on it. match can look at other parameters, nil takes every row
func pageRows[T any](r *http.Request, rows []T, text func(T) string, match func(T) bool) ([]T, *listPager) {
	if len(rows) <= listLimit {
		return rows, nil
	}
	return pageRowsOf(r, rows, listLimit, text, match)
}

// pageRowsOf is pageRows for a page whose search and filters always run here, so it has a pager for short lists too
func pageRowsOf[T any](r *http.Request, rows []T, limit int, text func(T) string, match func(T) bool) ([]T, *listPager) {
	params := r.URL.Query()
	p := &listPager{Total: len(rows), Base: r.URL.Path, Query: strings.TrimSpace(params.Get("q")), Keep: url.Values{}}
	q := strings.ToLower(p.Query)
	if q != "" || match != nil {
		found := make([]T, 0, limit)
		for _, row := range rows {
			if (match == nil || match(row)) && (q == "" || strings.Contains(strings.ToLower(text(row)), q)) {
				found = append(found, row)
			}
		}
		rows = found
	}
	p.Found = len(rows)
	for k, v := range params {
		if k != "q" && k != "page" && len(v) > 0 && v[0] != "" {
			p.Keep.Set(k, v[0])
		}
	}
	link := func(page int) string {
		v := url.Values{"page": {strconv.Itoa(page)}}
		for k := range p.Keep {
			v.Set(k, p.Keep.Get(k))
		}
		if p.Query != "" {
			v.Set("q", p.Query)
		}
		return p.Base + "?" + v.Encode()
	}
	last := max(1, (len(rows)+limit-1)/limit)
	page, _ := strconv.Atoi(params.Get("page"))
	page = min(max(page, 1), last)
	from := (page - 1) * limit
	to := min(from+limit, len(rows))
	if len(rows) > 0 {
		p.From, p.To = from+1, to
	}
	if page > 1 {
		p.Prev = link(page - 1)
	}
	if page < last {
		p.Next = link(page + 1)
	}
	return rows[from:to], p
}

// rowText joins the fields of a row that can be searched
func rowText(row map[string]interface{}, keys ...string) string {
	var b strings.Builder
	for _, k := range keys {
		if s, ok := row[k].(string); ok {
			b.WriteString(stripSuspendedPrefix(s) + " ")
		}
	}
	return b.String()
}
