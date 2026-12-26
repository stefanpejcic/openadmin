package handlers

import (
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"

	"openadmin/internal/webtemplates"
)

func TestPageRows(t *testing.T) {
	old := listLimit
	listLimit = 10
	t.Cleanup(func() { listLimit = old })
	rows := make([]string, 25)
	for i := range rows {
		rows[i] = fmt.Sprintf("d%02d.test", i)
	}
	self := func(s string) string { return s }
	if got, p := pageRows(httptest.NewRequest("GET", "/domains?page=2", nil), rows[:10], self, nil); len(got) != 10 || p != nil {
		t.Errorf("a list that fits is left alone: %d %v", len(got), p)
	}
	for _, c := range []struct {
		url, first, prev, next string
		n, found               int
	}{
		{"/domains", "d00.test", "", "/domains?page=2", 10, 25},
		{"/domains?page=3&sort=name", "d20.test", "/domains?page=2&sort=name", "", 5, 25},
		{"/domains?page=99", "d20.test", "/domains?page=2", "", 5, 25}, {"/domains?page=-1", "d00.test", "", "/domains?page=2", 10, 25},
		{"/domains?q=D1", "d10.test", "", "", 10, 10}, {"/domains?q=nothing", "", "", "", 0, 0},
	} {
		got, p := pageRows(httptest.NewRequest("GET", c.url, nil), rows, self, nil)
		first := ""
		if len(got) > 0 {
			first = got[0]
		}
		if len(got) != c.n || first != c.first || p.Found != c.found || p.Total != 25 || p.Prev != c.prev || p.Next != c.next {
			t.Errorf("%s: %d rows from %q, %+v", c.url, len(got), first, p)
		}
	}
	if len(rows) != 25 || rows[1] != "d01.test" {
		t.Error("the search changed the list it was given")
	}
	_, p := pageRows(httptest.NewRequest("GET", `/domains?q="><script>&sort=name`, nil), rows, self, nil)
	out, err := webtemplates.RenderToString("list_pager", p)
	if err != nil || strings.Contains(out, "<script>") || !strings.Contains(out, `name="sort" value="name"`) {
		t.Errorf("%v %s", err, out)
	}
}
