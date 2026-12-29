package cluster

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"openadmin/internal/admindb"
)

func TestProxiedPageGetsTheMastersChoices(t *testing.T) {
	if !neverProxied("/ui/pref") {
		t.Fatal("choices are saved on the master")
	}
	m := &Manager{UIPref: func(id int64, key string) string {
		if id == 1 && key == "intro_waf" {
			return "1"
		}
		return ""
	}}
	page := `<html><head></head><div data-pref="intro_waf:"></div><i data-pref="io_style:rings"></i></html>`
	resp := &http.Response{StatusCode: http.StatusNotFound, Header: http.Header{"Content-Type": {"text/html"}}, Body: io.NopCloser(strings.NewReader(page))}
	if err := m.finishProxiedPage(resp, httptest.NewRequest("GET", "/security/waf", nil), Node{ID: "n1"}, &admindb.User{ID: 1}, http.NotFoundHandler()); err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	if !strings.Contains(string(body), `data-pref="intro_waf:1"`) || !strings.Contains(string(body), `data-pref="io_style:"`) {
		t.Fatalf("got %s", body)
	}
}
