package main

import (
	"encoding/json"
	"os"
	"regexp"
	"testing"
)

// the reseller's API page is built from the access in api_endpoints.json, so it has to match the routes
func TestAPIDocsAccessMatchesRoutes(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../internal/apidocs/api_endpoints.json")
	if err != nil {
		t.Fatal(err)
	}
	var groups []struct {
		Endpoints []struct{ Method, Path, Auth string }
	}
	if err := json.Unmarshal(raw, &groups); err != nil {
		t.Fatal(err)
	}
	wrappers := map[string]string{"apiAdmin": "RequireAPIAdmin", "apiScoped": "RequireAPIAdminOrReseller", "apiOwner": "RequireAPIOwnerOrAdmin"}
	routes := map[string]string{}
	for _, m := range regexp.MustCompile(`mux\.HandleFunc\("(\w+ /api/[^"]*)", (?:handlers\.RequireAPIFeatureEnabled\(apiAuth\.(\w+)|(\w+))\(`).FindAllStringSubmatch(string(src), -1) {
		routes[m[1]] = m[2] + wrappers[m[3]]
	}
	if len(routes) < 100 {
		t.Fatalf("found only %d API routes", len(routes))
	}
	for _, g := range groups {
		for _, e := range g.Endpoints {
			if got := routes[e.Method+" "+e.Path]; got != "" && got != e.Auth {
				t.Errorf("%s %s is %s in api_endpoints.json but %s in main.go", e.Method, e.Path, e.Auth, got)
			}
		}
	}
}
