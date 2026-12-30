package apidocs

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestTextListsEveryEndpoint(t *testing.T) {
	text, err := Text("https://server.example.com:2087/")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"# Authentication\n",
		"Endpoint: GET /api/whoami\n",
		"curl -X GET 'https://server.example.com:2087/api/whoami' -H \"Authorization: Bearer TOKEN_HERE\"",
		"curl -X POST 'https://server.example.com:2087/api/' -H \"Content-Type: application/json\" -d '{\"username\":\"admin\",\"password\":\"secret\"}'",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q", want)
		}
	}
	if n := strings.Count(text, "Endpoint: "); n < 100 {
		t.Errorf("expected the whole catalogue, got %d endpoints", n)
	}
}

func TestShellQuoteEscapesSingleQuotes(t *testing.T) {
	if got := shellQuote(`{"a":"it's"}`); got != `'{"a":"it'\''s"}'` {
		t.Errorf("got %s", got)
	}
}

// session routes the browser calls, not part of the bearer-token API
var undocumentedRoutes = map[string]bool{
	"POST /api/tour/complete":      true,
	"POST /api/quickstart/dismiss": true,
	"GET /api/docker-tags":         true,
	"POST /api/docker-tags":        true,
}

func TestEveryAPIRouteIsDocumented(t *testing.T) {
	src, err := os.ReadFile("../../cmd/openadmin/main.go")
	if err != nil {
		t.Fatal(err)
	}
	var groups []group
	if err := json.Unmarshal(raw, &groups); err != nil {
		t.Fatal(err)
	}
	documented := map[string]bool{}
	for _, g := range groups {
		for _, e := range g.Endpoints {
			key := e.Method + " " + e.Path
			if documented[key] {
				t.Errorf("%s is in api_endpoints.json twice", key)
			}
			documented[key] = true
		}
	}
	routes := map[string]bool{}
	for _, m := range regexp.MustCompile(`HandleFunc\("((?:GET|POST|PUT|PATCH|DELETE) /api/[^"]*)"`).FindAllStringSubmatch(string(src), -1) {
		routes[m[1]] = true
		if !documented[m[1]] && !undocumentedRoutes[m[1]] {
			t.Errorf("%s is registered in main.go but missing from api_endpoints.json", m[1])
		}
	}
	if len(routes) < 100 {
		t.Fatalf("found only %d /api routes in main.go, did the HandleFunc pattern change?", len(routes))
	}
	for key := range documented {
		if !routes[key] {
			t.Errorf("%s is in api_endpoints.json but not registered in main.go", key)
		}
	}
}

func TestResellerSpecHasOnlyTheirEndpoints(t *testing.T) {
	spec, err := ResellerSpec()
	if err != nil {
		t.Fatal(err)
	}
	text, err := ResellerText("https://x:2087")
	if err != nil {
		t.Fatal(err)
	}
	for path, want := range map[string]bool{
		"/api/users/{username}": true, "/api/websites": true, "/api/domains": true, "/api/import/logs/account/{log_filename": true, "/api/login": true,
		"/api/server/crons": false, "/api/server/root-password": false, "/api/server/reboot": false, "/api/security/firewall": false, "/api/plans/resellers": false,
	} {
		if strings.Contains(string(spec), "    "+path) != want {
			t.Errorf("%s in the reseller's openapi.yaml should be %v", path, want)
		}
		if strings.Contains(text, " "+path) != want {
			t.Errorf("%s in the reseller's endpoint list should be %v", path, want)
		}
	}
}
