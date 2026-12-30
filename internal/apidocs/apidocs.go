// Package apidocs embeds api_endpoints.json, the same source openapi.yaml is generated from, and renders it as the plain-text list behind /settings/api/endpoints and `opencli api list`.
package apidocs

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"openadmin/static"
)

//go:embed api_endpoints.json
var raw []byte

type endpoint struct {
	Method      string          `json:"method"`
	Path        string          `json:"path"`
	Auth        string          `json:"auth"`
	AdminOnly   bool            `json:"admin_only"` // any token passes the route but the handler refuses resellers
	Description string          `json:"description"`
	Params      string          `json:"params"`
	Body        json.RawMessage `json:"body"`
}

type group struct {
	Group     string     `json:"group"`
	Endpoints []endpoint `json:"endpoints"`
}

// same wording as scripts/generate_openapi.py
var authText = map[string]string{
	"none":                      "No authentication.",
	"RequireAPIToken":           "Any authenticated user.",
	"RequireAPIAdmin":           "Administrator or user role (the reseller role is blocked).",
	"RequireAPIOwnerOrAdmin":    "Administrator/user role, or a reseller who owns the target account.",
	"RequireAPIAdminOrReseller": "Administrator/user role, or a reseller limited to their own accounts and assigned plans.",
	"RequireAPISuperAdmin":      "The Super Admin only.",
}

const separator = "--------------------------------------------------------------------------------"

func (e endpoint) forReseller() bool {
	return !e.AdminOnly && e.Auth != "RequireAPIAdmin" && e.Auth != "RequireAPISuperAdmin"
}

// ResellerSpec is openapi.yaml with only the endpoints a reseller's token can call
var ResellerSpec = sync.OnceValues(func() ([]byte, error) {
	var groups []group
	if err := json.Unmarshal(raw, &groups); err != nil {
		return nil, err
	}
	allowed := map[string]bool{}
	for _, g := range groups {
		for _, e := range g.Endpoints {
			if e.forReseller() {
				// openapi.yaml has {file} for {file...}
				allowed[strings.ToLower(e.Method)+" "+strings.ReplaceAll(e.Path, "...}", "}")] = true
			}
		}
	}
	src, err := static.Files.ReadFile("openapi.yaml")
	if err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(src, &doc); err != nil {
		return nil, err
	}
	tags := map[string]bool{}
	filterPairs(child(doc.Content[0], "paths"), func(path string, ops *yaml.Node) bool {
		filterPairs(ops, func(method string, op *yaml.Node) bool {
			if !allowed[method+" "+path] {
				return false
			}
			if t := child(op, "tags"); t != nil {
				for _, n := range t.Content {
					tags[n.Value] = true
				}
			}
			return true
		})
		return len(ops.Content) > 0
	})
	if list := child(doc.Content[0], "tags"); list != nil {
		kept := list.Content[:0]
		for _, n := range list.Content {
			if name := child(n, "name"); name != nil && tags[name.Value] {
				kept = append(kept, n)
			}
		}
		list.Content = kept
	}
	return yaml.Marshal(&doc)
})

func child(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// filterPairs keeps the entries of a yaml mapping that keep returns true for
func filterPairs(m *yaml.Node, keep func(key string, value *yaml.Node) bool) {
	if m == nil {
		return
	}
	var out []*yaml.Node
	for i := 0; i+1 < len(m.Content); i += 2 {
		if keep(m.Content[i].Value, m.Content[i+1]) {
			out = append(out, m.Content[i], m.Content[i+1])
		}
	}
	m.Content = out
}

// Text renders every endpoint with a curl example against baseURL, e.g. "https://server.example.com:2087"
func Text(baseURL string) (string, error) { return render(baseURL, false) }

// ResellerText is Text with only the endpoints a reseller's token can call
func ResellerText(baseURL string) (string, error) { return render(baseURL, true) }

func render(baseURL string, reseller bool) (string, error) {
	var groups []group
	if err := json.Unmarshal(raw, &groups); err != nil {
		return "", fmt.Errorf("parse api_endpoints.json: %w", err)
	}
	baseURL = strings.TrimRight(baseURL, "/")

	var b strings.Builder
	for _, g := range groups {
		titled := false
		for _, e := range g.Endpoints {
			if reseller && !e.forReseller() {
				continue
			}
			if !titled {
				fmt.Fprintf(&b, "# %s\n\n", g.Group)
				titled = true
			}
			fmt.Fprintf(&b, "Endpoint: %s %s\n", e.Method, e.Path)
			fmt.Fprintf(&b, "Description: %s\n", e.Description)
			if t, ok := authText[e.Auth]; ok {
				fmt.Fprintf(&b, "Access: %s\n", t)
			}
			fmt.Fprintf(&b, "Example:\n  %s\n\n%s\n\n", curl(baseURL, e), separator)
		}
	}
	return b.String(), nil
}

func curl(baseURL string, e endpoint) string {
	cmd := fmt.Sprintf("curl -X %s %s", e.Method, shellQuote(baseURL+e.Path+e.Params))
	if e.Auth != "none" {
		cmd += ` -H "Authorization: Bearer TOKEN_HERE"`
	}
	if len(e.Body) > 0 && string(e.Body) != "null" {
		cmd += ` -H "Content-Type: application/json" -d ` + shellQuote(compact(e.Body))
	}
	return cmd
}

func compact(m json.RawMessage) string {
	var buf bytes.Buffer
	if err := json.Compact(&buf, m); err != nil {
		return string(m)
	}
	return buf.String()
}

// so a ' in a value doesn't end the single-quoted shell argument
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
