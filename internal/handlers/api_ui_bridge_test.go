package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openadmin/internal/admindb"
	"openadmin/internal/auth"
	"openadmin/internal/config"
)

func apiUIRequest(t *testing.T, method, path, body string) *http.Request {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	return withAPIUser(req, &admindb.User{Username: "admin", Role: "admin"})
}

func decodeAPIUI(t *testing.T, rec *httptest.ResponseRecorder) map[string]interface{} {
	t.Helper()
	if ct := rec.Header().Get("Content-Type"); !strings.Contains(ct, "json") {
		t.Fatalf("expected JSON, got %q: %s", ct, rec.Body.String())
	}
	var out map[string]interface{}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("bad JSON %q: %v", rec.Body.String(), err)
	}
	return out
}

func TestAPIUIJSONBodyBecomesForm(t *testing.T) {
	var got map[string][]string
	var user string
	h := apiUI(func(w http.ResponseWriter, r *http.Request) {
		got = r.PostForm
		user = auth.CurrentUser(r).Username
		writeJSON(w, map[string]string{"ok": "yes"})
	})
	rec := httptest.NewRecorder()
	h(rec, apiUIRequest(t, "POST", "/api/x?keep=1", `{"name":"stefan","quota":500,"live":true,"off":false,"ids":["a","b"]}`))
	if rec.Code != 200 || decodeAPIUI(t, rec)["ok"] != "yes" {
		t.Fatalf("JSON reply not passed through: %d %s", rec.Code, rec.Body.String())
	}
	want := map[string]string{"name": "stefan", "quota": "500", "live": "1", "off": "", "keep": "1"}
	for k, v := range want {
		if len(got[k]) != 1 || got[k][0] != v {
			t.Errorf("%s = %v, want %q", k, got[k], v)
		}
	}
	if strings.Join(got["ids"], ",") != "a,b" {
		t.Errorf("ids = %v", got["ids"])
	}
	if user != "admin" {
		t.Errorf("acting user %q not passed to the page handler", user)
	}
}

func TestAPIUIRejectsBadJSON(t *testing.T) {
	called := false
	rec := httptest.NewRecorder()
	apiUI(func(w http.ResponseWriter, r *http.Request) { called = true })(rec, apiUIRequest(t, "POST", "/api/x", `{nope`))
	if rec.Code != http.StatusBadRequest || called {
		t.Fatalf("got %d, called=%v", rec.Code, called)
	}
}

func TestAPIUIFlashAndRedirect(t *testing.T) {
	cases := []struct {
		name, category string
		code           int
		key, want      string
	}{
		{"success", "success", 200, "message", "Saved."},
		{"info", "info", 200, "message", "Saved."},
		{"warning", "warning", 200, "warning", "Saved."},
		{"error", "error", 400, "error", "Saved."},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := apiUI(func(w http.ResponseWriter, r *http.Request) {
				auth.AddFlash(w, r, nil, "Saved.", c.category)
				http.Redirect(w, r, "/somewhere", http.StatusSeeOther)
			})
			rec := httptest.NewRecorder()
			h(rec, apiUIRequest(t, "POST", "/api/x", `{}`))
			out := decodeAPIUI(t, rec)
			if rec.Code != c.code || out[c.key] != c.want {
				t.Fatalf("got %d %v", rec.Code, out)
			}
			if rec.Header().Get("Location") != "" {
				t.Error("redirect leaked into the API reply")
			}
		})
	}
}

func TestAPIUIRedirectQueryValues(t *testing.T) {
	h := apiUI(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/server/cluster?invite=abc123#add", http.StatusSeeOther)
	})
	rec := httptest.NewRecorder()
	h(rec, apiUIRequest(t, "POST", "/api/x", ""))
	if out := decodeAPIUI(t, rec); out["invite"] != "abc123" || out["success"] != true {
		t.Fatalf("got %v", out)
	}
}

func TestAPIUIHTMLAndText(t *testing.T) {
	html := apiUI(func(w http.ResponseWriter, r *http.Request) {
		auth.AddFlash(w, r, nil, "Config updated.", "success")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write([]byte("<html>page</html>"))
	})
	rec := httptest.NewRecorder()
	html(rec, apiUIRequest(t, "POST", "/api/x", ""))
	if out := decodeAPIUI(t, rec); out["message"] != "Config updated." || strings.Contains(rec.Body.String(), "<html>") {
		t.Fatalf("page not turned into JSON: %s", rec.Body.String())
	}

	text := apiUI(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Write([]byte("3 accounts refreshed\n"))
	})
	rec = httptest.NewRecorder()
	text(rec, apiUIRequest(t, "POST", "/api/x", ""))
	if out := decodeAPIUI(t, rec); out["message"] != "3 accounts refreshed" {
		t.Fatalf("got %v", out)
	}

	plainErr := apiUI(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "Forbidden", http.StatusForbidden) })
	rec = httptest.NewRecorder()
	plainErr(rec, apiUIRequest(t, "POST", "/api/x", ""))
	if out := decodeAPIUI(t, rec); rec.Code != 403 || out["error"] != "Forbidden" {
		t.Fatalf("got %d %v", rec.Code, out)
	}
}

func TestAPIUIDownloadPassesThrough(t *testing.T) {
	h := apiUI(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/sql")
		w.Header().Set("Content-Disposition", `attachment; filename="db.sql"`)
		w.Write([]byte("CREATE TABLE t;"))
	})
	rec := httptest.NewRecorder()
	h(rec, apiUIRequest(t, "POST", "/api/x", ""))
	if rec.Body.String() != "CREATE TABLE t;" || rec.Header().Get("Content-Disposition") == "" {
		t.Fatalf("download changed: %q", rec.Body.String())
	}
}

func TestAPIUIWebsitesScan(t *testing.T) {
	calls := stubWebsitesStart(t)
	ws := &Websites{}
	rec := httptest.NewRecorder()
	apiUI(ws.HandleScan)(rec, apiUIRequest(t, "POST", "/api/websites/scan", `{}`))
	if out := decodeAPIUI(t, rec); rec.Code != 200 || !strings.Contains(out["message"].(string), "Scanning all users") {
		t.Fatalf("got %d %v", rec.Code, out)
	}
	if len(*calls) != 1 || strings.Join((*calls)[0], " ") != "websites-scan -all" {
		t.Fatalf("opencli calls %v", *calls)
	}

	rec = httptest.NewRecorder()
	apiUI(ws.HandleScan)(rec, apiUIRequest(t, "POST", "/api/websites/scan", `{"username":"nobody"}`))
	if out := decodeAPIUI(t, rec); rec.Code != 400 || !strings.Contains(out["error"].(string), "does not exist") {
		t.Fatalf("got %d %v", rec.Code, out)
	}
}

func TestAPIUserPermissionsTurnsListIntoKeys(t *testing.T) {
	var got map[string][]string
	h := apiUI(APIUserPermissions(func(w http.ResponseWriter, r *http.Request) { got = r.PostForm }))
	rec := httptest.NewRecorder()
	h(rec, apiUIRequest(t, "POST", "/api/users/stefan/permissions", `{"features":["emails","domains"]}`))
	if len(got) != 2 || got["emails"] == nil || got["domains"] == nil || got["features"] != nil {
		t.Fatalf("form = %v", got)
	}

	rec = httptest.NewRecorder()
	h(rec, apiUIRequest(t, "POST", "/api/users/stefan/permissions", `{}`))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("missing features accepted: %d", rec.Code)
	}
}

func TestAPIOpenpanelSettingsPatchKeepsUnsentKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "openpanel.config")
	os.WriteFile(path, []byte("[DEFAULT]\nbrand_name=Example\n\n[USERS]\npassword_breach_check=yes\n"), 0644)
	orig := OpenpanelSettingsConfigPath
	OpenpanelSettingsConfigPath = path
	t.Cleanup(func() { OpenpanelSettingsConfigPath = orig })

	var got url.Values
	h := apiUI(APIOpenpanelSettingsPatch(func(w http.ResponseWriter, r *http.Request) { got = r.PostForm }))
	h(httptest.NewRecorder(), apiUIRequest(t, "POST", "/api/settings/openpanel", `{"ns1":"ns1.example.com"}`))
	if got.Get("ns1") != "ns1.example.com" || got.Get("brand_name") != "Example" || got.Get("password_breach_check") != "yes" {
		t.Fatalf("form = %v", got)
	}
	if _, ok := got[openpanelIntFields[0]]; !ok {
		t.Errorf("%s not filled in", openpanelIntFields[0])
	}
}

func TestWithFormAlias(t *testing.T) {
	var got string
	h := apiUI(WithFormAlias("theme", "install_theme", func(w http.ResponseWriter, r *http.Request) { got = r.PostFormValue("install_theme") }))
	h(httptest.NewRecorder(), apiUIRequest(t, "POST", "/api/x", `{"theme":"saturn"}`))
	if got != "saturn" {
		t.Fatalf("install_theme = %q", got)
	}
}

// a JSON post with one key goes through the real page handler, no logo upload and the empty captcha_provider the page saves for "none" must not fail it
func TestAPIOpenpanelSettingsPatchOneKeyThroughThePage(t *testing.T) {
	withScratchOpenpanelSettingsPaths(t)
	cfg := config.Data{}
	for k, v := range validOpenpanelForm() {
		sec := openpanelSectionForKey(k)
		if cfg[sec] == nil {
			cfg[sec] = map[string]string{}
		}
		cfg[sec][k] = v[0]
	}
	sec := openpanelSectionForKey("captcha_provider")
	if cfg[sec] == nil {
		cfg[sec] = map[string]string{}
	}
	cfg[sec]["captcha_provider"] = ""
	if err := config.Save(OpenpanelSettingsConfigPath, cfg); err != nil {
		t.Fatal(err)
	}

	rec := httptest.NewRecorder()
	h := apiUI(APIOpenpanelSettingsPatch((&OpenpanelSettings{Sessions: auth.NewManager("test-secret", false)}).ServeOpenpanelSettings))
	h(rec, apiUIRequest(t, "POST", "/api/settings/openpanel", `{"brand_name":"New"}`))
	out := decodeAPIUI(t, rec)
	if out["success"] != true || out["error"] != nil {
		t.Fatalf("reply = %v", out)
	}
	saved := config.Load(OpenpanelSettingsConfigPath)
	if got := saved.Get(openpanelSectionForKey("brand_name"), "brand_name", ""); got != "New" {
		t.Errorf("brand_name = %q", got)
	}
	if got := saved.Get(sec, "captcha_provider", "x"); got != "" {
		t.Errorf("captcha_provider = %q, want it left empty", got)
	}
}
