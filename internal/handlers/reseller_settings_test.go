package handlers

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"openadmin/internal/paneldb"
)

// logs every opencli call on its own line
func withLoggedOpenCLI(t *testing.T, script string) func() string {
	t.Helper()
	dir := t.TempDir()
	logFile := filepath.Join(dir, "log")
	os.WriteFile(filepath.Join(dir, "opencli"), []byte("#!/bin/sh\necho \"$@\" >> "+logFile+"\n"+script), 0755)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	return func() string {
		b, _ := os.ReadFile(logFile)
		os.Remove(logFile)
		return strings.TrimSpace(string(b))
	}
}

func TestResellerSavesOnlyTheirOwnSettings(t *testing.T) {
	withScratchResellersConfigDir(t)
	calls := withLoggedOpenCLI(t, "")
	rs := &Resellers{}
	srv, client, _ := newResellersTestServer(t, rs, "reseller")
	self := ""
	for _, c := range []struct {
		form url.Values
		want string // %s is the logged in reseller
	}{
		{url.Values{"action": {"update_branding"}, "username": {"someoneelse"}, "brand_name": {"Agency & Co"}, "logo_url": {""}}, "admin update SELF --brand_name=Agency & Co --logo_url="},
		{url.Values{"action": {"update_nameservers"}, "username": {"someoneelse"}, "ns1": {"ns1.example.com"}, "ns2": {"ns2.example.com"}, "max_accounts": {"0"}}, "admin update SELF --ns1=ns1.example.com --ns2=ns2.example.com"},
		{url.Values{"action": {"update_nameservers"}, "ns1": {""}, "ns2": {""}, "update_zones": {"yes"}}, "admin update SELF --ns1= --ns2=\ndomains-update_ns --reseller=SELF"},
		{url.Values{"action": {"update_theme"}, "username": {"someoneelse"}, "theme": {"modern"}}, "admin update SELF --theme=modern"},
	} {
		resp, err := client.PostForm(srv.URL+"/resellers", c.form)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		got := calls()
		if self == "" {
			if f := strings.Fields(got); len(f) > 2 {
				self = f[2]
			}
		}
		if self == "someoneelse" || got != strings.ReplaceAll(c.want, "SELF", self) {
			t.Errorf("%v ran %q", c.form, got)
		}
	}
	// limits stay with the admin
	resp, _ := client.PostForm(srv.URL+"/resellers", url.Values{"action": {"update"}, "max_accounts": {"0"}})
	resp.Body.Close()
	if got := calls(); strings.Contains(got, "max_accounts") {
		t.Errorf("a reseller changed their limits: %q", got)
	}
}

func TestResellerSettingsAPI(t *testing.T) {
	h, createUser := newAPISettingsResellersHandler(t)
	token := createUser("reseller1", "reseller")
	calls := withLoggedOpenCLI(t, "echo 'Reseller reseller1 updated successfully.'\necho \"Warning: nameserver ns1.example.com doesn't resolve yet.\"\n")
	post := func(body string) (int, string) {
		req := httptest.NewRequest(http.MethodPost, "/api/settings/resellers", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		h.ServeSettingsResellers(rec, req)
		return rec.Code, rec.Body.String()
	}
	// values that aren't sent stay as they are, so old callers that send only logo_url don't wipe the rest
	if code, _ := post(`{"action":"update_branding","username":"other","logo_url":"https://example.com/l.png"}`); code != http.StatusOK {
		t.Errorf("branding: %d", code)
	}
	if got := calls(); got != "admin update reseller1 --logo_url=https://example.com/l.png" {
		t.Errorf("ran %q", got)
	}
	_, body := post(`{"action":"update_nameservers","ns1":"ns1.example.com","ns2":"ns2.example.com"}`)
	var out struct{ Message string }
	json.Unmarshal([]byte(body), &out)
	if !strings.Contains(out.Message, "Warning: nameserver ns1.example.com") {
		t.Errorf("the warning is lost: %s", body)
	}
	calls()
	if code, _ := post(`{"action":"update_theme"}`); code != http.StatusBadRequest || calls() != "" {
		t.Errorf("nothing sent should be refused, got %d", code)
	}
}

func TestResellerSettingsErrorIsShown(t *testing.T) {
	withLoggedOpenCLI(t, "echo 'Error: Set both ns1 and ns2.' >&2\nexit 1\n")
	ok, msg := saveResellerSettings("update_nameservers", "res1", func(k string) (string, bool) { return "ns1.example.com", k == "ns1" }, true)
	if ok || msg != "Set both ns1 and ns2." {
		t.Errorf("got %v %q", ok, msg)
	}
}

func TestUninstalledThemeIsTakenFromResellers(t *testing.T) {
	withScratchResellersConfigDir(t)
	calls := withLoggedOpenCLI(t, "")
	for name, theme := range map[string]string{"a": "agency", "b": "modern", "c": ""} {
		os.WriteFile(filepath.Join(paneldb.ResellerConfigDir, name+".json"), []byte(`{"theme":"`+theme+`"}`), 0644)
	}
	if n := clearResellerTheme("agency"); n != 1 || calls() != "admin update a --theme=" {
		t.Errorf("cleared %d", n)
	}
}

func TestResellerAccountShowsAllSections(t *testing.T) {
	withScratchResellersConfigDir(t)
	oldThemes, oldModules := PanelThemesDir, ModulesConfigFilePath
	t.Cleanup(func() { PanelThemesDir, ModulesConfigFilePath = oldThemes, oldModules })
	PanelThemesDir = t.TempDir()
	os.MkdirAll(PanelThemesDir+"/modern", 0755)
	os.WriteFile(PanelThemesDir+"/modern/readme.txt", []byte("Theme Name: Modern look\n"), 0644)
	ModulesConfigFilePath = filepath.Join(t.TempDir(), "openpanel.config")
	os.WriteFile(ModulesConfigFilePath, []byte("[DEFAULT]\nenabled_modules=\"dns,domains\"\n"), 0644)
	srv, client, _ := newResellersTestServer(t, &Resellers{}, "reseller")
	resp, err := client.Get(srv.URL + "/account")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	for _, want := range []string{`name="brand_name"`, `name="logo_dark_url"`, `name="favicon_url"`, `name="support_url"`, `name="ns4"`, `name="update_zones"`, `name="theme" value="modern"`, `data-theme-card="Modern look"`, `id="theme-big"`, "every account you own"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("missing %s", want)
		}
	}
}

func TestResellerSettingErrorNamesTheField(t *testing.T) {
	withLoggedOpenCLI(t, "echo 'Error: Invalid --ns1, use a hostname like ns1.example.com.'\nexit 1\n")
	ok, msg := saveResellerSettings("update_nameservers", "res1", func(k string) (string, bool) { return "x!", true }, false)
	if ok || msg != "Invalid nameserver 1, use a hostname like ns1.example.com." {
		t.Errorf("got %v %q", ok, msg)
	}
}
