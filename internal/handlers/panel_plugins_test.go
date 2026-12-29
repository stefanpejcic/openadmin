package handlers

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openadmin/internal/auth"
)

// tests never fetch the real plugin list from github
func init() {
	PanelPluginsListURL, PanelPluginsListLocal = "", ""
}

func withPanelPlugins(t *testing.T, list string) string {
	t.Helper()
	orig, origLocal := PanelPluginsDir, PanelPluginsListLocal
	PanelPluginsDir = t.TempDir()
	PanelPluginsListLocal = filepath.Join(PanelPluginsDir, "plugins.yml")
	os.WriteFile(PanelPluginsListLocal, []byte(list), 0o644)
	resetPluginsList := func() {
		pluginsListMu.Lock()
		pluginsListCache, pluginsListFetched = nil, time.Time{}
		pluginsListMu.Unlock()
	}
	resetPluginsList()
	t.Cleanup(func() { PanelPluginsDir, PanelPluginsListLocal = orig, origLocal; resetPluginsList() })
	return PanelPluginsDir
}

func addPanelPlugin(dir, folder, readme string) {
	os.MkdirAll(filepath.Join(dir, folder, "templates"), 0o755)
	os.WriteFile(filepath.Join(dir, folder, "readme.txt"), []byte(readme), 0o644)
}

const testPluginsList = `plugins:
  - folder: hello
    name: Hello
    version: 1.1.0
    download: https://example.com/hello.tar.gz
  - folder: dns
    name: Not really DNS
    download: https://example.com/dns.tar.gz
  - folder: fresh
    name: Fresh
    version: 1.0.0
    download: https://example.com/fresh.tar.gz
`

func TestPluginsListAndFeatures(t *testing.T) {
	withScratchModulesPaths(t)
	os.WriteFile(ModulesFeaturesJSONPath, []byte(`[{"name":"dns","title":"DNS","link":"/domains/edit-dns-zone","type":"community"}]`), 0o644)
	dir := withPanelPlugins(t, testPluginsList)
	addPanelPlugin(dir, "hello", "Plugin Name: Hello World\nVersion: 1.0.0\nPlugin URI: javascript:alert(1)\nDescription: hi\n")
	addPanelPlugin(dir, "Bad Name", "Plugin Name: x\n")
	os.MkdirAll(filepath.Join(dir, "noreadme"), 0o755)

	installed := pluginsWithUpdates(t.Context())
	if len(installed) != 1 || installed[0].Name != "Hello World" || installed[0].UpdateVersion != "1.1.0" || installed[0].URI != "" {
		t.Fatalf("installed: %+v", installed)
	}
	// dns is a built-in module and hello is installed, only fresh is left to install
	if av := availablePlugins(t.Context(), installed); len(av) != 1 || av[0].Folder != "fresh" {
		t.Fatalf("available: %+v", av)
	}

	all := withPluginFeatures([]map[string]interface{}{{"name": "dns"}})
	if len(all) != 2 || all[1]["name"] != "hello" || all[1]["type"] != "plugin" || all[1]["link"] != "/plugins/hello" {
		t.Fatalf("features: %v", all)
	}
	if groups := groupModules(all); groups[len(groups)-1].Key != "plugins" {
		t.Errorf("plugin not in the Plugins area: %+v", groups)
	}
}

func TestRemoveEnabledModule(t *testing.T) {
	path := filepath.Join(t.TempDir(), "openpanel.config")
	os.WriteFile(path, []byte("[PANEL]\nenabled_modules=\"dns,hello,docker\"\nother=1\n"), 0o644)
	if err := removeEnabledModule(path, "hello"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "[PANEL]\nenabled_modules=\"dns,docker\"\nother=1\n" {
		t.Fatalf("got %q", b)
	}
}

func postPluginForm(h http.HandlerFunc, folder string) string {
	req := httptest.NewRequest("POST", "/", strings.NewReader("plugin="+folder))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec.Header().Get("Location")
}

func TestInstallUpdateUninstallPlugin(t *testing.T) {
	withScratchModulesPaths(t)
	os.WriteFile(ModulesFeaturesJSONPath, []byte(`[{"name":"dns"}]`), 0o644)
	os.WriteFile(ModulesConfigFilePath, []byte("enabled_modules=\"dns,fresh\"\n"), 0o644)
	dir := withPanelPlugins(t, testPluginsList)

	version := "1.0.0"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write(themeTarGz(t, map[string]string{"fresh-main/readme.txt": "Plugin Name: Fresh\nVersion: " + version, "fresh-main/templates/index.html": "x"}))
	}))
	defer srv.Close()
	origClient := http.DefaultClient
	http.DefaultClient = srv.Client()
	t.Cleanup(func() { http.DefaultClient = origClient })
	os.WriteFile(PanelPluginsListLocal, []byte(strings.ReplaceAll(testPluginsList, "https://example.com/fresh.tar.gz", srv.URL+"/fresh.tar.gz")), 0o644)

	m := &Modules{Sessions: auth.NewManager("test-secret", false)}
	if to := postPluginForm(m.ServeInstallPlugin, "fresh"); to != "/settings/modules?edition=plugin" {
		t.Errorf("went to %s", to)
	}
	if p, ok := readPanelPlugin("fresh"); !ok || p.Version != "1.0.0" {
		t.Fatalf("not installed: %+v", p)
	}
	// a built-in module name never lands on disk, even when the list has it
	if to := postPluginForm(m.ServeInstallPlugin, "dns"); to != "/settings/modules?type=plugin" {
		t.Errorf("went to %s", to)
	}
	if _, err := os.Stat(filepath.Join(dir, "dns")); !os.IsNotExist(err) {
		t.Fatal("dns plugin installed over the built-in module")
	}

	version = "1.0.0"
	os.WriteFile(PanelPluginsListLocal, []byte(strings.ReplaceAll(strings.ReplaceAll(testPluginsList, "https://example.com/fresh.tar.gz", srv.URL+"/fresh.tar.gz"), "    version: 1.0.0\n    download: "+srv.URL, "    version: 1.2.0\n    download: "+srv.URL)), 0o644)
	pluginsListMu.Lock()
	pluginsListFetched = time.Time{}
	pluginsListMu.Unlock()
	version = "1.2.0"
	if to := postPluginForm(m.ServeUpdatePlugin, "fresh"); to != "/settings/modules?edition=plugin" {
		t.Errorf("went to %s", to)
	}
	if p, _ := readPanelPlugin("fresh"); p.Version != "1.2.0" {
		t.Fatalf("not updated: %+v", p)
	}

	addPanelPlugin(dir, "other", "Plugin Name: Other\n")
	// only a failed install opens Add plugin again, the last plugin gone leaves the list of all modules
	if to := postPluginForm(m.ServeUninstallPlugin, "fresh"); to != "/settings/modules?edition=plugin" {
		t.Errorf("went to %s", to)
	}
	if to := postPluginForm(m.ServeUninstallPlugin, "other"); to != "/settings/modules" {
		t.Errorf("went to %s", to)
	}
	if _, ok := readPanelPlugin("fresh"); ok {
		t.Fatal("still installed")
	}
	if b, _ := os.ReadFile(ModulesConfigFilePath); string(b) != "enabled_modules=\"dns\"\n" {
		t.Fatalf("enabled_modules not cleaned up: %q", b)
	}
}

func TestServeModulesShowsPlugins(t *testing.T) {
	withScratchModulesPaths(t)
	os.WriteFile(ModulesConfigFilePath, []byte(`enabled_modules="hello"`+"\n"), 0o644)
	os.WriteFile(ModulesFeaturesJSONPath, []byte(`[{"name":"dns","title":"DNS","link":"/domains","type":"community"}]`), 0o644)
	dir := withPanelPlugins(t, testPluginsList)
	addPanelPlugin(dir, "hello", "Plugin Name: Hello World\nVersion: 1.0.0\n")
	srv, client := newModulesTestServer(t, &Modules{})

	resp, err := client.Get(srv.URL + "/settings/modules?type=plugin")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	got := string(body)
	for _, want := range []string{"Hello world", "Plugin 1.0.0", "Update to 1.1.0", "/settings/modules/plugins/uninstall", "Available plugins", `value="fresh"`, ">Plugins</label>"} {
		if !strings.Contains(got, want) {
			t.Fatalf("missing %q in %s", want, truncate(got))
		}
	}
	if strings.Contains(got, ">Beta</label>") {
		t.Error("Beta filter still there")
	}
}
