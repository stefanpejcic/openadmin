package handlers

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"openadmin/internal/auth"
	"openadmin/internal/safefile"
)

// PanelPluginsDir holds one folder per user panel plugin, the folder name is also its module name in enabled_modules
var PanelPluginsDir = "/etc/openpanel/openpanel/plugins"

// PanelPluginsListURL is the maintained plugin list, the copy in the /etc/openpanel checkout is used when github can't be reached
var (
	PanelPluginsListURL   = "https://raw.githubusercontent.com/stefanpejcic/openpanel-configuration/refs/heads/main/openpanel/plugins/plugins.yml"
	PanelPluginsListLocal = "/etc/openpanel/openpanel/plugins/plugins.yml"
)

// PanelPlugin is a plugin folder with the headers from its readme.txt
type PanelPlugin struct {
	Folder      string
	Name        string
	URI         string
	Author      string
	AuthorURI   string
	Version     string
	License     string
	LicenseURI  string
	Description string
	// UpdateVersion is the newer version plugins.yml lists, "" when it's up to date
	UpdateVersion string
}

var pluginReadmeHeaders = map[string]func(*PanelPlugin, string){
	"plugin name": func(p *PanelPlugin, v string) { p.Name = v },
	"plugin uri":  func(p *PanelPlugin, v string) { p.URI = v },
	"author":      func(p *PanelPlugin, v string) { p.Author = v },
	"author uri":  func(p *PanelPlugin, v string) { p.AuthorURI = v },
	"version":     func(p *PanelPlugin, v string) { p.Version = v },
	"license":     func(p *PanelPlugin, v string) { p.License = v },
	"license uri": func(p *PanelPlugin, v string) { p.LicenseURI = v },
	"description": func(p *PanelPlugin, v string) { p.Description = v },
}

// readPanelPlugin reads folder/readme.txt, ok is false when the folder isn't a plugin
func readPanelPlugin(folder string) (PanelPlugin, bool) {
	if !themeFolderRE.MatchString(folder) {
		return PanelPlugin{}, false
	}
	f, err := os.Open(filepath.Join(PanelPluginsDir, folder, "readme.txt"))
	if err != nil {
		return PanelPlugin{}, false
	}
	defer func() { _ = f.Close() }()
	p := PanelPlugin{Folder: folder}
	sc := bufio.NewScanner(f)
	for i := 0; sc.Scan() && i < 30; i++ {
		key, value, ok := strings.Cut(strings.TrimSpace(sc.Text()), ":")
		if !ok {
			continue
		}
		if set, known := pluginReadmeHeaders[strings.ToLower(strings.TrimSpace(key))]; known {
			set(&p, strings.TrimSpace(value))
		}
	}
	if p.Name == "" {
		p.Name = folder
	}
	// links end up in href, only allow http(s)
	for _, u := range []*string{&p.URI, &p.AuthorURI, &p.LicenseURI} {
		if !strings.HasPrefix(*u, "https://") && !strings.HasPrefix(*u, "http://") {
			*u = ""
		}
	}
	return p, true
}

// listPanelPlugins is every installed plugin, sorted by name
func listPanelPlugins() []PanelPlugin {
	entries, err := os.ReadDir(PanelPluginsDir)
	if err != nil {
		return nil
	}
	var out []PanelPlugin
	for _, e := range entries {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if p, ok := readPanelPlugin(e.Name()); ok {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name) })
	return out
}

var (
	pluginsListMu      sync.Mutex
	pluginsListCache   []RemoteTheme
	pluginsListFetched time.Time
)

// loadPluginsList returns plugins.yml, downloaded again when the cached copy is older than an hour
func loadPluginsList(ctx context.Context) []RemoteTheme {
	pluginsListMu.Lock()
	defer pluginsListMu.Unlock()
	if !pluginsListFetched.IsZero() && time.Since(pluginsListFetched) < themesListTTL {
		return pluginsListCache
	}
	list, err := fetchRemoteList(ctx, PanelPluginsListURL, "plugins")
	if err != nil {
		if PanelPluginsListURL != "" {
			log.Printf("plugins: %s: %v, using %s", PanelPluginsListURL, err, PanelPluginsListLocal)
		}
		if raw, readErr := os.ReadFile(PanelPluginsListLocal); readErr == nil {
			list, _ = parseRemoteList(raw, "plugins")
		}
		// try github again in 10 minutes rather than tomorrow
		pluginsListFetched = time.Now().Add(-themesListTTL + 10*time.Minute)
	} else {
		pluginsListFetched = time.Now()
	}
	pluginsListCache = list
	return list
}

// builtinModuleNames are the features.json names, a plugin can't take one of them
func builtinModuleNames() map[string]bool {
	out := map[string]bool{}
	raw, err := os.ReadFile(ModulesFeaturesJSONPath)
	if err != nil {
		return out
	}
	var all []map[string]interface{}
	_ = json.Unmarshal(raw, &all)
	for _, f := range all {
		if name, _ := f["name"].(string); name != "" {
			out[name] = true
		}
	}
	return out
}

// pluginsWithUpdates is the installed plugins with UpdateVersion filled from plugins.yml
func pluginsWithUpdates(ctx context.Context) []PanelPlugin {
	installed := listPanelPlugins()
	remote := map[string]string{}
	for _, t := range loadPluginsList(ctx) {
		remote[t.Folder] = t.Version
	}
	for i, p := range installed {
		if v, ok := remote[p.Folder]; ok && newerVersion(v, p.Version) {
			installed[i].UpdateVersion = v
		}
	}
	return installed
}

// availablePlugins are listed plugins that aren't installed yet and don't clash with a built-in module
func availablePlugins(ctx context.Context, installed []PanelPlugin) []RemoteTheme {
	have := builtinModuleNames()
	for _, p := range installed {
		have[p.Folder] = true
	}
	var out []RemoteTheme
	for _, t := range loadPluginsList(ctx) {
		if !have[t.Folder] {
			out = append(out, t)
		}
	}
	return out
}

// withPluginFeatures adds the installed plugins to a features.json list, so they get the same switches on the Modules and feature set pages
func withPluginFeatures(all []map[string]interface{}) []map[string]interface{} {
	have := map[string]bool{}
	for _, f := range all {
		if name, _ := f["name"].(string); name != "" {
			have[name] = true
		}
	}
	for _, p := range listPanelPlugins() {
		if have[p.Folder] {
			continue
		}
		all = append(all, map[string]interface{}{
			"name":        p.Folder,
			"title":       p.Name,
			"description": p.Description,
			"link":        "/plugins/" + p.Folder,
			"type":        "plugin",
			"help_link":   p.URI,
			"version":     p.Version,
		})
	}
	return all
}

const (
	modulesPluginStore = "/settings/modules?type=plugin" // opens Add plugin too
	modulesPluginRows  = "/settings/modules?edition=plugin"
)

// installedPluginsURL shows the plugins that are left, or all modules when there are none
func installedPluginsURL() string {
	if len(listPanelPlugins()) == 0 {
		return "/settings/modules"
	}
	return modulesPluginRows
}

// ServeInstallPlugin handles POST /settings/modules/plugins/install, downloads a listed plugin into PanelPluginsDir
func (m *Modules) ServeInstallPlugin(w http.ResponseWriter, r *http.Request) {
	to := modulesPluginStore
	defer func() { http.Redirect(w, r, to, http.StatusSeeOther) }()
	folder := r.PostFormValue("plugin")
	var plugin *RemoteTheme
	for _, t := range loadPluginsList(r.Context()) {
		if t.Folder == folder {
			plugin = &t
			break
		}
	}
	switch {
	case plugin == nil:
		_ = auth.AddFlash(w, r, m.Sessions, "Error: plugin not found in the plugin list.", "error")
	case builtinModuleNames()[folder]:
		_ = auth.AddFlash(w, r, m.Sessions, fmt.Sprintf("Error: %s is the name of a built-in module.", folder), "error")
	default:
		if _, ok := readPanelPlugin(folder); ok {
			_ = auth.AddFlash(w, r, m.Sessions, fmt.Sprintf("Plugin %s is already installed.", plugin.Name), "error")
			return
		}
		if err := installTheme(r.Context(), *plugin, PanelPluginsDir); err != nil {
			log.Printf("plugins: installing %s from %s: %v", plugin.Folder, plugin.Download, err)
			_ = auth.AddFlash(w, r, m.Sessions, fmt.Sprintf("Error installing plugin %s: %v", plugin.Name, err), "error")
			return
		}
		to = modulesPluginRows
		_ = auth.AddFlash(w, r, m.Sessions, fmt.Sprintf("Plugin %s installed, turn it on and save to use it.", plugin.Name), "success")
	}
}

// ServeUpdatePlugin handles POST /settings/modules/plugins/update, swaps the folder for the version plugins.yml lists
func (m *Modules) ServeUpdatePlugin(w http.ResponseWriter, r *http.Request) {
	defer func() { http.Redirect(w, r, installedPluginsURL(), http.StatusSeeOther) }()
	folder := r.PostFormValue("plugin")
	installed, ok := readPanelPlugin(folder)
	if !ok {
		_ = auth.AddFlash(w, r, m.Sessions, "Error: plugin not found.", "error")
		return
	}
	var remote *RemoteTheme
	for _, t := range loadPluginsList(r.Context()) {
		if t.Folder == folder {
			remote = &t
			break
		}
	}
	if remote == nil || !newerVersion(remote.Version, installed.Version) {
		_ = auth.AddFlash(w, r, m.Sessions, fmt.Sprintf("Plugin %s is up to date.", installed.Name), "info")
		return
	}
	if err := updateTheme(r.Context(), *remote, PanelPluginsDir); err != nil {
		log.Printf("plugins: updating %s from %s: %v", folder, remote.Download, err)
		_ = auth.AddFlash(w, r, m.Sessions, fmt.Sprintf("Error updating plugin %s: %v", installed.Name, err), "error")
		return
	}
	applyPanelSettings(ModulesOpenpanelRestartFlagPath)
	_ = auth.AddFlash(w, r, m.Sessions, fmt.Sprintf("Plugin %s updated to %s.", installed.Name, remote.Version), "success")
}

// ServeUninstallPlugin handles POST /settings/modules/plugins/uninstall, deletes the folder and takes it out of enabled_modules
func (m *Modules) ServeUninstallPlugin(w http.ResponseWriter, r *http.Request) {
	defer func() { http.Redirect(w, r, installedPluginsURL(), http.StatusSeeOther) }()
	folder := r.PostFormValue("plugin")
	p, ok := readPanelPlugin(folder)
	if !ok {
		_ = auth.AddFlash(w, r, m.Sessions, "Error: plugin not found.", "error")
		return
	}
	if err := os.RemoveAll(filepath.Join(PanelPluginsDir, folder)); err != nil {
		_ = auth.AddFlash(w, r, m.Sessions, fmt.Sprintf("Error removing plugin %s: %v", p.Name, err), "error")
		return
	}
	if err := removeEnabledModule(ModulesConfigFilePath, folder); err != nil {
		_ = auth.AddFlash(w, r, m.Sessions, fmt.Sprintf("Plugin %s was removed but is still in enabled_modules: %v", p.Name, err), "error")
		return
	}
	applyPanelSettings(ModulesOpenpanelRestartFlagPath)
	_ = auth.AddFlash(w, r, m.Sessions, fmt.Sprintf("Plugin %s uninstalled.", p.Name), "success")
}

// removeEnabledModule drops name from enabled_modules in openpanel.config, nothing is written when it isn't there
func removeEnabledModule(configPath, name string) error {
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return err
	}
	lines := strings.SplitAfter(string(raw), "\n")
	changed := false
	for i, line := range lines {
		if !strings.HasPrefix(line, "enabled_modules=") {
			continue
		}
		value := strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "enabled_modules=")), `"`)
		var keep []string
		for _, mod := range strings.Split(value, ",") {
			if mod == name {
				changed = true
				continue
			}
			if mod != "" {
				keep = append(keep, mod)
			}
		}
		lines[i] = `enabled_modules="` + strings.Join(keep, ",") + "\"\n"
	}
	if !changed {
		return nil
	}
	return safefile.Write(configPath, []byte(strings.Join(lines, "")), 0o644)
}
