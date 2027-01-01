package handlers

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"openadmin/internal/paneldb"
)

// resellerSettings are the values of a reseller that apply to every account they own, empty means the server's own
type resellerSettings struct {
	BrandName   string `json:"brand_name"`
	LogoURL     string `json:"logo_url"`
	LogoDarkURL string `json:"logo_dark_url"`
	FaviconURL  string `json:"favicon_url"`
	SupportURL  string `json:"support_url"`
	NS1         string `json:"ns1"`
	NS2         string `json:"ns2"`
	NS3         string `json:"ns3"`
	NS4         string `json:"ns4"`
	Theme       string `json:"theme"`
}

// resellerSettingKeys says which values each action can save, resellers can use these actions on themselves
var resellerSettingKeys = map[string][]string{
	"update_branding":    {"brand_name", "logo_url", "logo_dark_url", "favicon_url", "support_url"},
	"update_nameservers": {"ns1", "ns2", "ns3", "ns4"},
	"update_theme":       {"theme"},
}

// opencli's errors name its flags, people see the fields
var resellerSettingLabels = map[string]string{
	"brand_name": "brand name", "logo_url": "logo URL", "logo_dark_url": "dark mode logo URL", "favicon_url": "favicon URL", "support_url": "support link",
	"ns1": "nameserver 1", "ns2": "nameserver 2", "ns3": "nameserver 3", "ns4": "nameserver 4", "theme": "theme",
}

var resellerSettingMessages = map[string]string{
	"update_branding":    "Branding updated for ",
	"update_nameservers": "Nameservers updated for ",
	"update_theme":       "OpenPanel theme updated for the accounts of ",
}

// saveResellerSettings saves only the values that were sent, opencli checks them and writes them into the reseller's accounts
func saveResellerSettings(action, username string, sent func(key string) (string, bool), updateZones bool) (bool, string) {
	args := []string{"opencli", "admin", "update", username}
	for _, key := range resellerSettingKeys[action] {
		v, ok := sent(key)
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if strings.HasPrefix(key, "logo_") && !validResellerLogoURL(v) {
			return false, invalidLogoURLMessage
		}
		args = append(args, "--"+key+"="+v)
	}
	if len(args) == 4 {
		return false, "Missing required fields."
	}
	out, errOut, err := runOpenCLICaptured(args...)
	if err != nil {
		msg := firstLine(strings.TrimSpace(emailAnsiRe.ReplaceAllString(errOut, "")))
		if msg == "" {
			msg = firstLine(strings.TrimSpace(emailAnsiRe.ReplaceAllString(out, "")))
		}
		if msg == "" {
			msg = adminCommandError
		}
		msg = strings.TrimPrefix(msg, "Error: ")
		for key, label := range resellerSettingLabels {
			msg = strings.Replace(msg, "Invalid --"+key+",", "Invalid "+label+",", 1)
		}
		return false, msg
	}
	message := resellerSettingMessages[action] + username + "."
	for _, l := range strings.Split(out+"\n"+errOut, "\n") {
		if l = strings.TrimSpace(l); strings.HasPrefix(l, "Warning: ") {
			message += " " + l
		}
	}
	if action == "update_nameservers" && updateZones {
		if ok, out := runOpenCLI("the DNS zones were not changed.", "opencli", "domains-update_ns", "--reseller="+username); !ok {
			return false, "Nameservers were saved, but changing the DNS zones failed: " + out
		}
		message += " The DNS zones of existing domains were changed too."
	}
	return true, message
}

// syncAccountOwner gives an account its new owner's branding, nameservers and theme, the owner is only changed in MySQL here
func syncAccountOwner(username string) (bool, string) {
	return runOpenCLI("could not save the owner's settings in the account.", "opencli", "admin", "sync-account", username)
}

// clearResellerTheme moves resellers off a theme that was uninstalled and returns how many used it
func clearResellerTheme(folder string) int {
	n := 0
	files, _ := filepath.Glob(filepath.Join(paneldb.ResellerConfigDir, "*.json"))
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".json")
		if _, err := os.Stat(f); err != nil || readResellerData(name).Theme != folder {
			continue
		}
		if ok, _ := runOpenCLI(adminCommandError, "opencli", "admin", "update", name, "--theme="); ok {
			n++
		}
	}
	return n
}

// resellerSettingsForm is what the branding, nameservers and theme sections need next to ResellerData
func resellerSettingsForm(data map[string]interface{}) map[string]interface{} {
	cfg := loadOpenpanelConfigStripped(OpenpanelSettingsConfigPath)
	serverTheme, serverFolder := "Bootstrap", ""
	themes := listPanelThemes()
	for _, t := range themes {
		if t.Folder == cfg.Get("PANEL", "template", "") {
			serverTheme, serverFolder = t.Name, t.Folder
		}
	}
	var ns []string
	for _, k := range []string{"ns1", "ns2", "ns3", "ns4"} {
		if v := cfg.Get("DEFAULT", k, ""); v != "" {
			ns = append(ns, v)
		}
	}
	rd, _ := data["ResellerData"].(resellerData)
	data["Settings"] = rd.resellerSettings
	data["PanelThemes"] = themes
	data["ServerTheme"], data["ServerThemeFolder"] = serverTheme, serverFolder
	data["ThemeMissing"] = rd.Theme != "" && rd.Theme != "default" && !validPanelThemeFolder(rd.Theme)
	data["UsersPickTheme"] = cfg.Get("PANEL", "allow_user_theme", "") == "yes"
	data["ServerNameservers"] = strings.Join(ns, ", ")
	data["DNSModuleEnabled"] = hasModule(modulesEnabledList(ModulesConfigFilePath), "dns")
	return data
}

// formValue tells a field that was sent empty from one that wasn't sent
func formValue(r *http.Request) func(string) (string, bool) {
	return func(key string) (string, bool) { return r.PostFormValue(key), formHasKey(r, key) }
}
