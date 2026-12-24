package cluster

import (
	"os"
	"path/filepath"
	"testing"

	"openadmin/internal/config"
)

func panelSettings(t *testing.T, body string) {
	t.Helper()
	old := config.OpenpanelConfigPath
	t.Cleanup(func() { config.OpenpanelConfigPath = old })
	config.OpenpanelConfigPath = filepath.Join(t.TempDir(), "openpanel.config")
	if err := os.WriteFile(config.OpenpanelConfigPath, []byte("[PANEL]\n"+body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAllowedDataURL(t *testing.T) {
	const tags = "https://hub.docker.com/v2/repositories/library/ruby/tags?page_size=100&ordering=last_updated"
	panelSettings(t, "country_url=https://geo.example.com/lookup/{ip}/json\neol_url=http://10.0.0.5/eol/\n")
	for url, want := range map[string]bool{
		"https://api.openpanel.com/eol/debian/13.json":         true,
		"https://ip.openpanel.com/countrycode/203.0.113.7":     true,
		"https://geo.example.com/lookup/203.0.113.7/json":      true,
		"http://10.0.0.5/eol/debian/13.json":                   true,
		tags:                                                   true,
		mcrTagsURL:                                             true,
		"http://10.0.0.5/admin":                                false,
		"http://10.0.0.5/eol/../admin":                         false,
		"http://10.0.0.50/eol/debian/13.json":                  false,
		"https://geo.example.com@evil.test/lookup/":            false,
		"https://api.openpanel.com/other/":                     false,
		"https://api.openpanel.com/eol/x?next=http://10.0.0.1": false,
		"https://hub.docker.com/v2/users/login":                false,
		"http://169.254.169.254/latest/meta-data/":             false,
		"file:///etc/shadow":                                   false,
	} {
		if got := allowedDataURL(url); got != want {
			t.Errorf("%s: got %v, want %v", url, got, want)
		}
	}
	panelSettings(t, "image_versions=no\n")
	if allowedDataURL(tags) || allowedDataURL(mcrTagsURL) {
		t.Error("the master still asks the registries for a slave after it was turned off")
	}
	lists := []string{"https://api.openpanel.com/publicsuffix/public_suffix_list.dat", "https://api.openpanel.com/cloudflare-ips/ips-v4"}
	for _, l := range lists {
		if !allowedDataURL(l) {
			t.Errorf("%s should be allowed", l)
		}
	}
	panelSettings(t, "suffix_list=off\ncloudflare_ranges=off\n")
	for _, l := range lists {
		if allowedDataURL(l) {
			t.Errorf("%s is still downloaded after it was turned off", l)
		}
	}
}

func TestSlaveKeepsItsOwnPublicIP(t *testing.T) {
	const key = "openpanel:PANEL.public_ip_url"
	for _, c := range []struct{ name, own, detected, master, want string }{
		{"a service is copied", "", "198.51.100.2", "https://ip.example.com/", "https://ip.example.com/"},
		{"the master's address becomes ours", "", "198.51.100.2", "203.0.113.1", "198.51.100.2"},
		{"an address set here stays", "198.51.100.3", "198.51.100.2", "203.0.113.1", "198.51.100.3"},
		{"unknown address changes nothing", "", "Unknown", "203.0.113.1", ""},
		{"a private one isn't saved", "", "10.0.0.4", "203.0.113.1", ""},
	} {
		panelSettings(t, "public_ip_url="+c.own+"\n")
		values := map[string]string{key: c.master}
		(&Manager{PublicIP: c.detected}).ownPublicIP(values)
		if values[key] != c.want {
			t.Errorf("%s: got %q, want %q", c.name, values[key], c.want)
		}
	}
}
