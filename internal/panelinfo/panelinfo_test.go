package panelinfo

import (
	"os"
	"path/filepath"
	"testing"

	"openadmin/internal/bootstrap"
)

func write(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0644); err != nil {
		t.Fatal(err)
	}
}

func hostnameBlock(domain string) string {
	return "# START HOSTNAME DOMAIN #\n" + domain + " {\n    reverse_proxy localhost:2087\n}\n# END HOSTNAME DOMAIN #\n"
}

func TestURLFollowsChanges(t *testing.T) {
	dir := t.TempDir()
	origCaddy, origEnv, origNoPort, origDirs := CaddyfilePath, EnvPath, NoPortPath, bootstrap.CaddyCertDirs
	t.Cleanup(func() {
		CaddyfilePath, EnvPath, NoPortPath, bootstrap.CaddyCertDirs = origCaddy, origEnv, origNoPort, origDirs
	})
	CaddyfilePath = filepath.Join(dir, "Caddyfile")
	EnvPath = filepath.Join(dir, ".env")
	NoPortPath = filepath.Join(dir, "no_port")
	certs := filepath.Join(dir, "custom")
	bootstrap.CaddyCertDirs = []string{certs}
	for _, d := range []string{"example.com", "panel.example.com", "users.example.com"} {
		write(t, filepath.Join(certs, d, "fullchain.pem"), "x")
		write(t, filepath.Join(certs, d, "key.pem"), "x")
	}

	check := func(want string) {
		t.Helper()
		if got := URL("203.0.113.5"); got != want {
			t.Errorf("got %s, want %s", got, want)
		}
	}

	check("http://203.0.113.5:2083")
	write(t, CaddyfilePath, hostnameBlock("example.net"))
	check("http://203.0.113.5:2083")
	write(t, CaddyfilePath, hostnameBlock("example.com"))
	check("https://example.com:2083")
	write(t, CaddyfilePath, hostnameBlock("panel.example.com"))
	check("https://panel.example.com:2083")
	write(t, EnvPath, "VERSION=\"2.1.1\"\nPORT=\"2090\"\n")
	check("https://panel.example.com:2090")
	write(t, CaddyfilePath, hostnameBlock("panel.example.com")+"\n# START USERPANEL DOMAIN #\nusers.example.com {\n}\n# END USERPANEL DOMAIN #\n")
	check("https://users.example.com:2090")
	write(t, CaddyfilePath, hostnameBlock("nocert.example.com"))
	check("http://203.0.113.5:2090")
	write(t, NoPortPath, "")
	check("http://203.0.113.5:443")
}
