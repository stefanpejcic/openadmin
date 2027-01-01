package handlers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"syscall"
)

// secretOutside makes a file next to dir that nothing written through dir may reach
func secretOutside(t *testing.T) (dir, secret string) {
	t.Helper()
	base := t.TempDir()
	dir, secret = filepath.Join(base, "_data"), filepath.Join(base, "secret")
	if err := os.Mkdir(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secret, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	return dir, secret
}

func mustSymlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
}

func assertUntouched(t *testing.T, secret string) {
	t.Helper()
	if b, err := os.ReadFile(secret); err != nil || string(b) != "secret" {
		t.Fatalf("file outside the volume was touched: %q %v", b, err)
	}
}

func TestVolumeFilesStayInTheirFolder(t *testing.T) {
	orig := webserverApplyRun
	webserverApplyRun = func(string, string) (string, error) { return "reloaded", nil }
	t.Cleanup(func() { webserverApplyRun = orig })

	dir, secret := secretOutside(t)
	for name, target := range map[string]string{"abs.conf": secret, "rel.conf": "../secret"} {
		link := filepath.Join(dir, name)
		mustSymlink(t, target, link)
		if b, err := readVolumeFile(link); err == nil {
			t.Fatalf("%s was read: %q", name, b)
		}
		if _, saved, err := saveWebserverFile(link, "pwned", "ctx", "nginx"); saved || err == nil {
			t.Fatalf("%s was written, saved=%v err=%v", name, saved, err)
		}
	}
	assertUntouched(t, secret)

	// a link that stays in the folder keeps working
	if err := os.WriteFile(filepath.Join(dir, "real.conf"), []byte("a"), 0644); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(dir, "inside.conf")
	mustSymlink(t, "real.conf", inside)
	if _, _, err := saveWebserverFile(inside, "b", "ctx", "nginx"); err != nil {
		t.Fatal(err)
	}
	if b, err := readVolumeFile(inside); err != nil || string(b) != "b" {
		t.Fatalf("got %q %v", b, err)
	}
}

func TestVolumeFilesRefuseFifo(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "a.conf")
	if err := syscall.Mkfifo(fifo, 0644); err != nil {
		t.Skip(err)
	}
	if _, err := readVolumeFile(fifo); err != errNotRegularFile {
		t.Fatalf("got %v", err)
	}
}

func TestUserExportDirIgnoresSymlinks(t *testing.T) {
	orig := userExportHomeRoot
	userExportHomeRoot = t.TempDir()
	t.Cleanup(func() { userExportHomeRoot = orig })
	data := userExportDataDir("bob")
	outside := t.TempDir()
	if err := os.MkdirAll(data, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "x.tar.gz"), []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, outside, filepath.Join(data, "_backups"))
	if tars := userExportTars("bob"); len(tars) != 0 {
		t.Fatalf("listed files outside the volume: %v", tars)
	}
	if err := createUserExportDir("bob"); err == nil {
		t.Fatal("a linked _backups was accepted")
	}
}

func TestWPLoginPluginIgnoresSymlinks(t *testing.T) {
	origHome := UserHomeDir
	UserHomeDir = t.TempDir()
	t.Cleanup(func() { UserHomeDir = origHome })
	htmlData, _ := secretOutside(t)
	outside := t.TempDir()
	if err := os.MkdirAll(filepath.Join(htmlData, "b.com", "wp-content"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := writeWPLoginPlugin("bob", htmlData, "/b.com"); err != nil {
		t.Fatal(err)
	}
	plugins := filepath.Join(htmlData, "b.com", "wp-content", "mu-plugins")
	if _, err := os.Stat(filepath.Join(plugins, "openpanel-login.php")); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(plugins); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, outside, plugins)
	if err := writeWPLoginPlugin("bob", htmlData, "/b.com"); err == nil {
		t.Fatal("plugin was written through a link")
	}
	if left, _ := os.ReadDir(outside); len(left) != 0 {
		t.Fatalf("files outside the volume: %v", left)
	}
}

func TestCustomSSLFilesIgnoreSymlinks(t *testing.T) {
	origHome, origOwner := sslCustomDataHomeRoot, domainWhoOwnsContextRun
	sslCustomDataHomeRoot = t.TempDir()
	domainWhoOwnsContextRun = func(string) (string, error) { return "bob bob", nil }
	t.Cleanup(func() { sslCustomDataHomeRoot, domainWhoOwnsContextRun = origHome, origOwner })
	data := filepath.Join(sslCustomDataHomeRoot, "bob", "docker-data/volumes/bob_html_data/_data")
	if err := os.MkdirAll(data, 0755); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(sslCustomDataHomeRoot, "secret")
	if err := os.WriteFile(secret, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	mustSymlink(t, secret, filepath.Join(data, "example.com_tmp.crt"))
	if _, _, _, err := installCustomSSL(nil, "example.com", "cert", "key"); err == nil {
		t.Fatal("cert was written through a link")
	}
	assertUntouched(t, secret)
}

func TestSafeNextPath(t *testing.T) {
	for in, want := range map[string]string{
		"/users/bob?tab=dns": "/users/bob?tab=dns", "": "", "dashboard": "",
		"//example.com": "", "/\\example.com": "", "/\t/example.com": "", "https://example.com": "",
	} {
		if got := safeNextPath(in); got != want {
			t.Errorf("%q gave %q", in, got)
		}
	}
	if strings.Contains(safeNextPath("/a\\b"), "\\") {
		t.Error("backslash kept")
	}
}
