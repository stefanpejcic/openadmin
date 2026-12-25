package handlers

import (
	"os"
	"testing"
)

func TestHomeFilesDontFollowPlantedLinks(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root to make links of another user")
	}
	old := containerHomeBase
	defer func() { containerHomeBase = old }()
	base := t.TempDir()
	containerHomeBase = base + "/home"
	home, etc := base+"/home/ana", base+"/etc"
	os.MkdirAll(home, 0o755)
	os.MkdirAll(etc, 0o755)
	os.Chown(home, 1005, 1005)
	os.WriteFile(etc+"/shadow", []byte("secret"), 0o600)
	left := func() string { b, _ := os.ReadFile(etc + "/shadow"); return string(b) }

	os.Symlink(etc+"/shadow", home+"/.env")
	if b, err := readHomeFile(home + "/.env"); err == nil {
		t.Fatalf("read through a link: %q", b)
	}
	if err := writeHomeFile(home+"/.env", []byte("x")); err == nil || left() != "secret" {
		t.Fatalf("wrote through a link: %v %q", err, left())
	}
	os.Remove(home + "/.env")

	// a folder on the way
	vol := home + "/docker-data/volumes/ana_webserver_data"
	os.MkdirAll(vol, 0o755)
	os.Symlink(etc, vol+"/_data")
	os.Lchown(vol+"/_data", 1005, 1005)
	if _, err := readVolumeFile(vol + "/_data/shadow"); err == nil {
		t.Fatal("read through a linked folder")
	}
	if _, saved, _ := saveWebserverFile(vol+"/_data/a.com.conf", "x", "ana", "nginx"); saved {
		t.Fatal("wrote through a linked folder")
	}
	// one the administrator made is fine
	os.Lchown(vol+"/_data", 0, 0)
	if b, err := readVolumeFile(vol + "/_data/shadow"); err != nil || string(b) != "secret" {
		t.Fatal(err)
	}

	// a new file belongs to the account, an existing one keeps its inode
	if err := writeHomeFile(home+"/.env", []byte("A=1\n")); err != nil {
		t.Fatal(err)
	}
	a, _ := os.Stat(home + "/.env")
	if err := writeHomeFile(home+"/.env", []byte("B\n")); err != nil {
		t.Fatal(err)
	}
	b, _ := os.Stat(home + "/.env")
	if got, _ := readHomeFile(home + "/.env"); string(got) != "B\n" || !os.SameFile(a, b) {
		t.Fatalf("%q", got)
	}
}
