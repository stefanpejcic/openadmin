package handlers

import (
	"os"
	"syscall"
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

func TestHomeFilesAdminOwned(t *testing.T) {
	if os.Getuid() != 0 {
		t.Skip("needs root")
	}
	old := containerHomeBase
	defer func() { containerHomeBase = old }()
	containerHomeBase = t.TempDir()
	home := containerHomeBase + "/ana"
	os.MkdirAll(home, 0o755)
	os.Chown(home, 1005, 1005)
	uid := func(p string) uint32 {
		st, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		return st.Sys().(*syscall.Stat_t).Uid
	}
	if err := writeAdminFile(home+"/features.txt", []byte("dns\n")); err != nil || uid(home+"/features.txt") != 0 {
		t.Fatalf("features.txt: %v", err)
	}
	if err := writeHomeFile(home+"/notes.txt", []byte("x")); err != nil || uid(home+"/notes.txt") != 1005 {
		t.Fatalf("notes.txt: %v", err)
	}
	// neither a pipe nor a file without line ends holds the page up
	if err := syscall.Mkfifo(home+"/pipe", 0o644); err != nil {
		t.Fatal(err)
	}
	if got := lastLineOf(home + "/pipe"); got != nil {
		t.Fatalf("read a pipe: %q", got)
	}
	f, _ := os.Create(home + "/big")
	f.Truncate(1 << 33)
	f.Close()
	if got := lastLineOf(home + "/big"); got != nil {
		t.Fatalf("%d bytes of one line", len(got))
	}
	if err := os.WriteFile(home+"/usage", []byte("{\"a\":1}\n{\"a\":2}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := string(lastLineOf(home + "/usage")); got != `{"a":2}` {
		t.Fatalf("got %q", got)
	}
}
