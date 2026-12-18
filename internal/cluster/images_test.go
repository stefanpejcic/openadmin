package cluster

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestValidImageRef(t *testing.T) {
	for ref, want := range map[string]bool{
		"docker.io/openpanel/php-fpm:8.5":  true,
		"docker.io/library/mariadb:latest": true,
		"ghcr.io/owner/app":                true,
		"docker.io/x/../y:1":               false,
		"docker.io/x@sha256:abc":           false,
		"-flag":                            false,
		"docker.io/x:1 --src-creds=a:b":    false,
		"Docker.io/x":                      false,
	} {
		if got := validImageRef(ref); got != want {
			t.Errorf("%q: got %v", ref, got)
		}
	}
	if imageName("docker.io/openpanel/php-fpm:8.5") != "docker.io/openpanel/php-fpm" || imageName("localhost:5000/app") != "localhost:5000/app" {
		t.Fatal("imageName")
	}
}

func tarOf(t *testing.T, files map[string]string, extra func(*tar.Writer)) *bytes.Buffer {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for n, c := range files {
		tw.WriteHeader(&tar.Header{Name: n, Mode: 0o600, Size: int64(len(c)), Typeflag: tar.TypeReg})
		tw.Write([]byte(c))
	}
	if extra != nil {
		extra(tw)
	}
	tw.Close()
	return &b
}

func TestUntarFlat(t *testing.T) {
	dir := t.TempDir()
	if err := untarFlat(tarOf(t, map[string]string{"manifest.json": "{}", "abc": "layer"}, nil), dir); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "abc")); string(b) != "layer" {
		t.Fatalf("got %q", b)
	}
	for name, extra := range map[string]func(*tar.Writer){
		"path": func(tw *tar.Writer) { tw.WriteHeader(&tar.Header{Name: "../evil", Size: 0, Typeflag: tar.TypeReg}) },
		"symlink": func(tw *tar.Writer) {
			tw.WriteHeader(&tar.Header{Name: "l", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink})
		},
	} {
		if err := untarFlat(tarOf(t, nil, extra), t.TempDir()); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func masterWithSlave(t *testing.T) *Manager {
	t.Helper()
	Dir = t.TempDir()
	m := &Manager{Licensed: func() bool { return true }}
	if err := m.update(func(s *State) error {
		s.Role = RoleMaster
		s.Nodes = []Node{{ID: "n1", Name: "server2", Secret: "s3cret"}, {ID: "n2", Name: "server3", Secret: "other", Paused: true}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestImageEndpointsNeedTheSlaveSecret(t *testing.T) {
	m := masterWithSlave(t)
	for auth, want := range map[string]int{
		"":                  http.StatusForbidden,
		"Cluster n1:wrong":  http.StatusForbidden,
		"Cluster nx:s3cret": http.StatusForbidden,
		"Cluster n2:other":  http.StatusConflict,
		"Cluster n1:s3cret": http.StatusBadRequest, // passes auth, the ref is invalid
	} {
		r := httptest.NewRequest("GET", "/_cluster/image/info?ref=-bad", nil)
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		w := httptest.NewRecorder()
		m.handleImageInfo(w, r)
		if w.Code != want {
			t.Errorf("%q: got %d %s", auth, w.Code, w.Body)
		}
	}
}

func TestImageServedFromCachePullsOnce(t *testing.T) {
	m := masterWithSlave(t)
	ImageCacheDir = t.TempDir()
	cfg := []byte(`{"config":{}}`)
	sum := sha256.Sum256(cfg)
	digest := "sha256:" + strings.Repeat("a", 64)
	pulls := 0
	orig := imageSkopeo
	imageSkopeo = func(_ time.Duration, args ...string) ([]byte, error) {
		if args[0] != "--override-arch" || args[1] != "arm64" {
			t.Errorf("not for the slave's cpu: %v", args)
		}
		args = args[2:]
		switch {
		case args[0] == "inspect" && args[1] == "--format":
			return []byte(digest + "\n"), nil
		case args[0] == "inspect":
			return cfg, nil
		case args[0] == "copy":
			pulls++
			dest := strings.TrimPrefix(args[len(args)-1], "dir:")
			os.WriteFile(filepath.Join(dest, "manifest.json"), []byte("{}"), 0o600)
			os.WriteFile(filepath.Join(dest, "blob"), []byte("data"), 0o600)
			return nil, nil
		}
		return nil, nil
	}
	t.Cleanup(func() { imageSkopeo = orig })

	r := httptest.NewRequest("GET", "/_cluster/image/info?ref=docker.io/openpanel/php-fpm:8.5&arch=arm64", nil)
	r.Header.Set("Authorization", "Cluster n1:s3cret")
	w := httptest.NewRecorder()
	m.handleImageInfo(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), hex.EncodeToString(sum[:])) || !strings.Contains(w.Body.String(), digest) {
		t.Fatalf("info: %d %s", w.Code, w.Body)
	}

	for i := 0; i < 2; i++ {
		r = httptest.NewRequest("GET", "/_cluster/image?ref=docker.io/openpanel/php-fpm:8.5&arch=arm64&digest="+digest, nil)
		r.Header.Set("Authorization", "Cluster n1:s3cret")
		w = httptest.NewRecorder()
		m.handleImage(w, r)
		if w.Code != 200 {
			t.Fatalf("image: %d %s", w.Code, w.Body)
		}
		dir := t.TempDir()
		if err := untarFlat(w.Body, dir); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(filepath.Join(dir, "blob")); string(b) != "data" {
			t.Fatalf("blob %q", b)
		}
	}
	if pulls != 1 {
		t.Fatalf("pulled %d times", pulls)
	}
}

func TestFileURLsAllowed(t *testing.T) {
	for u, want := range map[string]bool{
		"https://github.com/stefanpejcic/opencli/releases/latest/download/opencli-arm64":                    true,
		"https://github.com/stefanpejcic/openadmin/releases/download/2.0.39/openadmin-amd64":                true,
		"https://github.com/stefanpejcic/openpanel-configuration/archive/refs/heads/main.tar.gz":            true,
		"https://raw.githubusercontent.com/stefanpejcic/OpenPanel/refs/heads/main/UPDATES/2.0.39/UPDATE.sh": true,
		"https://github.com/stefanpejcic/opencli/releases/../../evil/x":                                     false,
		"https://github.com/someoneelse/opencli/releases/x":                                                 false,
		"https://github.com/stefanpejcic/opencli/releases/x?token=1":                                        false,
		"http://169.254.169.254/latest/meta-data":                                                           false,
	} {
		if got := allowedFileURL(u); got != want {
			t.Errorf("%s: got %v", u, got)
		}
	}
}

func TestFileServedFromCacheOnce(t *testing.T) {
	m := masterWithSlave(t)
	FileCacheDir = t.TempDir()
	downloads := 0
	orig := fileDownload
	fileDownload = func(raw, dest string) error {
		downloads++
		if strings.HasSuffix(raw, "/missing/UPDATE.sh") {
			return ErrFileNotFound
		}
		return os.WriteFile(dest, []byte("binary"), 0o600)
	}
	t.Cleanup(func() { fileDownload = orig })
	get := func(u string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/_cluster/file?url="+u, nil)
		r.Header.Set("Authorization", "Cluster n1:s3cret")
		w := httptest.NewRecorder()
		m.handleFile(w, r)
		return w
	}
	for i := 0; i < 2; i++ {
		if w := get("https://github.com/stefanpejcic/opencli/releases/latest/download/opencli-amd64"); w.Code != 200 || w.Body.String() != "binary" {
			t.Fatalf("%d %q", w.Code, w.Body)
		}
	}
	if downloads != 1 {
		t.Fatalf("downloaded %d times", downloads)
	}
	if w := get("https://raw.githubusercontent.com/stefanpejcic/OpenPanel/refs/heads/main/UPDATES/missing/UPDATE.sh"); w.Code != 404 {
		t.Fatalf("missing: %d", w.Code)
	}
	if w := get("https://example.com/x"); w.Code != 400 {
		t.Fatalf("other url: %d", w.Code)
	}
}
