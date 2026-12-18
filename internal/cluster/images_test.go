package cluster

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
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

// fakeSkopeo answers like skopeo: digest and config from the registry, copies into dir: that write a manifest
// with the given image id; local says which source stores have the image
func fakeSkopeo(t *testing.T, digest string, cfg []byte, local map[string]bool, copies *[]string) {
	t.Helper()
	orig := imageSkopeo
	imageSkopeo = func(_ time.Duration, args ...string) ([]byte, error) {
		if args[0] == "--override-arch" {
			if args[1] != "arm64" && args[1] != runtime.GOARCH {
				t.Errorf("unexpected cpu: %v", args)
			}
			args = args[2:]
		}
		switch {
		case args[0] == "inspect" && args[1] == "--format":
			return []byte(digest + "\n"), nil
		case args[0] == "inspect":
			return cfg, nil
		case args[0] == "copy":
			src := args[len(args)-2]
			*copies = append(*copies, src)
			if strings.HasPrefix(src, "containers-storage:") && !local[src] {
				return []byte("image not known"), errors.New("exit 1")
			}
			sum := sha256.Sum256(cfg)
			dest := strings.TrimPrefix(args[len(args)-1], "dir:")
			os.WriteFile(filepath.Join(dest, "manifest.json"), []byte(`{"config":{"digest":"sha256:`+hex.EncodeToString(sum[:])+`"}}`), 0o600)
			os.WriteFile(filepath.Join(dest, "blob"), []byte("data"), 0o600)
			return nil, nil
		}
		return nil, nil
	}
	t.Cleanup(func() { imageSkopeo = orig })
}

func getImage(t *testing.T, m *Manager, query string) (*httptest.ResponseRecorder, string) {
	t.Helper()
	r := httptest.NewRequest("GET", "/_cluster/image?"+query, nil)
	r.Header.Set("Authorization", "Cluster n1:s3cret")
	w := httptest.NewRecorder()
	m.handleImage(w, r)
	if w.Code != 200 {
		return w, ""
	}
	dir := t.TempDir()
	if err := untarFlat(w.Body, dir); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "blob"))
	return w, string(b)
}

func TestImageFromRegistryLeavesNothingBehind(t *testing.T) {
	m := masterWithSlave(t)
	ImageWorkDir = filepath.Join(t.TempDir(), "work")
	oldImageCacheDir = filepath.Join(t.TempDir(), "old")
	os.MkdirAll(filepath.Join(oldImageCacheDir, "x"), 0o700)
	imageCleanup = sync.Once{}
	cfg := []byte(`{"config":{}}`)
	sum := sha256.Sum256(cfg)
	digest := "sha256:" + strings.Repeat("a", 64)
	var copies []string
	fakeSkopeo(t, digest, cfg, nil, &copies)

	r := httptest.NewRequest("GET", "/_cluster/image/info?ref=docker.io/openpanel/php-fpm:8.5&arch=arm64", nil)
	r.Header.Set("Authorization", "Cluster n1:s3cret")
	w := httptest.NewRecorder()
	m.handleImageInfo(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), hex.EncodeToString(sum[:])) || !strings.Contains(w.Body.String(), digest) {
		t.Fatalf("info: %d %s", w.Code, w.Body)
	}

	// another cpu than the master's: always the registry, the master's images are for its own cpu
	arch := "arm64"
	if runtime.GOARCH == "arm64" {
		arch = "amd64"
	}
	q := "ref=docker.io/openpanel/php-fpm:8.5&arch=" + arch + "&digest=" + digest + "&id=" + hex.EncodeToString(sum[:])
	w, blob := getImage(t, m, q)
	if w.Code != 200 || blob != "data" || w.Header().Get("X-Image-Source") != "registry" {
		t.Fatalf("image: %d %q %s", w.Code, blob, w.Header())
	}
	if len(copies) != 1 || !strings.HasPrefix(copies[0], "docker://docker.io/openpanel/php-fpm@sha256:") {
		t.Fatalf("copies %v", copies)
	}
	if entries, _ := os.ReadDir(ImageWorkDir); len(entries) != 0 {
		t.Fatalf("left behind: %v", entries)
	}
	if _, err := os.Stat(oldImageCacheDir); err == nil {
		t.Fatal("old cache dir kept")
	}
}

func TestImageFromTheMastersOwnStore(t *testing.T) {
	m := masterWithSlave(t)
	ImageWorkDir = filepath.Join(t.TempDir(), "work")
	cfg := []byte(`{"config":{"Env":["A=1"]}}`)
	sum := sha256.Sum256(cfg)
	id := hex.EncodeToString(sum[:])
	digest := "sha256:" + strings.Repeat("b", 64)
	var copies []string
	// only root's store has it, the shared one is tried first
	fakeSkopeo(t, digest, cfg, map[string]bool{"containers-storage:" + id: true}, &copies)
	w, blob := getImage(t, m, "ref=docker.io/library/mariadb:11.4&arch="+runtime.GOARCH+"&digest="+digest+"&id="+id)
	if w.Code != 200 || blob != "data" || w.Header().Get("X-Image-Source") != "master" {
		t.Fatalf("image: %d %q %s", w.Code, blob, w.Header())
	}
	for _, c := range copies {
		if strings.HasPrefix(c, "docker://") {
			t.Fatalf("went to the registry: %v", copies)
		}
	}

	// a different image id locally (the master hasn't updated yet): the registry
	copies = nil
	w, _ = getImage(t, m, "ref=docker.io/library/mariadb:11.4&arch="+runtime.GOARCH+"&digest="+digest+"&id="+strings.Repeat("c", 64))
	if w.Code != 200 || w.Header().Get("X-Image-Source") != "registry" {
		t.Fatalf("stale local: %d %s", w.Code, w.Header())
	}
}

func TestImageNotSentWhenTheDiskIsFull(t *testing.T) {
	m := masterWithSlave(t)
	ImageWorkDir = filepath.Join(t.TempDir(), "work")
	orig := imageFree
	imageFree = func(string) bool { return false }
	t.Cleanup(func() { imageFree = orig })
	w, _ := getImage(t, m, "ref=docker.io/library/mariadb:11.4&arch=amd64&digest=sha256:"+strings.Repeat("d", 64))
	if w.Code != 507 {
		t.Fatalf("got %d", w.Code)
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
