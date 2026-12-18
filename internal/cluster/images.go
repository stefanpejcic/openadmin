package cluster

// Container images from the master: a slave asks the master instead of Docker Hub, the master pulls
// each image once into its cache and serves it to every slave that needs it. Fewer registry pulls
// and rate limits, and slaves without internet access still get their updates. opencli docker-update
// on a slave runs "openadmin cluster-image info|pull" and falls back to the registry when this fails.

import (
	"archive/tar"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

// ImageCacheDir holds the images the master pulled for its slaves, one skopeo dir: per image digest
var ImageCacheDir = "/var/cache/openadmin/images"

// how long an image nobody asked for stays in the cache
var imageCacheTTL = 48 * time.Hour

var (
	imageRefRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9._-]+)?$`)
	imageDigestRe = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	// a master and its slaves can be on different cpus, the image is picked for the slave's
	imageArches = map[string]bool{"amd64": true, "arm64": true}
)

// imageSkopeo runs skopeo with a deadline, swapped in tests
var imageSkopeo = func(timeout time.Duration, args ...string) ([]byte, error) {
	cmd := exec.Command("skopeo", args...)
	done := make(chan struct{})
	var out []byte
	var err error
	go func() {
		out, err = cmd.CombinedOutput()
		close(done)
	}()
	select {
	case <-done:
		return out, err
	case <-time.After(timeout):
		if cmd.Process != nil {
			cmd.Process.Kill()
		}
		<-done
		return out, fmt.Errorf("skopeo timed out after %s", timeout)
	}
}

// ImageInfo is what the master knows about an image in the registry: the digest docker-update compares
// and the image id, which stays the same however the image is copied
type ImageInfo struct {
	Digest string `json:"digest"`
	ID     string `json:"id"`
}

var (
	imageLocksMu sync.Mutex
	imageLocks   = map[string]*sync.Mutex{}
)

// imageLock makes slaves asking for the same image at once wait for one pull
func imageLock(key string) *sync.Mutex {
	imageLocksMu.Lock()
	defer imageLocksMu.Unlock()
	l, ok := imageLocks[key]
	if !ok {
		l = &sync.Mutex{}
		imageLocks[key] = l
	}
	return l
}

// imageName is the ref without its tag, for name@digest
func imageName(ref string) string {
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		return ref[:i]
	}
	return ref
}

func validImageRef(ref string) bool {
	return len(ref) < 256 && imageRefRe.MatchString(ref) && !strings.Contains(ref, "..")
}

// registryImageInfo asks the registry for the slave's cpu, the master has the internet access its slaves may not have
func registryImageInfo(ref, arch string) (ImageInfo, error) {
	out, err := imageSkopeo(2*time.Minute, "--override-arch", arch, "inspect", "--format", "{{.Digest}}", "docker://"+ref)
	digest := strings.TrimSpace(string(out))
	if err != nil || !imageDigestRe.MatchString(digest) {
		return ImageInfo{}, fmt.Errorf("could not reach the registry for %s: %s", ref, lastLine(string(out)))
	}
	cfg, err := imageSkopeo(2*time.Minute, "--override-arch", arch, "inspect", "--config", "--raw", "docker://"+imageName(ref)+"@"+digest)
	if err != nil || len(cfg) == 0 {
		return ImageInfo{}, fmt.Errorf("could not read the config of %s: %s", ref, lastLine(string(cfg)))
	}
	sum := sha256.Sum256(cfg)
	return ImageInfo{Digest: digest, ID: hex.EncodeToString(sum[:])}, nil
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return lines[len(lines)-1]
}

// cachedImage is the cache dir with the image, pulled from the registry the first time
func cachedImage(ref, digest, arch string) (string, error) {
	sum := sha256.Sum256([]byte(imageName(ref) + "@" + digest + "/" + arch))
	key := hex.EncodeToString(sum[:16])
	dir := filepath.Join(ImageCacheDir, key)
	l := imageLock(key)
	l.Lock()
	defer l.Unlock()
	if _, err := os.Stat(filepath.Join(dir, "manifest.json")); err == nil {
		now := time.Now()
		os.Chtimes(dir, now, now)
		return dir, nil
	}
	if err := os.MkdirAll(ImageCacheDir, 0o700); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(ImageCacheDir, ".pull-")
	if err != nil {
		return "", err
	}
	out, err := imageSkopeo(time.Hour, "--override-arch", arch, "copy", "-q", "docker://"+imageName(ref)+"@"+digest, "dir:"+tmp)
	if err != nil {
		os.RemoveAll(tmp)
		return "", fmt.Errorf("pulling %s failed: %s", ref, lastLine(string(out)))
	}
	os.RemoveAll(dir)
	if err := os.Rename(tmp, dir); err != nil {
		os.RemoveAll(tmp)
		return "", err
	}
	go pruneImageCache()
	return dir, nil
}

// pruneImageCache removes images nobody asked for in imageCacheTTL, and pulls that were cut off
func pruneImageCache() {
	entries, _ := os.ReadDir(ImageCacheDir)
	for _, e := range entries {
		info, err := e.Info()
		if err != nil || time.Since(info.ModTime()) < imageCacheTTL {
			continue
		}
		p := filepath.Join(ImageCacheDir, e.Name())
		l := imageLock(e.Name())
		if l.TryLock() {
			os.RemoveAll(p)
			l.Unlock()
		}
	}
}

// slaveFromRequest checks the slave's id and join secret, the same as the snapshot a slave syncs from
func (m *Manager) slaveFromRequest(w http.ResponseWriter, r *http.Request) (Node, bool) {
	if !m.IsMaster() {
		http.Error(w, "not a master", http.StatusForbidden)
		return Node{}, false
	}
	id, secret, ok := strings.Cut(strings.TrimPrefix(r.Header.Get("Authorization"), "Cluster "), ":")
	n, known := m.nodeByID(id)
	if !ok || !known || subtle.ConstantTimeCompare([]byte(n.Secret), []byte(secret)) != 1 {
		http.Error(w, "unknown server", http.StatusForbidden)
		return Node{}, false
	}
	if n.Paused {
		http.Error(w, "this server is paused on the master", http.StatusConflict)
		return Node{}, false
	}
	return n, true
}

// handleImageInfo: GET /_cluster/image/info?ref=<image>
func (m *Manager) handleImageInfo(w http.ResponseWriter, r *http.Request) {
	if _, ok := m.slaveFromRequest(w, r); !ok {
		return
	}
	ref, arch := r.URL.Query().Get("ref"), r.URL.Query().Get("arch")
	if !validImageRef(ref) || !imageArches[arch] {
		http.Error(w, "invalid image", http.StatusBadRequest)
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(5 * time.Minute))
	info, err := registryImageInfo(ref, arch)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(info)
}

// handleImage: GET /_cluster/image?ref=<image>&digest=<digest>, the image as a tar of its skopeo dir:
func (m *Manager) handleImage(w http.ResponseWriter, r *http.Request) {
	n, ok := m.slaveFromRequest(w, r)
	if !ok {
		return
	}
	ref, digest, arch := r.URL.Query().Get("ref"), r.URL.Query().Get("digest"), r.URL.Query().Get("arch")
	if !validImageRef(ref) || !imageDigestRe.MatchString(digest) || !imageArches[arch] {
		http.Error(w, "invalid image", http.StatusBadRequest)
		return
	}
	// a first pull and a slow link both take longer than the server's write timeout
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(2 * time.Hour))
	dir, err := cachedImage(ref, digest, arch)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		http.Error(w, "image cache unreadable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/x-tar")
	tw := tar.NewWriter(w)
	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}
		if err := tarFile(tw, filepath.Join(dir, e.Name()), e.Name()); err != nil {
			fmt.Fprintf(os.Stderr, "cluster: sending %s to %s stopped: %v\n", ref, n.Name, err)
			return
		}
	}
	tw.Close()
}

func tarFile(tw *tar.Writer, path, name string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: st.Size(), ModTime: st.ModTime(), Typeflag: tar.TypeReg}); err != nil {
		return err
	}
	_, err = io.Copy(tw, f)
	return err
}

// ErrNotSlave: this server takes its images from the registry itself
var ErrNotSlave = errors.New("this server is not a cluster slave")

// slaveGet sends an authenticated GET to the master
func (m *Manager) slaveGet(path string, timeout time.Duration) (*http.Response, error) {
	st := m.State()
	if st.Role != RoleSlave || st.MasterURL == "" {
		return nil, ErrNotSlave
	}
	req, err := http.NewRequest(http.MethodGet, st.MasterURL+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Cluster "+st.NodeID+":"+st.NodeSecret)
	n := m.masterNode(st)
	c := &http.Client{Transport: pinnedTransport(n.SPKI, trustName(n)), Timeout: timeout}
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("could not reach the master: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		return nil, fmt.Errorf("master answered: %s", strings.TrimSpace(string(b)))
	}
	return resp, nil
}

// MasterImageInfo is the master's answer for one image, run on a slave
func MasterImageInfo(ref string) (ImageInfo, error) {
	if !validImageRef(ref) {
		return ImageInfo{}, errors.New("invalid image")
	}
	resp, err := cliManager().slaveGet("/_cluster/image/info?ref="+url.QueryEscape(ref)+"&arch="+runtime.GOARCH, 5*time.Minute)
	if err != nil {
		return ImageInfo{}, err
	}
	defer resp.Body.Close()
	var info ImageInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&info); err != nil || !imageDigestRe.MatchString(info.Digest) {
		return ImageInfo{}, errors.New("master sent an unreadable answer")
	}
	return info, nil
}

// PullFromMaster copies the image from the master into dest, a skopeo destination such as containers-storage:<image>, run on a slave
func PullFromMaster(ref, dest string) error {
	info, err := MasterImageInfo(ref)
	if err != nil {
		return err
	}
	resp, err := cliManager().slaveGet("/_cluster/image?ref="+url.QueryEscape(ref)+"&digest="+url.QueryEscape(info.Digest)+"&arch="+runtime.GOARCH, 2*time.Hour)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	tmp, err := os.MkdirTemp("/var/tmp", "openadmin-image-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := untarFlat(resp.Body, tmp); err != nil {
		return fmt.Errorf("receiving %s from the master: %w", ref, err)
	}
	if _, err := os.Stat(filepath.Join(tmp, "manifest.json")); err != nil {
		return fmt.Errorf("the master sent %s incomplete", ref)
	}
	out, err := imageSkopeo(time.Hour, "copy", "-q", "dir:"+tmp, dest)
	if err != nil {
		return fmt.Errorf("storing %s failed: %s", ref, lastLine(string(out)))
	}
	return nil
}

// untarFlat unpacks plain files into dir, anything with a path or of another type is refused
func untarFlat(r io.Reader, dir string) error {
	tr := tar.NewReader(r)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if h.Typeflag != tar.TypeReg || h.Name == "" || strings.ContainsAny(h.Name, `/\`) || h.Name == "." || h.Name == ".." {
			return fmt.Errorf("unexpected entry %q", h.Name)
		}
		f, err := os.OpenFile(filepath.Join(dir, h.Name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_, err = io.Copy(f, tr)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
	}
}
