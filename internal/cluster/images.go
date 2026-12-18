package cluster

// Container images from the master: a slave asks the master instead of Docker Hub. The master sends
// the image from its own podman storage when it has the same one (same image id, same cpu), otherwise
// it pulls it from the registry while sending; nothing is kept once the transfer is done, slaves asking
// for the same image at once share one pull. Fewer registry pulls and rate limits, and slaves without
// internet access still get their updates. opencli docker-update on a slave runs
// "openadmin cluster-image info|pull" and falls back to the registry when this fails.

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
	"syscall"
	"time"
)

// ImageWorkDir holds an image only while it is being sent to slaves
var ImageWorkDir = "/var/tmp/openadmin-images"

// where the cache of the first version was, removed on the first transfer
var oldImageCacheDir = "/var/cache/openadmin/images"

// the stores the master's own images are in: the shared one of user services, then root's
var imageStores = []string{
	"containers-storage:[overlay@/var/lib/containers/shared-storage+/run/containers/shared-storage]",
	"containers-storage:",
}

// no transfer when less than this is free where it would be written, the slave goes to the registry
var (
	imageMinFreeBytes   uint64 = 5 << 30
	imageMinFreePercent uint64 = 10
)

var (
	imageRefRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9._/-]*(:[A-Za-z0-9._-]+)?$`)
	imageDigestRe = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)
	// a master and its slaves can be on different cpus, the image is picked for the slave's
	imageArches = map[string]bool{"amd64": true, "arm64": true}
	imageIDRe   = regexp.MustCompile(`^[a-f0-9]{64}$`)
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

// imageLock serializes downloads of one file for the file transfers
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

// one image being prepared or sent, shared by the slaves asking for it at the same time
type imagePrep struct {
	dir    string
	source string
	err    error
	done   chan struct{}
	refs   int
}

var (
	imagePrepsMu sync.Mutex
	imagePreps   = map[string]*imagePrep{}
	imageCleanup sync.Once
)

var errImageNoSpace = errors.New("not enough free disk space on the master")

// imageFree is false when the disk under dir is too full for a transfer
var imageFree = func(dir string) bool {
	var st syscall.Statfs_t
	if syscall.Statfs(dir, &st) != nil {
		return false
	}
	free, total := st.Bavail*uint64(st.Bsize), st.Blocks*uint64(st.Bsize)
	return free >= imageMinFreeBytes && total > 0 && free*100/total >= imageMinFreePercent
}

// preparedImage is a dir: copy of the image for the slave and a release to call once it was sent;
// source says where it came from
func preparedImage(ref, digest, arch, id string) (dir, source string, release func(), err error) {
	imageCleanup.Do(func() {
		os.RemoveAll(oldImageCacheDir)
		// transfers cut off by a restart
		os.RemoveAll(ImageWorkDir)
	})
	key := imageName(ref) + "@" + digest + "/" + arch
	imagePrepsMu.Lock()
	p, ok := imagePreps[key]
	if !ok {
		p = &imagePrep{done: make(chan struct{})}
		imagePreps[key] = p
	}
	p.refs++
	imagePrepsMu.Unlock()
	release = func() {
		imagePrepsMu.Lock()
		defer imagePrepsMu.Unlock()
		if p.refs--; p.refs == 0 {
			if imagePreps[key] == p {
				delete(imagePreps, key)
			}
			if p.dir != "" {
				os.RemoveAll(p.dir)
			}
		}
	}
	if !ok {
		p.dir, p.source, p.err = prepareImage(ref, digest, arch, id)
		close(p.done)
	} else {
		<-p.done
	}
	if p.err != nil {
		release()
		return "", "", nil, p.err
	}
	return p.dir, p.source, release, nil
}

func prepareImage(ref, digest, arch, id string) (string, string, error) {
	if err := os.MkdirAll(ImageWorkDir, 0o700); err != nil {
		return "", "", err
	}
	if !imageFree(ImageWorkDir) {
		return "", "", errImageNoSpace
	}
	// the master's own copy: only for its own cpu, and only when it is exactly the image the registry has now
	if arch == runtime.GOARCH && len(id) == 64 {
		for _, store := range imageStores {
			tmp, err := os.MkdirTemp(ImageWorkDir, "img-")
			if err != nil {
				return "", "", err
			}
			if _, err := imageSkopeo(time.Hour, "copy", "-q", "--dest-compress", store+id, "dir:"+tmp); err == nil && dirImageID(tmp) == id {
				return tmp, "master", nil
			}
			os.RemoveAll(tmp)
		}
	}
	tmp, err := os.MkdirTemp(ImageWorkDir, "img-")
	if err != nil {
		return "", "", err
	}
	out, err := imageSkopeo(time.Hour, "--override-arch", arch, "copy", "-q", "docker://"+imageName(ref)+"@"+digest, "dir:"+tmp)
	if err != nil {
		os.RemoveAll(tmp)
		return "", "", fmt.Errorf("pulling %s failed: %s", ref, lastLine(string(out)))
	}
	return tmp, "registry", nil
}

// dirImageID is the image id (the config digest) of a skopeo dir: copy
func dirImageID(dir string) string {
	b, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		return ""
	}
	var m struct {
		Config struct {
			Digest string `json:"digest"`
		} `json:"config"`
	}
	if json.Unmarshal(b, &m) != nil {
		return ""
	}
	return strings.TrimPrefix(m.Config.Digest, "sha256:")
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
	q := r.URL.Query()
	ref, digest, arch, id := q.Get("ref"), q.Get("digest"), q.Get("arch"), q.Get("id")
	if !validImageRef(ref) || !imageDigestRe.MatchString(digest) || !imageArches[arch] || (id != "" && !imageIDRe.MatchString(id)) {
		http.Error(w, "invalid image", http.StatusBadRequest)
		return
	}
	// a pull and a slow link both take longer than the server's write timeout
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(2 * time.Hour))
	dir, source, release, err := preparedImage(ref, digest, arch, id)
	if errors.Is(err, errImageNoSpace) {
		http.Error(w, err.Error(), http.StatusInsufficientStorage)
		return
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer release()
	w.Header().Set("X-Image-Source", source)
	entries, err := os.ReadDir(dir)
	if err != nil {
		http.Error(w, "image unreadable", http.StatusInternalServerError)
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
	resp, err := cliManager().slaveGet("/_cluster/image?ref="+url.QueryEscape(ref)+"&digest="+url.QueryEscape(info.Digest)+"&arch="+runtime.GOARCH+"&id="+info.ID, 2*time.Hour)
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
	if src := resp.Header.Get("X-Image-Source"); src != "" {
		fmt.Fprintln(os.Stderr, "sent from the master's "+map[string]string{"master": "own images", "registry": "registry pull"}[src])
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
