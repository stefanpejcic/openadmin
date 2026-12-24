// Package extdata gets public data (support dates, image versions) from outside services, through the master on a slave, and knows which ones the admin turned off
package extdata

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"openadmin/internal/cluster"
	"openadmin/internal/config"
	"openadmin/internal/iplookup"
)

const DefaultEOLURL = "https://api.openpanel.com/eol/"

// ErrNotFound: the service answered that it doesn't have it
var ErrNotFound = errors.New("not found")

// swapped in tests
var (
	fromMaster = cluster.MasterGet
	// EOLCacheDir is shared with opencli security status, both read and write the same files
	EOLCacheDir = "/var/cache/openpanel/security"
)

func init() {
	iplookup.Via = func(_ context.Context, url string, timeout time.Duration) ([]byte, bool) {
		body, err := fromMaster(url, timeout)
		return body, err == nil || errors.Is(err, cluster.ErrFileNotFound)
	}
}

// Get asks the master first when this server is a slave, then the service itself
func Get(ctx context.Context, url string, timeout time.Duration) ([]byte, error) {
	switch body, err := fromMaster(url, timeout); {
	case err == nil:
		return body, nil
	case errors.Is(err, cluster.ErrFileNotFound):
		return nil, ErrNotFound
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{Timeout: timeout}).Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode == http.StatusNotFound {
		return nil, ErrNotFound
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s answered %s", req.URL.Host, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 16<<20))
}

// Off is true when the admin turned the service off, a missing setting is on
func Off(key string) bool {
	return iplookup.Off(config.Load(config.OpenpanelConfigPath).Get("PANEL", key, ""))
}

// EOLBase is where the support dates come from, empty when it's turned off
func EOLBase() string {
	set := iplookup.Clean(config.Load(config.OpenpanelConfigPath).Get("PANEL", "eol_url", ""))
	switch {
	case iplookup.Off(set):
		return ""
	case !iplookup.ValidURL(set):
		return DefaultEOLURL
	}
	return strings.TrimSuffix(set, "/") + "/"
}

// EOL is when an OS release stops getting security updates
type EOL struct {
	EOL             string `json:"eol"`
	ExtendedSupport string `json:"extendedSupport"`
	FetchedAt       int64  `json:"fetched_at"`
}

// os-release names to the products on api.openpanel.com/eol, same list as in opencli
var eolProducts = []struct {
	re      *regexp.Regexp
	product string
}{
	{regexp.MustCompile(`^Ubuntu (\d+\.\d+)`), "ubuntu"},
	{regexp.MustCompile(`^Debian GNU/Linux (\d+)`), "debian"},
	{regexp.MustCompile(`^AlmaLinux (\d+)`), "almalinux"},
	{regexp.MustCompile(`^Rocky Linux (\d+)`), "rocky-linux"},
	{regexp.MustCompile(`^CentOS Stream (\d+)`), "centos-stream"},
	{regexp.MustCompile(`^CentOS Linux (\d+)`), "centos"},
	{regexp.MustCompile(`^Red Hat Enterprise Linux[^\d]*(\d+)`), "rhel"},
}

// OSEOL is cached a week on disk, an old answer is kept when the service is down or turned off
func OSEOL(ctx context.Context, osName string) EOL {
	product, cycle := "", ""
	for _, p := range eolProducts {
		if m := p.re.FindStringSubmatch(osName); m != nil {
			product, cycle = p.product, m[1]
			break
		}
	}
	if product == "" {
		return EOL{}
	}
	path := filepath.Join(EOLCacheDir, "eol-"+product+"-"+cycle+".json")
	var cached EOL
	if raw, err := os.ReadFile(path); err == nil && json.Unmarshal(raw, &cached) == nil && time.Since(time.Unix(cached.FetchedAt, 0)) < 7*24*time.Hour {
		return cached
	}
	base := EOLBase()
	if base == "" {
		return cached
	}
	body, err := Get(ctx, base+product+"/"+cycle+".json", 5*time.Second)
	// the dates are false when there is none
	var answer map[string]any
	if err != nil || json.Unmarshal(body, &answer) != nil {
		return cached
	}
	fresh := EOL{FetchedAt: time.Now().Unix()}
	fresh.EOL, _ = answer["eol"].(string)
	fresh.ExtendedSupport, _ = answer["extendedSupport"].(string)
	if raw, err := json.Marshal(fresh); err == nil && os.MkdirAll(EOLCacheDir, 0o755) == nil {
		_ = os.WriteFile(path, raw, 0o644)
	}
	return fresh
}
