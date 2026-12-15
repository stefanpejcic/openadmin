// Package license implements Enterprise license detection and remote
// validation (startup check, periodic recheck, backoff-aware recheck
// interval) so Enterprise-only features can be gated behind an
// actually-valid license rather than just the presence of a key-shaped
// string.
package license

import (
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	GracePeriod     = 24 * time.Hour
	RecheckInterval = 6 * time.Hour
	FailureFloor    = 24 * time.Hour
	requestTimeout  = 5 * time.Second
)

// vars so tests can use an httptest server and a scratch file
var (
	// APIURL is the remote license-check endpoint.
	APIURL = "https://api.openpanel.com/enterprise/index.php"

	// CacheFilePath is where the last successful check result is cached.
	CacheFilePath = "/tmp/.openpanel_license_cache.json"
)

// recheck interval while checks keep failing, hourly day 1, 6h day 2, 12h day 3, then daily
var backoffSchedule = []struct {
	after    time.Duration
	interval time.Duration
}{
	{24 * time.Hour, 1 * time.Hour},
	{2 * 24 * time.Hour, 6 * time.Hour},
	{3 * 24 * time.Hour, 12 * time.Hour},
}

var tagRe = regexp.MustCompile(`<([a-zA-Z0-9_]+)>([^<]+)</([a-zA-Z0-9_]+)>`)

// Type says Community or Enterprise from the key's shape, no network call
func Type(key string) string {
	if strings.HasPrefix(key, "enterprise") || strings.HasPrefix(key, "noc") || strings.HasPrefix(key, "lifetime") {
		return "Enterprise"
	}
	return "Community"
}

// Checker holds whether the Enterprise license is valid, kept fresh by StartBackgroundRecheck
type Checker struct {
	Key      string
	PublicIP string

	mu           sync.RWMutex
	valid        bool
	failureSince time.Time
	hasFailure   bool
	httpClient   *http.Client
}

// NewChecker performs the initial synchronous check.
func NewChecker(key, publicIP string) *Checker {
	c := &Checker{Key: key, PublicIP: publicIP, httpClient: &http.Client{Timeout: requestTimeout}}
	c.valid = c.checkStartup()
	return c
}

// Valid reports whether Enterprise features should currently be unlocked.
func (c *Checker) Valid() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.valid
}

// sleeps, rechecks and repeats for the life of the process, there's no stop
func (c *Checker) StartBackgroundRecheck() {
	go func() {
		for {
			time.Sleep(c.recheckInterval())
			// checkStartup locks c.mu itself, holding it here too deadlocks every later Valid() since RWMutex isn't reentrant
			valid := c.checkStartup()
			c.mu.Lock()
			c.valid = valid
			c.mu.Unlock()
		}
	}()
}

func (c *Checker) recheckInterval() time.Duration {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if !c.hasFailure {
		return RecheckInterval
	}
	elapsed := time.Since(c.failureSince)
	for _, step := range backoffSchedule {
		if elapsed < step.after {
			return step.interval
		}
	}
	return FailureFloor
}

// checkStartup checks remotely and falls back to the cached last good result within the grace period
func (c *Checker) checkStartup() bool {
	status := c.remoteCheck()

	if status == "Active" {
		writeCache()
		c.mu.Lock()
		c.hasFailure = false
		c.mu.Unlock()
		return true
	}

	c.mu.Lock()
	if !c.hasFailure {
		c.hasFailure = true
		c.failureSince = time.Now()
	}
	c.mu.Unlock()

	if age, ok := readCacheAge(); ok && age < GracePeriod {
		return true
	}
	return false
}

// remoteCheck POSTs licensekey and ip and reads status out of the <tag>value</tag> reply
func (c *Checker) remoteCheck() string {
	if c.PublicIP == "" || c.PublicIP == "Unknown" {
		return "Invalid"
	}

	form := url.Values{"licensekey": {c.Key}, "ip": {c.PublicIP}}
	req, err := http.NewRequest(http.MethodPost, APIURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "Invalid"
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("User-Agent", "OpenAdmin-License-Check/1.0")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "Invalid"
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return "Invalid"
	}

	for _, m := range tagRe.FindAllStringSubmatch(string(body), -1) {
		if m[1] == "status" && m[1] == m[3] {
			return m[2]
		}
	}
	return "Invalid"
}

type cacheFile struct {
	CheckedAt float64 `json:"checked_at"`
}

func writeCache() {
	data, err := json.Marshal(cacheFile{CheckedAt: float64(time.Now().Unix())})
	if err != nil {
		return
	}
	os.WriteFile(CacheFilePath, data, 0644)
}

// CachedValid is for commands run from a shell, the service refreshes this cache on every successful check
func CachedValid() bool {
	age, ok := readCacheAge()
	return ok && age < RecheckInterval+GracePeriod
}

func readCacheAge() (time.Duration, bool) {
	data, err := os.ReadFile(CacheFilePath)
	if err != nil {
		return 0, false
	}
	var c cacheFile
	if err := json.Unmarshal(data, &c); err != nil {
		return 0, false
	}
	checkedAt := time.Unix(int64(c.CheckedAt), 0)
	return time.Since(checkedAt), true
}

// RequireEnterprise 403s unless the Enterprise license is valid right now
func RequireEnterprise(checker *Checker, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if checker == nil || !checker.Valid() {
			http.Error(w, "This feature requires a valid Enterprise license.", http.StatusForbidden)
			return
		}
		next(w, r)
	}
}
