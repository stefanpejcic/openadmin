// This file counts requests per hour from caddy's access logs for the Requests column on /domains, only what was added since the last run is read.
package handlers

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"openadmin/internal/paneldb"
)

const (
	trafficHours = 24
	trafficKeep  = 49 // the daily summary is made in the morning for the whole day before
	trafficEvery = 10 * time.Minute
)

// domainTrafficFile is where OpenPanel reads it too, its container has /var/log/caddy
var domainTrafficFile = "/var/log/caddy/domain_traffic.json"

// domainTraffic is how far a domain's log was read and its requests per hour, all and 5xx
type domainTraffic struct {
	Offset int64            `json:"offset"`
	Mtime  int64            `json:"mtime"`
	Head   string           `json:"head"` // hash of the start of the log, another one means it was rotated
	HeadN  int64            `json:"head_n"`
	Hours  map[int64][2]int `json:"hours"`
}

type domainTrafficData struct {
	Domains map[string]*domainTraffic `json:"domains"`
}

func readDomainTraffic() domainTrafficData {
	var d domainTrafficData
	if b, err := os.ReadFile(domainTrafficFile); err == nil {
		_ = json.Unmarshal(b, &d)
	}
	return d
}

func logHead(f io.ReaderAt, n int64) string {
	b := make([]byte, n)
	if got, _ := f.ReadAt(b, 0); int64(got) < n {
		return ""
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// logField returns the number after key, quotes inside a logged header are escaped so a visitor can't fake one
func logField(line []byte, key string) (int64, bool) {
	for {
		i := bytes.Index(line, []byte(key))
		if i < 0 {
			return 0, false
		}
		line = line[i+len(key):]
		n := 0
		for n < len(line) && line[n] >= '0' && line[n] <= '9' {
			n++
		}
		if n > 0 {
			v, err := strconv.ParseInt(string(line[:n]), 10, 64)
			return v, err == nil
		}
	}
}

// countTraffic adds the requests in r since the given hour and returns how many bytes of whole lines it read
func countTraffic(r io.Reader, since int64, hours map[int64][2]int) (int64, error) {
	br := bufio.NewReaderSize(r, 256*1024)
	var done int64
	for {
		skipped, err := skipZeros(br)
		if err == io.EOF {
			return done, nil
		}
		if err != nil {
			return done, err
		}
		line, err := br.ReadSlice('\n')
		size := int64(len(line))
		ts, okTS := logField(line, `"ts":`)
		status, okStatus := logField(line, `,"status":`)
		for err == bufio.ErrBufferFull {
			line, err = br.ReadSlice('\n')
			size += int64(len(line))
		}
		if err == io.EOF {
			// caddy is still writing this one
			return done, nil
		}
		if err != nil {
			return done, err
		}
		done += skipped + size
		if hour := ts / 3600; okTS && okStatus && hour >= since {
			c := hours[hour]
			c[0]++
			if status >= 500 {
				c[1]++
			}
			hours[hour] = c
		}
	}
}

func countTrafficFile(path string, from, since int64, hours map[int64][2]int) int64 {
	r, done, err := openAccessLog(path)
	if err != nil {
		return from
	}
	defer done()
	if s, ok := r.(io.Seeker); ok && from > 0 {
		if _, err := s.Seek(from, io.SeekStart); err != nil {
			return from
		}
	}
	n, _ := countTraffic(r, since, hours)
	return from + n
}

// updateDomainTraffic reads what is new in one domain's log
func updateDomainTraffic(domain string, t *domainTraffic, since int64) *domainTraffic {
	path := accessLogFile(domain, "")
	if t == nil {
		t = &domainTraffic{Hours: map[int64][2]int{}}
		for _, info := range olderAccessLogs(domain) {
			if info.ModTime().Unix()/3600 >= since {
				countTrafficFile(filepath.Join(AccessLogsDir, domain, info.Name()), 0, since, t.Hours)
			}
		}
	}
	if t.Hours == nil {
		t.Hours = map[int64][2]int{}
	}
	for h := range t.Hours {
		if h < since {
			delete(t.Hours, h)
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return t
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || (info.Size() == t.Offset && info.ModTime().UnixNano() == t.Mtime) {
		return t
	}
	if t.Offset > 0 && (info.Size() < t.Offset || logHead(f, t.HeadN) != t.Head) {
		// rotated, the rest of the old log is in the previous one unless someone emptied it
		if prev, err := os.Open(path + ".1"); err == nil {
			same := logHead(prev, t.HeadN) == t.Head
			_ = prev.Close()
			if same {
				countTrafficFile(path+".1", t.Offset, since, t.Hours)
			}
		}
		t.Offset = 0
	}
	t.Offset = countTrafficFile(path, t.Offset, since, t.Hours)
	t.Mtime = info.ModTime().UnixNano()
	t.HeadN = min(512, t.Offset)
	t.Head = logHead(f, t.HeadN)
	return t
}

// CollectDomainTraffic is "openadmin domain-traffic", one run at a time
func CollectDomainTraffic() error {
	dirs, err := os.ReadDir(AccessLogsDir)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	lock, err := os.OpenFile(domainTrafficFile+".lock", os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return nil
	}

	old := readDomainTraffic()
	data := domainTrafficData{Domains: map[string]*domainTraffic{}}
	since := time.Now().Unix()/3600 - trafficKeep + 1
	for _, dir := range dirs {
		if dir.IsDir() && isDomain(dir.Name()) {
			data.Domains[dir.Name()] = updateDomainTraffic(dir.Name(), old.Domains[dir.Name()], since)
		}
	}
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	tmp := domainTrafficFile + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, domainTrafficFile)
}

// DomainTrafficLoop runs the collector in its own low priority process every 10 minutes
func DomainTrafficLoop() {
	self, err := os.Executable()
	if err != nil {
		return
	}
	for {
		name, args := lowPrio(true, self, "domain-traffic")
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			log.Printf("domain traffic: %v %s", err, strings.TrimSpace(string(out)))
		}
		time.Sleep(trafficEvery)
	}
}

var trafficCache struct {
	sync.Mutex
	mtime time.Time
	data  domainTrafficData
}

// loadDomainTraffic reads the file again only after a new run
func loadDomainTraffic() domainTrafficData {
	info, err := os.Stat(domainTrafficFile)
	if err != nil {
		return domainTrafficData{}
	}
	c := &trafficCache
	c.Lock()
	defer c.Unlock()
	if !info.ModTime().Equal(c.mtime) {
		c.data, c.mtime = readDomainTraffic(), info.ModTime()
	}
	return c.data
}

// trafficSpark is a graph with a bar per hour, bars are 4 wide in a box 96 wide
type trafficSpark struct {
	Total, Errors int
	Bars, Failed  string // svg paths
	Counts        string // "all" or "all/5xx" per hour for the tooltip, oldest first
	From          int64  // first hour as a unix time
}

// Short is the total as 950, 12.3K or 4.5M
func (s *trafficSpark) Short() string { return shortCount(s.Total) }

func shortCount(count int) string {
	switch n := float64(count); {
	case count < 10000:
		return strconv.Itoa(count)
	case n < 999.95e3:
		return strings.TrimSuffix(fmt.Sprintf("%.1f", n/1e3), ".0") + "K"
	default:
		return strings.TrimSuffix(fmt.Sprintf("%.1f", n/1e6), ".0") + "M"
	}
}

func (t *domainTraffic) spark(now time.Time) *trafficSpark {
	first := now.Unix()/3600 - trafficHours + 1
	return newTrafficSpark(t.day(first), first, 24)
}

// day is the 24 hours from first on
func (t *domainTraffic) day(first int64) [][2]int {
	out := make([][2]int, trafficHours)
	for i := range out {
		out[i] = t.Hours[first+int64(i)]
	}
	return out
}

func newTrafficSpark(hours [][2]int, first int64, height int) *trafficSpark {
	s := &trafficSpark{From: first * 3600}
	top := 1
	for _, c := range hours {
		top = max(top, c[0])
	}
	counts := make([]string, len(hours))
	var bars, failed strings.Builder
	bar := func(b *strings.Builder, i, n int) {
		h := max(1, (n*height+top/2)/top)
		fmt.Fprintf(b, "M%d %dh3v%dh-3z", i*4, height-h, h)
	}
	for i, c := range hours {
		s.Total += c[0]
		s.Errors += c[1]
		counts[i] = strconv.Itoa(c[0])
		if c[0] > 0 {
			bar(&bars, i, c[0])
		}
		if c[1] > 0 {
			counts[i] += "/" + strconv.Itoa(c[1])
			// under 1% stays in the tooltip, every busy website has a few and would look broken
			if c[1]*100 >= c[0] {
				bar(&failed, i, c[1])
			}
		}
	}
	s.Bars, s.Failed, s.Counts = bars.String(), failed.String(), strings.Join(counts, ",")
	return s
}

// busyDomain is one row of the dashboard's Busiest domains
type busyDomain struct {
	Domain, Username string
	Graph            *trafficSpark
}

func (b busyDomain) Favicon() string { return faviconURL(b.Domain) }

func busiestDomains(db *sql.DB, n int, now time.Time) []busyDomain {
	traffic := loadDomainTraffic().Domains
	if len(traffic) == 0 || db == nil {
		return nil
	}
	rows, err := paneldb.GetAllDomains(db)
	if err != nil {
		return nil
	}
	var out []busyDomain
	for _, r := range rows {
		domain, _ := r["domain_url"].(string)
		user, _ := r["username"].(string)
		if t := traffic[domain]; t != nil {
			if g := t.spark(now); g.Total > 0 {
				out = append(out, busyDomain{domain, user, g})
			}
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Graph.Total > out[j].Graph.Total })
	return out[:min(n, len(out))]
}
