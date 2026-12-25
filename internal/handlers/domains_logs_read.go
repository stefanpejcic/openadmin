// This file reads caddy's JSON access logs for /domains/log/{domain_name}, line by line since a log can be 100 MB and more.
package handlers

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type accessLogEntry struct {
	TS      float64 `json:"ts"`
	Level   string  `json:"level"`
	Request struct {
		ClientIP string              `json:"client_ip"`
		Method   string              `json:"method"`
		URI      string              `json:"uri"`
		Host     string              `json:"host"`
		Proto    string              `json:"proto"`
		Headers  map[string][]string `json:"headers"`
		TLS      *struct {
			Version int    `json:"version"`
			Proto   string `json:"proto"`
		} `json:"tls"`
	} `json:"request"`
	Status      int                 `json:"status"`
	Size        int64               `json:"size"`
	Duration    float64             `json:"duration"`
	RespHeaders map[string][]string `json:"resp_headers"`
}

func logHeader(h map[string][]string, name string) string {
	if v := h[name]; len(v) > 0 {
		return v[0]
	}
	for k, v := range h {
		if strings.EqualFold(k, name) && len(v) > 0 {
			return v[0]
		}
	}
	return ""
}

// accessLogFilter is the search box, the status buttons and ?ip=, Status is one digit for a class or a whole code like 429
type accessLogFilter struct {
	Search, Status, IP string
}

var accessLogStatusRe = regexp.MustCompile(`^([1-5]|[1-5][0-9]{2})$`)

func accessLogStatus(s string) string {
	if s = strings.TrimSpace(s); accessLogStatusRe.MatchString(s) {
		return s
	}
	return ""
}

func (f accessLogFilter) Any() bool { return f.Search != "" || f.Status != "" || f.IP != "" }

// Exact is a status filter for one code rather than a class
func (f accessLogFilter) Exact() bool { return len(f.Status) == 3 }

func (f accessLogFilter) matchesRequest(e *accessLogEntry, search string) bool {
	if f.IP != "" && e.Request.ClientIP != f.IP {
		return false
	}
	if search == "" {
		return true
	}
	hay := strings.Join([]string{e.Request.ClientIP, e.Request.Method, e.Request.URI, strconv.Itoa(e.Status), logHeader(e.Request.Headers, "User-Agent"), logHeader(e.Request.Headers, "Referer"), e.Request.Host}, " ")
	return strings.Contains(strings.ToLower(hay), search)
}

func (p accessLogPage) values(status string) url.Values {
	v := url.Values{}
	for k, val := range map[string]string{"day": p.Day, "view": p.View, "q": p.Search, "ip": p.IP, "status": status} {
		if val != "" {
			v.Set(k, val)
		}
	}
	return v
}

type accessLogLine struct {
	off int64
	n   int
}

// accessLogScan is one pass over a log, only where the matching lines are is kept
type accessLogScan struct {
	Total   int            // requests in the log
	Broken  int            // lines that aren't JSON
	Counts  map[string]int // per status class and "429", "" is all, before the status filter
	Period  string
	matches []accessLogLine
}

func (s accessLogScan) Matched() int { return len(s.matches) }

// newest returns n matching lines after the first skip, newest first
func (s accessLogScan) newest(skip, n int) []accessLogLine {
	var out []accessLogLine
	for i := len(s.matches) - 1 - skip; i >= 0 && len(out) < n; i-- {
		out = append(out, s.matches[i])
	}
	return out
}

// openAccessLog also unpacks the older logs logrotate compressed
func openAccessLog(path string) (io.Reader, func(), error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, err
	}
	closeFile := func() { _ = f.Close() }
	if !strings.HasSuffix(path, ".gz") {
		return f, closeFile, nil
	}
	gz, err := gzip.NewReader(f)
	if err != nil {
		closeFile()
		return nil, nil, err
	}
	return gz, closeFile, nil
}

// readAccessLogLines gets the given lines, newest first like they came in, nil for one that is gone
func readAccessLogLines(path string, lines []accessLogLine) [][]byte {
	out := make([][]byte, len(lines))
	r, done, err := openAccessLog(path)
	if err != nil {
		return out
	}
	defer done()
	var pos int64
	for i := len(lines) - 1; i >= 0; i-- {
		l := lines[i]
		if s, ok := r.(io.Seeker); ok {
			_, err = s.Seek(l.off, io.SeekStart)
		} else {
			_, err = io.CopyN(io.Discard, r, l.off-pos)
		}
		raw := make([]byte, l.n)
		if err == nil {
			_, err = io.ReadFull(r, raw)
		}
		if err != nil {
			return out
		}
		pos = l.off + int64(l.n)
		out[i] = raw
	}
	return out
}

// skipZeros passes over the hole at the start of a log that was emptied while caddy wrote to it, it can be as big as the old log
func skipZeros(r *bufio.Reader) (int64, error) {
	var skipped int64
	for {
		if _, err := r.Peek(1); err != nil {
			return skipped, err
		}
		b, _ := r.Peek(r.Buffered())
		n := len(b) - len(bytes.TrimLeft(b, "\x00"))
		_, _ = r.Discard(n)
		skipped += int64(n)
		if n < len(b) {
			return skipped, nil
		}
	}
}

func scanAccessLog(path string, f accessLogFilter) (accessLogScan, error) {
	s := accessLogScan{Counts: map[string]int{}}
	file, done, err := openAccessLog(path)
	if err != nil {
		return s, err
	}
	defer done()

	r := bufio.NewReaderSize(file, 256*1024)
	search := strings.ToLower(f.Search)
	var off int64
	var first, last float64
	for {
		skipped, err := skipZeros(r)
		off += skipped
		if err == io.EOF {
			break
		}
		if err != nil {
			return s, err
		}
		line, err := r.ReadBytes('\n')
		if err != nil && err != io.EOF {
			return s, err
		}
		at := accessLogLine{off, len(line)}
		off += int64(len(line))
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		var e accessLogEntry
		if json.Unmarshal(line, &e) != nil {
			s.Broken++
			continue
		}
		s.Total++
		if first == 0 {
			first = e.TS
		}
		last = e.TS
		if !f.matchesRequest(&e, search) {
			continue
		}
		code := strconv.Itoa(e.Status)
		s.Counts[""]++
		s.Counts[code[:1]]++
		if e.Status == 429 {
			s.Counts["429"]++
		}
		if strings.HasPrefix(code, f.Status) {
			s.matches = append(s.matches, at)
		}
	}
	if s.Total > 0 {
		at := func(ts float64) string { return time.Unix(int64(ts), 0).UTC().Format("Jan 2 15:04") }
		s.Period = at(first) + " – " + at(last) + " UTC"
	}
	return s, nil
}

// accessLogEntryRow is one table row
type accessLogEntryRow struct {
	Index                      int
	TS, Duration               float64
	Size                       int64
	Status                     int
	Day, Clock                 string
	IP, Method, Path, SizeText string
	DurationText, Tone         string
	Slow                       bool
}

// accessLogDetail is what an opened row and the raw view show
type accessLogDetail struct {
	Raw      string `json:"raw"`
	URL      string `json:"url"`
	UA       string `json:"ua"`
	Referer  string `json:"ref"`
	IP       string `json:"ip"`
	Stamp    string `json:"stamp"`
	Proto    string `json:"proto"`
	TLS      string `json:"tls"`
	Response string `json:"resp"`
	CType    string `json:"ctype"`
	Server   string `json:"server"`
	Level    string `json:"level"`
}

func requestDuration(s float64) string {
	if s < 1 {
		return strconv.Itoa(int(math.Round(s*1000))) + " ms"
	}
	return fmt.Sprintf("%.2f s", s)
}

func (e *accessLogEntry) tlsLabel() string {
	t := e.Request.TLS
	if t == nil {
		return "none"
	}
	label := map[int]string{769: "TLS 1.0", 770: "TLS 1.1", 771: "TLS 1.2", 772: "TLS 1.3"}[t.Version]
	if label == "" {
		label = "TLS"
	}
	if t.Proto != "" {
		label += " · " + t.Proto
	}
	return label
}

// readAccessLogRows reads just the lines of one page, one that changed since the scan (log emptied meanwhile) is left out
func readAccessLogRows(path, domain string, lines []accessLogLine) ([]accessLogEntryRow, []accessLogDetail) {
	rows, details := []accessLogEntryRow{}, []accessLogDetail{}
	for _, raw := range readAccessLogLines(path, lines) {
		var e accessLogEntry
		if json.Unmarshal(raw, &e) != nil {
			continue
		}
		sec, frac := math.Modf(e.TS)
		t := time.Unix(int64(sec), int64(frac*1e9)).UTC()
		path, err := url.PathUnescape(e.Request.URI)
		if err != nil {
			path = e.Request.URI
		}
		row := accessLogEntryRow{
			Index: len(rows), TS: e.TS, Duration: e.Duration, Size: e.Size, Status: e.Status, Day: t.Format("Jan 2"), Clock: t.Format("15:04:05"),
			IP: e.Request.ClientIP, Method: e.Request.Method, Path: path, SizeText: humanSize(e.Size), DurationText: requestDuration(e.Duration), Slow: e.Duration >= 5,
			Tone: strconv.Itoa(e.Status)[:1],
		}
		scheme := "http://"
		if e.Request.TLS != nil {
			scheme = "https://"
		}
		// without the slash a request for "@other.com" would turn into a link to that site
		uri := "/" + strings.TrimPrefix(e.Request.URI, "/")
		rows = append(rows, row)
		details = append(details, accessLogDetail{
			Raw: strings.TrimRight(string(raw), "\r\n"), URL: scheme + domain + uri, UA: logHeader(e.Request.Headers, "User-Agent"), Referer: logHeader(e.Request.Headers, "Referer"),
			IP: e.Request.ClientIP, Stamp: t.Format("2006-01-02 15:04:05.000") + " UTC", Proto: e.Request.Proto, TLS: e.tlsLabel(),
			Response: row.SizeText + " in " + row.DurationText, CType: logHeader(e.RespHeaders, "Content-Type"), Server: logHeader(e.RespHeaders, "Server"), Level: e.Level,
		})
	}
	return rows, details
}
