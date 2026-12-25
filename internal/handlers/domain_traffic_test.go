package handlers

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sqlmock "github.com/DATA-DOG/go-sqlmock"
)

func TestDomainTraffic(t *testing.T) {
	dir := withScratchAccessLogsDir(t)
	oldFile := domainTrafficFile
	domainTrafficFile = filepath.Join(t.TempDir(), "traffic.json")
	t.Cleanup(func() { domainTrafficFile = oldFile })

	// a database that is down doesn't stop the counting
	noDB, _, _ := sqlmock.New()
	d := filepath.Join(dir, "example.com")
	if err := os.MkdirAll(d, 0o755); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(d, "access.log")
	now := time.Now()
	n := 0
	line := func(age time.Duration, status int) string {
		n++
		return fmt.Sprintf(`{"level":"info","ts":%d.%06d,"request":{"uri":"/","headers":{"X":["a\",\"status\":599"]}},"size":1,"status":%d,"resp_headers":{}}`+"\n", now.Add(-age).Unix(), n, status)
	}
	write := func(path, s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	check := func(what string, total, errors int) {
		t.Helper()
		if err := CollectDomainTraffic(noDB); err != nil {
			t.Fatal(err)
		}
		s := readDomainTraffic().Domains["example.com"].spark(now)
		if s.Total != total || s.Errors != errors {
			t.Errorf("%s: got %d requests and %d errors, want %d and %d", what, s.Total, s.Errors, total, errors)
		}
	}

	write(log+".1", line(48*time.Hour, 200)+line(2*time.Hour, 200))
	first := line(time.Hour, 200) + line(0, 502)
	write(log, first+`{"level":"info","ts":1`)
	check("first run", 3, 1)
	check("nothing new", 3, 1)

	more := first + line(0, 200)
	write(log, more)
	check("one more", 4, 1)

	// rotated with one more request that wasn't counted yet, then a new log
	write(log+".1", more+line(0, 500))
	write(log, line(0, 200))
	check("rotated", 6, 2)

	// the new log can be longer than the old one was, and start with a hole
	last, _ := os.ReadFile(log)
	write(log+".1", string(last))
	write(log, strings.Repeat("\x00", 5000)+line(0, 200)+line(0, 200))
	check("rotated with zero bytes", 8, 2)

	write(log, "")
	write(log+".1", "")
	check("emptied", 8, 2)
}

func TestTrafficSpark(t *testing.T) {
	now := time.Unix(1000*3600+60, 0)
	s := (&domainTraffic{Hours: map[int64][2]int{1000: {10, 5}, 999: {1, 0}, 900: {99, 0}}}).spark(now)
	if s.Total != 11 || s.Errors != 5 || !strings.HasSuffix(s.Counts, ",0,1,10/5") || s.From != 977*3600 {
		t.Errorf("got %+v", s)
	}
	// flat until the last two hours, the last one is the top
	if !strings.HasPrefix(s.Line, "M0.0 23.0C1.4 23.0 ") || !strings.HasSuffix(s.Line, " 96.0 2.0") {
		t.Errorf("line %q", s.Line)
	}
	if !strings.HasPrefix(s.Failed, "M91.8 23.0C") || !strings.HasSuffix(s.Failed, " 96.0 12.5") {
		t.Errorf("failed %q", s.Failed)
	}

}

func TestTrafficSparkBusy(t *testing.T) {
	now := time.Unix(1000*3600, 0)
	s := (&domainTraffic{Hours: map[int64][2]int{1000: {100000, 200}, 999: {100000, 40000}}}).spark(now)
	if strings.Count(s.Failed, "M") != 1 || !strings.HasSuffix(s.Counts, "100000/200") {
		t.Errorf("0.2%% of errors should be only in the tooltip, got %q %q", s.Failed, s.Counts)
	}
	for n, want := range map[int]string{0: "0", 9999: "9999", 10000: "10K", 12345: "12.3K", 999960: "1M", 4499152: "4.5M"} {
		if got := (&trafficSpark{Total: n}).Short(); got != want {
			t.Errorf("%d: got %s, want %s", n, got, want)
		}
	}
}

func TestDomainTrafficSubfolders(t *testing.T) {
	dir := withScratchAccessLogsDir(t)
	oldFile := domainTrafficFile
	domainTrafficFile = filepath.Join(t.TempDir(), "traffic.json")
	t.Cleanup(func() { domainTrafficFile = oldFile })
	if err := os.MkdirAll(filepath.Join(dir, "example.com"), 0o755); err != nil {
		t.Fatal(err)
	}
	log := ""
	now := time.Now()
	for _, uri := range []string{"/", "/blog", "/blog/a", "/blog?p=1", "/blogger", "/blog/shop/x", "/x?u=/blog/"} {
		log += fmt.Sprintf(`{"ts":%d.5,"request":{"host":"example.com","uri":"%s","headers":{"X":["\",\"uri\":\"/blog/"]}},"size":1,"status":500}`+"\n", now.Unix(), uri)
	}
	if err := os.WriteFile(filepath.Join(dir, "example.com", "access.log"), []byte(log), 0o644); err != nil {
		t.Fatal(err)
	}
	db, m, _ := sqlmock.New()
	run := func(up bool, sites ...string) *domainTraffic {
		t.Helper()
		if up {
			rows := sqlmock.NewRows([]string{"site_name"})
			for _, s := range sites {
				rows.AddRow(s)
			}
			m.ExpectQuery("FROM sites").WillReturnRows(rows)
		}
		if err := CollectDomainTraffic(db); err != nil {
			t.Fatal(err)
		}
		return readDomainTraffic().Domains["example.com"]
	}
	hour := now.Unix() / 3600
	if got := run(true); got.Hours[hour] != [2]int{7, 7} || len(got.Paths) != 0 {
		t.Errorf("without subfolders: %+v", got)
	}
	// websites added later are counted from the log
	for _, up := range []bool{true, false} {
		got := run(up, "example.com/blog", "example.com/blog/shop", "other.com/blog")
		if got.Hours[hour] != [2]int{7, 7} || got.Paths["/blog"][hour] != [2]int{3, 3} || got.Paths["/blog/shop"][hour] != [2]int{1, 1} {
			t.Errorf("database up %v: %+v", up, got)
		}
	}
	if got := run(true, "example.com/blog"); len(got.Paths) != 1 || got.Hours[hour] != [2]int{7, 7} {
		t.Errorf("one website removed: %+v", got)
	}
}
