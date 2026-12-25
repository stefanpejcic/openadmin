package handlers

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	sqlmock "github.com/DATA-DOG/go-sqlmock"

	"openadmin/internal/admindb"
	"openadmin/internal/auth"
)

func withScratchAccessLogsDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	orig := AccessLogsDir
	AccessLogsDir = dir
	t.Cleanup(func() { AccessLogsDir = orig })
	return dir
}

func newAccessLogsTestServer(t *testing.T, h *AccessLogs) (*httptest.Server, *http.Client) {
	t.Helper()
	dir := t.TempDir()
	origPath := admindb.Path
	admindb.Path = filepath.Join(dir, "users.db")
	t.Cleanup(func() { admindb.Path = origPath })

	db, err := admindb.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })

	hash, _ := auth.GeneratePasswordHash("pw")
	db.CreateUser("caller", hash, "admin")
	caller, err := db.UserByUsername("caller")
	if err != nil {
		t.Fatal(err)
	}

	sessions := auth.NewManager("test-secret", false)
	h.Sessions = sessions

	mux := http.NewServeMux()
	mux.HandleFunc("GET /domains/log", h.ServeAccessLog)
	mux.HandleFunc("GET /domains/log/", h.ServeAccessLog)
	mux.HandleFunc("GET /domains/log/{domain_name}", h.ServeAccessLog)
	mux.HandleFunc("GET /domains/log/{domain_name}/raw", h.ServeRaw)
	// stand-in for where the invalid domain flash redirects, not the real domains page
	mux.HandleFunc("GET /domains", func(w http.ResponseWriter, r *http.Request) {
		for _, f := range auth.PopFlashes(w, r, sessions) {
			w.Write([]byte(f.Message))
		}
	})
	mux.HandleFunc("/login-as", func(w http.ResponseWriter, r *http.Request) {
		auth.LoginUser(w, r, sessions, caller, "203.0.113.1")
	})

	handler := auth.WithUserLoader(sessions, db)(mux)
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Jar: jar}
	if _, err := client.Get(srv.URL + "/login-as"); err != nil {
		t.Fatal(err)
	}
	return srv, client
}

func TestAccessLogsListsDomainsWhenNoneGiven(t *testing.T) {
	withScratchAccessLogsDir(t)
	mysqlDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer mysqlDB.Close()
	mock.ExpectQuery(`SELECT`).WillReturnRows(sqlmock.NewRows(
		[]string{"domain_id", "docroot", "domain_url", "php_version", "username"}).
		AddRow(1, "/var/www/html", "example.com", "8.2", "alice"))

	h := &AccessLogs{MySQL: mysqlDB}
	srv, client := newAccessLogsTestServer(t, h)

	resp, err := client.Get(srv.URL + "/domains/log")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, truncate(string(body)))
	}
	got := string(body)
	for _, want := range []string{"Access logs", "example.com", "</html>"} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected page to contain %q, got %s", want, truncate(got))
		}
	}
}

func TestAccessLogsInvalidDomainRedirects(t *testing.T) {
	withScratchAccessLogsDir(t)
	mysqlDB, _, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer mysqlDB.Close()

	h := &AccessLogs{MySQL: mysqlDB}
	srv, client := newAccessLogsTestServer(t, h)

	resp, err := client.Get(srv.URL + "/domains/log/not-a-domain")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.Request.URL.Path != "/domains" {
		t.Fatalf("expected redirect to /domains, ended at %q", resp.Request.URL.Path)
	}
	if !strings.Contains(string(body), "Invalid domain name format.") {
		t.Fatalf("expected invalid-domain flash, got %s", truncate(string(body)))
	}
}

func TestAccessLogsMissingFileRedirectsWithFlash(t *testing.T) {
	withScratchAccessLogsDir(t)
	mysqlDB, _, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer mysqlDB.Close()

	h := &AccessLogs{MySQL: mysqlDB}
	srv, client := newAccessLogsTestServer(t, h)

	resp, err := client.Get(srv.URL + "/domains/log/example.com")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.Request.URL.Path != "/domains/log" {
		t.Fatalf("expected redirect to /domains/log, ended at %q", resp.Request.URL.Path)
	}
	if !strings.Contains(string(body), "Log file not found for domain example.com.") {
		t.Fatalf("expected missing-file flash, got %s", truncate(string(body)))
	}
}

func TestAccessLogsEmptyFile(t *testing.T) {
	dir := withScratchAccessLogsDir(t)
	mysqlDB, _, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer mysqlDB.Close()

	os.MkdirAll(filepath.Join(dir, "example.com"), 0755)
	os.WriteFile(filepath.Join(dir, "example.com", "access.log"), []byte{}, 0644)

	h := &AccessLogs{MySQL: mysqlDB}
	srv, client := newAccessLogsTestServer(t, h)

	resp, err := client.Get(srv.URL + "/domains/log/example.com")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(body), "No requests since the log was last rotated.") {
		t.Fatalf("expected the empty message, got %s", truncate(string(body)))
	}
}

func TestAccessLogsRendersEntriesMostRecentFirst(t *testing.T) {
	dir := withScratchAccessLogsDir(t)
	mysqlDB, _, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer mysqlDB.Close()

	os.MkdirAll(filepath.Join(dir, "example.com"), 0755)
	lines := `{"ts":1.0,"status":200,"request":{"client_ip":"1.2.3.4","method":"GET","uri":"/first"}}
{"ts":2.0,"status":404,"request":{"client_ip":"1.2.3.5","method":"GET","uri":"/second"}}
`
	os.WriteFile(filepath.Join(dir, "example.com", "access.log"), []byte(lines), 0644)

	h := &AccessLogs{MySQL: mysqlDB}
	srv, client := newAccessLogsTestServer(t, h)

	resp, err := client.Get(srv.URL + "/domains/log/example.com")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, truncate(string(body)))
	}
	got := string(body)
	// logs are reversed, /second is last in the file so it renders first
	secondIdx := strings.Index(got, "/second")
	firstIdx := strings.Index(got, "/first")
	if secondIdx == -1 || firstIdx == -1 {
		t.Fatalf("expected both log entries to render, got %s", truncate(got))
	}
	if secondIdx > firstIdx {
		t.Fatalf("expected the most recent entry (/second) to render before /first (reversed order)")
	}
	if !strings.Contains(got, `1–2</span> of <span class="font-medium text-gray-900 dark:text-gray-50">2</span>`) {
		t.Fatalf("expected row count summary, got %s", truncate(got))
	}
}

func TestAccessLogsSkipsZerosAndBrokenLines(t *testing.T) {
	dir := withScratchAccessLogsDir(t)
	mysqlDB, _, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer mysqlDB.Close()
	os.MkdirAll(filepath.Join(dir, "example.com"), 0755)
	// bigger than the read buffer, like the hole copytruncate leaves
	hole := strings.Repeat("\x00", 600*1024)
	os.WriteFile(filepath.Join(dir, "example.com", "access.log"), []byte(hole+`{"ts":1.0,"status":200,"request":{"client_ip":"1.2.3.4","method":"GET","uri":"/after-hole"}}`+"\nnot json\n"+`{"ts":2.0,"status":404,"request":{"client_ip":"1.2.3.4","method":"GET","uri":"@evil.com/"}}`+"\n"), 0644)

	srv, client := newAccessLogsTestServer(t, &AccessLogs{MySQL: mysqlDB})
	resp, err := client.Get(srv.URL + "/domains/log/example.com")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	got := string(body)
	for _, want := range []string{"/after-hole", "1 unreadable line left out", `"url":"http://example.com/@evil.com/"`, "</html>"} {
		if !strings.Contains(got, want) {
			t.Errorf("page is missing %q", want)
		}
	}
}

func TestAccessLogsPreviousAndClear(t *testing.T) {
	dir := withScratchAccessLogsDir(t)
	mysqlDB, _, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer mysqlDB.Close()
	d := filepath.Join(dir, "example.com")
	os.MkdirAll(d, 0755)
	line := `{"ts":%d,"status":%d,"request":{"client_ip":"1.2.3.4","method":"GET","uri":"/%s"}}` + "\n"
	os.WriteFile(filepath.Join(d, "access.log"), []byte(fmt.Sprintf(line, 2, 200, "today")), 0644)
	os.WriteFile(filepath.Join(d, "access.log.1"), []byte(fmt.Sprintf(line, 1, 429, "yesterday")), 0644)
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	fmt.Fprintf(zw, line+line+line, 1, 200, "older-a", 1, 404, "older-b", 1, 200, "older-c")
	zw.Close()
	os.WriteFile(filepath.Join(d, "access.log.2.gz"), gz.Bytes(), 0644)

	srv, client := newAccessLogsTestServer(t, &AccessLogs{MySQL: mysqlDB})
	get := func(p string) string {
		resp, err := client.Get(srv.URL + "/domains/log/example.com" + p)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	if got := get("?status=429"); !strings.Contains(got, `href="/domains/log/example.com?day=previous&amp;status=429"`) {
		t.Error("no matches today should point at the previous log")
	}
	if got := get("?day=previous&status=429"); !strings.Contains(got, "/yesterday") || strings.Contains(got, "/today") {
		t.Error("expected the previous log")
	}
	if got := get("?day=access.log.2.gz&status=2"); !strings.Contains(got, "/older-a") || !strings.Contains(got, "/older-c") || strings.Contains(got, "/older-b") {
		t.Error("expected the filtered compressed log")
	}
	if got := get("?day=../../x"); !strings.Contains(got, "/today") {
		t.Error("an unknown day should open the current log")
	}
	if got := get("/raw?day=previous"); got != fmt.Sprintf(line, 1, 429, "yesterday") {
		t.Errorf("raw = %q", got)
	}
	if res := clearAccessLogs("../etc", "older"); res.OK {
		t.Error("bad domain should be refused")
	}
	if res := clearAccessLogs("example.com", "older"); !res.OK {
		t.Error(res.Message)
	}
	entries, _ := os.ReadDir(d)
	if len(entries) != 1 || entries[0].Name() != "access.log" {
		t.Errorf("left %v", entries)
	}
	if res := clearAccessLogs("example.com", "current"); !res.OK {
		t.Error(res.Message)
	}
	if info, err := os.Stat(filepath.Join(d, "access.log")); err != nil || info.Size() != 0 {
		t.Error("the current log should stay but empty")
	}
}

func TestPythonSliceMatchesPythonSemantics(t *testing.T) {
	logs := make([]map[string]interface{}, 5)
	for i := range logs {
		logs[i] = map[string]interface{}{"i": i}
	}

	if got := clampSlice(logs, 0, 2); len(got) != 2 {
		t.Fatalf("expected 2 entries, got %d", len(got))
	}
	if got := clampSlice(logs, -1000, 0); len(got) != 0 {
		t.Fatalf("expected an out-of-range negative start clamped to empty, got %d entries", len(got))
	}
	if got := clampSlice(logs, 10, 20); len(got) != 0 {
		t.Fatalf("expected an out-of-range start beyond len() to be empty, got %d entries", len(got))
	}
}

func TestAccessLogsFiltersWholeLog(t *testing.T) {
	dir := withScratchAccessLogsDir(t)
	mysqlDB, _, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer mysqlDB.Close()

	// the blocked requests are older than a full page of normal ones
	var b strings.Builder
	for i := 0; i < AccessLogPageSize+1; i++ {
		b.WriteString(`{"ts":1.0,"status":429,"request":{"client_ip":"1.2.3.4","method":"GET","uri":"/blocked"}}` + "\n")
	}
	b.WriteString(`{"ts":1.5,"status":429,"request":{"client_ip":"5.6.7.8","method":"GET","uri":"/other-ip"}}` + "\n")
	for i := 0; i < AccessLogPageSize; i++ {
		b.WriteString(`{"ts":2.0,"status":200,"request":{"client_ip":"1.2.3.4","method":"GET","uri":"/fine"}}` + "\n")
	}
	os.MkdirAll(filepath.Join(dir, "example.com"), 0755)
	os.WriteFile(filepath.Join(dir, "example.com", "access.log"), []byte(b.String()), 0644)

	srv, client := newAccessLogsTestServer(t, &AccessLogs{MySQL: mysqlDB})
	get := func(q string) string {
		resp, err := client.Get(srv.URL + "/domains/log/example.com" + q)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return string(body)
	}
	got := get("?status=429")
	if !strings.Contains(got, "/blocked") || !strings.Contains(got, "/other-ip") || strings.Contains(got, "/fine") {
		t.Fatal("status filter should show only the 429s")
	}
	if !strings.Contains(got, `?page=2&amp;status=429"`) {
		t.Fatal("page links should keep the filter")
	}
	if got = get("?status=429&ip=5.6.7.8"); !strings.Contains(got, "/other-ip") || strings.Contains(got, "/blocked") {
		t.Fatal("ip filter should show only that address")
	}
	if got = get("?status=500"); !strings.Contains(got, "match this filter") || !strings.Contains(got, "</html>") {
		t.Fatal("expected the empty filter message")
	}
}

func TestAccessLogsListTable(t *testing.T) {
	dir := withScratchAccessLogsDir(t)
	mysqlDB, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer mysqlDB.Close()
	// 120 domains, d007 has the only big log and d008 was just rotated
	os.MkdirAll(filepath.Join(dir, "d007.com"), 0755)
	os.WriteFile(filepath.Join(dir, "d007.com", "access.log"), []byte(strings.Repeat("x", 2048)), 0644)
	os.MkdirAll(filepath.Join(dir, "d008.com"), 0755)
	os.WriteFile(filepath.Join(dir, "d008.com", "access.log"), nil, 0644)
	os.WriteFile(filepath.Join(dir, "d008.com", "access.log.1"), []byte(strings.Repeat("x", 1024)), 0644)

	srv, client := newAccessLogsTestServer(t, &AccessLogs{MySQL: mysqlDB})
	get := func(q string) string {
		rows := sqlmock.NewRows([]string{"domain_id", "docroot", "domain_url", "php_version", "username"})
		for i := 0; i < 120; i++ {
			rows.AddRow(i, "/var/www/html", fmt.Sprintf("d%03d.com", i), "8.2", "alice")
		}
		mock.ExpectQuery(`SELECT`).WillReturnRows(rows)
		resp, err := client.Get(srv.URL + "/domains/log" + q)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		if !strings.Contains(string(body), "</html>") {
			t.Fatalf("%s: page didn't render whole", q)
		}
		return string(body)
	}
	got := get("")
	for _, want := range []string{"d000.com", "d099.com", "2.0 KB", "1 (1.0 KB)", `href="/domains/log/d007.com"`, "/domains/log?page=2"} {
		if !strings.Contains(got, want) {
			t.Errorf("first page is missing %q", want)
		}
	}
	if strings.Contains(got, "d100.com") || strings.Contains(got, `href="/domains/log/d008.com"`) {
		t.Error("expected 100 rows and no link to an empty log")
	}
	if got = get("?page=2"); !strings.Contains(got, "d119.com") || strings.Contains(got, "d099.com") {
		t.Error("second page should have the rest")
	}
	if got = get("?sort=size&direction=desc"); strings.Index(got, "d007.com") > strings.Index(got, "d000.com") {
		t.Error("biggest log should be first")
	}
	if got = get("?q=D11"); !strings.Contains(got, "d115.com") || strings.Contains(got, "d007.com") {
		t.Error("search should filter by domain")
	}
}

// a logged value must never land where the browser runs it as code
func TestAccessLogXSSContained(t *testing.T) {
	dir := withScratchAccessLogsDir(t)
	mysqlDB, _, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer mysqlDB.Close()
	os.MkdirAll(filepath.Join(dir, "example.com"), 0755)
	line := `{"ts":1,"status":403,"request":{"client_ip":"1.2.3.4","method":"GET","uri":"/x';eval(atob('ZXZpbA=='));'</script><img src=x onerror=evil()>"}}` + "\n"
	os.WriteFile(filepath.Join(dir, "example.com", "access.log"), []byte(line), 0644)

	srv, client := newAccessLogsTestServer(t, &AccessLogs{MySQL: mysqlDB})
	resp, err := client.Get(srv.URL + "/domains/log/example.com")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	out := string(body)
	if strings.Contains(out, "<img src=x") || strings.Contains(out, "'</script>") {
		t.Error("the logged path got out of its place in the page")
	}
	for _, attr := range regexp.MustCompile(`(?:x-|:|@|on)[a-z:.-]+="[^"]*"`).FindAllString(out, -1) {
		if strings.Contains(attr, "eval(") {
			t.Errorf("logged path inside a script attribute: %.80s", attr)
		}
	}
	if !strings.Contains(out, "&#39;;eval(atob(") {
		t.Error("the path should still be shown, escaped")
	}
}
