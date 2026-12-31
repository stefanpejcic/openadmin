package handlers

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"openadmin/internal/auth"
	"openadmin/internal/webtemplates"
)

func TestRunBulkItemsParallelKeepsGroupsInOrder(t *testing.T) {
	items := []string{"a1", "b1", "a2", "c1", "a3", "b2"}
	var mu sync.Mutex
	var order []string
	var busy, most atomic.Int32
	perGroup := map[byte]*atomic.Int32{'a': {}, 'b': {}, 'c': {}}
	res := runBulkItems(items, 3, func(it string) string { return it[:1] }, func(it string) BulkResult {
		if perGroup[it[0]].Add(1) != 1 {
			t.Errorf("%s ran next to another item of its group", it)
		}
		n := busy.Add(1)
		for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
		}
		time.Sleep(20 * time.Millisecond)
		busy.Add(-1)
		perGroup[it[0]].Add(-1)
		mu.Lock()
		order = append(order, it)
		mu.Unlock()
		if it == "b1" {
			panic("boom")
		}
		return BulkResult{OK: true}
	})
	for i, it := range items {
		if res[i].Item != it || res[i].OK == (it == "b1") {
			t.Errorf("result %d = %+v, want item %s", i, res[i], it)
		}
	}
	if slices.Index(order, "a1") >= slices.Index(order, "a2") || slices.Index(order, "a2") >= slices.Index(order, "a3") {
		t.Errorf("group a ran out of order: %v", order)
	}
	if most.Load() < 2 {
		t.Error("nothing ran in parallel")
	}
}

func TestDecodeBulkRequestDropsRepeatedItemsAndCaps(t *testing.T) {
	decode := func(items []string) (BulkRequest, bool, int) {
		b, _ := json.Marshal(BulkRequest{Action: "x", Items: items})
		rec := httptest.NewRecorder()
		req, ok := decodeBulkRequest(rec, httptest.NewRequest("POST", "/users/bulk", bytes.NewReader(b)))
		return req, ok, rec.Code
	}
	if req, ok, _ := decode([]string{"a", "b", "a", ""}); !ok || !slices.Equal(req.Items, []string{"a", "b"}) {
		t.Fatalf("got %v %v", req.Items, ok)
	}
	many := make([]string, bulkMaxItems+1)
	for i := range many {
		many[i] = strings.Repeat("x", 1+i%50) + time.Duration(i).String()
	}
	if _, ok, code := decode(many); ok || code != http.StatusBadRequest {
		t.Fatalf("too many items gave ok=%v code=%d", ok, code)
	}
}

// a run longer than the server's write timeout has to give its answer, with a job for the page and without one for the rest
func TestBulkJobOutlivesTheWriteTimeout(t *testing.T) {
	sessions := auth.NewManager("0123456789abcdef0123456789abcdef", false)
	old := bulkAnswerIn
	bulkAnswerIn = 100 * time.Millisecond
	defer func() { bulkAnswerIn = old }()
	mux := http.NewServeMux()
	mux.HandleFunc("POST /slow/bulk", func(w http.ResponseWriter, r *http.Request) {
		serveBulkJob(sessions, w, r, webtemplates.BulkAction{Key: "x", Label: "X"}, 1, func(progress func()) []BulkResult {
			time.Sleep(700 * time.Millisecond)
			progress()
			return []BulkResult{{Item: "a", OK: true}}
		})
	})
	mux.HandleFunc("GET /bulk-jobs/{id}", ServeBulkJob(sessions))
	srv := httptest.NewUnstartedServer(mux)
	srv.Config.WriteTimeout = 300 * time.Millisecond
	srv.Start()
	defer srv.Close()

	post := func(async string) (int, map[string]any) {
		req, _ := http.NewRequest("POST", srv.URL+"/slow/bulk", nil)
		req.Header.Set(bulkAsyncHeader, async)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var m map[string]any
		b, _ := io.ReadAll(resp.Body)
		if json.Unmarshal(b, &m) != nil {
			t.Fatalf("%d %s", resp.StatusCode, b)
		}
		return resp.StatusCode, m
	}
	if code, m := post(""); code != 200 || m["results"] == nil {
		t.Fatalf("without a job: %d %v", code, m)
	}
	code, m := post("1")
	id, _ := m["job"].(string)
	if code != http.StatusAccepted || len(id) < 20 {
		t.Fatalf("with a job: %d %v", code, m)
	}
	time.Sleep(800 * time.Millisecond)
	for i, want := range []int{200, 404} {
		resp, err := http.Get(srv.URL + "/bulk-jobs/" + id)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("poll %d: %d, want %d", i, resp.StatusCode, want)
		}
	}
}

func TestBulkJobBelongsToWhoStartedIt(t *testing.T) {
	job := &bulkJob{owner: "admin", finished: make(chan struct{})}
	close(job.finished)
	bulkJobsMu.Lock()
	bulkJobs["test-job"] = job
	bulkJobsMu.Unlock()
	defer dropBulkJob("test-job")
	req := httptest.NewRequest("GET", "/bulk-jobs/test-job", nil)
	req.SetPathValue("id", "test-job")
	rec := httptest.NewRecorder()
	ServeBulkJob(nil)(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("someone else's job gave %d", rec.Code)
	}
}

func TestNotificationsBulkGoesByID(t *testing.T) {
	old := NotificationsLogPath
	NotificationsLogPath = filepath.Join(t.TempDir(), "notifications.log")
	defer func() { NotificationsLogPath = old }()
	line := func(id string) string { return `{"id":"` + id + `","status":"unread","title":"` + id + `"}` }
	os.WriteFile(NotificationsLogPath, []byte(line("1001")+"\n"+line("1002")+"\n"+line("1003")+"\n"), 0o644)
	// 1003 came in after the page was opened, 1002 was line 1 then
	res, _ := notificationsBulkBatch(NotificationsLogPath)("delete", "", []string{"id:1002", "id:9999"})
	if !res[0].OK || res[1].OK {
		t.Fatalf("%+v", res)
	}
	b, _ := os.ReadFile(NotificationsLogPath)
	if s := string(b); strings.Contains(s, "1002") || !strings.Contains(s, "1003") || !strings.Contains(s, "1001") {
		t.Fatalf("wrong one deleted: %s", s)
	}
}

func TestWAFDomainsBulk(t *testing.T) {
	old := wafDomainsRun
	defer func() { wafDomainsRun = old }()
	var got []string
	wafDomainsRun = func(args ...string) string {
		got = args
		return "Domain b.com not found!\nSecRuleEngine Off is now set for domain a.com\n"
	}
	res, ok := wafDomainsBulk("disable", []string{"a.com", "b.com", "-x"})
	if !ok || strings.Join(got, " ") != "a.com b.com disable" || !res[0].OK || res[1].OK || res[2].OK {
		t.Fatalf("%v %v %+v", ok, got, res)
	}
	wafDomainsRun = func(...string) string { return "Invalid action for domain: b.com" }
	if _, ok := wafDomainsBulk("disable", []string{"a.com", "b.com"}); ok {
		t.Fatal("an older opencli has to go one by one")
	}
}

func TestEmailBulkApply(t *testing.T) {
	old := emailBulkRun
	defer func() { emailBulkRun = old }()
	var got string
	emailBulkRun = func(b []byte) ([]byte, error) {
		got = string(b)
		return []byte(`[{"email":"a@x.com","ok":true},{"email":"b@x.com","ok":false,"error":"no such account"}]`), nil
	}
	res, ok := emailBulkApply("quota", "2g", []string{"a@x.com", "b@x.com"})
	if !ok || !strings.Contains(got, `"value":"2G"`) || !res[0].OK || res[1].Message != "no such account" {
		t.Fatalf("%v %s %+v", ok, got, res)
	}
	emailBulkRun = func([]byte) ([]byte, error) { return []byte("Unknown command"), nil }
	if _, ok := emailBulkApply("quota", "2G", []string{"a@x.com"}); ok {
		t.Fatal("an older opencli has to go one by one")
	}
}

func TestOnePendingSharesRuns(t *testing.T) {
	var n atomic.Int32
	run := onePending(func() { n.Add(1); time.Sleep(50 * time.Millisecond) })
	for range 10 {
		run()
	}
	time.Sleep(900 * time.Millisecond)
	if got := n.Load(); got < 1 || got > 2 {
		t.Fatalf("%d runs for 10 calls", got)
	}
}

func TestLocalesBulkBatchRunsOnce(t *testing.T) {
	oldDir, oldRun, oldFlush := TranslationsDir, localesInstallAllRun, localesFlushCacheRun
	t.Cleanup(func() { TranslationsDir, localesInstallAllRun, localesFlushCacheRun = oldDir, oldRun, oldFlush })
	TranslationsDir = t.TempDir()
	var calls [][]string
	var fail error
	localesInstallAllRun = func(l []string) error { calls = append(calls, l); return fail }
	localesFlushCacheRun = func() {}

	results, ok := localesBulkBatch("locale", "", []string{"de-de", "fr-fr"})
	if !ok || len(results) != 2 || !results[1].OK || results[1].Item != "fr-fr" || len(calls) != 1 || len(calls[0]) != 2 {
		t.Fatalf("got %v %v, calls %v", results, ok, calls)
	}
	// these go one by one, so each row says what's wrong with it
	for name, c := range map[string]struct {
		action string
		items  []string
	}{"not installed": {"update", []string{"de-de", "fr-fr"}}, "bad name": {"locale", []string{"de-de", "--help"}}, "delete": {"delete", []string{"de-de", "fr-fr"}}} {
		if _, ok := localesBulkBatch(c.action, "", c.items); ok || len(calls) != 1 {
			t.Errorf("%s: must not run as one call", name)
		}
	}
	fail = errors.New("one failed")
	if _, ok := localesBulkBatch("locale", "", []string{"de-de", "fr-fr"}); ok {
		t.Error("a failed call must fall back to one by one")
	}
}
