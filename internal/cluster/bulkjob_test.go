package cluster

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"openadmin/internal/admindb"
)

func fastPolls(t *testing.T) {
	a, p := bulkAnswerIn, bulkPollEvery
	bulkAnswerIn, bulkPollEvery = 50*time.Millisecond, time.Millisecond
	t.Cleanup(func() { bulkAnswerIn, bulkPollEvery = a, p })
}

func TestWaitBulkJobFollowsTheRun(t *testing.T) {
	fastPolls(t)
	steps := []struct {
		st   int
		body string
		err  error
	}{{202, `{"done":1,"total":3}`, nil}, {0, "", errors.New("dropped")}, {502, "", nil}, {202, `{"done":2,"total":3}`, nil}, {200, `{"results":[{"ok":true}]}`, nil}}
	seen := []int{}
	got, err := waitBulkJob(context.Background(), 202, []byte(`{"job":"J","done":0,"total":3}`), func(_ context.Context, path string) (int, []byte, error) {
		if path != "/bulk-jobs/J" {
			t.Fatalf("asked for %s", path)
		}
		s := steps[0]
		steps = steps[1:]
		return s.st, []byte(s.body), s.err
	}, func(n int) { seen = append(seen, n) })
	if err != nil || !strings.Contains(string(got), "results") || len(seen) != 3 || seen[2] != 2 {
		t.Fatalf("got %s %v, progress %v", got, err, seen)
	}
}

func TestWaitBulkJobReportsALostRun(t *testing.T) {
	fastPolls(t)
	for name, get := range map[string]func(context.Context, string) (int, []byte, error){
		"gone": func(context.Context, string) (int, []byte, error) {
			return 404, []byte(`{"error":"no longer running"}`), nil
		},
		"offline": func(context.Context, string) (int, []byte, error) { return 0, nil, errors.New("refused") },
		"login":   func(context.Context, string) (int, []byte, error) { return 302, nil, nil },
	} {
		if _, err := waitBulkJob(context.Background(), 202, []byte(`{"job":"J"}`), get, func(int) {}); err == nil {
			t.Errorf("%s: a run nobody can follow must not count as done", name)
		}
	}
	// an older member doesn't know jobs and answers with the results
	if got, err := waitBulkJob(context.Background(), 200, []byte(`{"results":[]}`), nil, nil); err != nil || string(got) != `{"results":[]}` {
		t.Errorf("got %s %v", got, err)
	}
}

func TestClusterBulkAnswersWithAJobAndProgress(t *testing.T) {
	fastPolls(t)
	j := &clusterBulk{done: map[string]int{}, total: 5, owner: 7, finished: make(chan struct{})}
	j.setDone("a", 1)
	j.setDone("b", 2)
	rec := httptest.NewRecorder()
	j.answer(rec, true)
	var got struct {
		Job         string
		Done, Total int
	}
	json.Unmarshal(rec.Body.Bytes(), &got)
	if rec.Code != http.StatusAccepted || !strings.HasPrefix(bulkJobsPath+got.Job, clusterJobsPrefix) || got.Done != 3 || got.Total != 5 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	ask := func(user int64) int {
		rec = httptest.NewRecorder()
		serveClusterJob(rec, httptest.NewRequest("GET", bulkJobsPath+got.Job, nil), &admindb.User{ID: user})
		return rec.Code
	}
	if ask(8) != http.StatusNotFound {
		t.Fatal("another admin must not see the job")
	}
	j.results = []map[string]any{{"ok": true}}
	close(j.finished)
	if ask(7) != http.StatusOK || !strings.Contains(rec.Body.String(), "results") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if ask(7) != http.StatusNotFound {
		t.Fatal("a job is handed over once")
	}
}
