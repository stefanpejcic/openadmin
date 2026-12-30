package cluster

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"openadmin/internal/admindb"
)

const (
	bulkJobsPath      = "/bulk-jobs/"
	clusterJobsPrefix = bulkJobsPath + "cluster-"
	bulkAsyncHeader   = "X-Bulk-Async"
	// failed polls in a row before a server counts as lost
	bulkMaxMisses = 20
)

// vars so tests don't wait for them
var (
	// Cloudflare cuts a request after 100s, a longer run answers with a job to ask about
	bulkAnswerIn  = 8 * time.Second
	bulkPollEvery = 500 * time.Millisecond
)

// clusterBulk is one selection running on several servers
type clusterBulk struct {
	mu       sync.Mutex
	done     map[string]int
	total    int
	owner    int64
	results  []map[string]any
	finished chan struct{}
}

func (j *clusterBulk) setDone(server string, n int) {
	j.mu.Lock()
	j.done[server] = n
	j.mu.Unlock()
}

func (j *clusterBulk) progress() map[string]any {
	j.mu.Lock()
	defer j.mu.Unlock()
	sum := 0
	for _, n := range j.done {
		sum += n
	}
	return map[string]any{"done": sum, "total": j.total}
}

var clusterJobs = struct {
	sync.Mutex
	byID map[string]*clusterBulk
}{byID: map[string]*clusterBulk{}}

func dropClusterJob(id string) {
	clusterJobs.Lock()
	delete(clusterJobs.byID, id)
	clusterJobs.Unlock()
}

func writeBulkJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// answer waits a bit for the run and gives its results, or a job id when it takes longer
func (j *clusterBulk) answer(w http.ResponseWriter, async bool) {
	if !async {
		<-j.finished
	}
	select {
	case <-j.finished:
		writeBulkJSON(w, http.StatusOK, map[string]any{"results": j.results})
		return
	case <-time.After(bulkAnswerIn):
	}
	id := "cluster-" + rand.Text()
	clusterJobs.Lock()
	clusterJobs.byID[id] = j
	clusterJobs.Unlock()
	go func() {
		<-j.finished
		time.AfterFunc(10*time.Minute, func() { dropClusterJob(id) })
	}()
	out := j.progress()
	out["job"] = id
	writeBulkJSON(w, http.StatusAccepted, out)
}

// serveClusterJob is GET /bulk-jobs/cluster-..., always answered by the master whichever server is active
func serveClusterJob(w http.ResponseWriter, r *http.Request, u *admindb.User) {
	id := strings.TrimPrefix(r.URL.Path, bulkJobsPath)
	clusterJobs.Lock()
	j := clusterJobs.byID[id]
	clusterJobs.Unlock()
	if j == nil || j.owner != u.ID {
		writeBulkJSON(w, http.StatusNotFound, map[string]any{"error": "This bulk action is no longer running, reload the page."})
		return
	}
	select {
	case <-j.finished:
		dropClusterJob(id)
		writeBulkJSON(w, http.StatusOK, map[string]any{"results": j.results})
	case <-time.After(time.Second):
		writeBulkJSON(w, http.StatusAccepted, j.progress())
	}
}

// waitBulkJob follows a job a server answered with until it has the results
func waitBulkJob(ctx context.Context, status int, answer []byte, get func(ctx context.Context, path string) (int, []byte, error), onProgress func(int)) ([]byte, error) {
	var first struct {
		Job string `json:"job"`
	}
	if status != http.StatusAccepted || json.Unmarshal(answer, &first) != nil || first.Job == "" {
		return answer, nil
	}
	path := bulkJobsPath + url.PathEscape(first.Job)
	misses := 0
	for {
		var p struct {
			Done  int    `json:"done"`
			Error string `json:"error"`
		}
		_ = json.Unmarshal(answer, &p)
		if status == http.StatusAccepted {
			onProgress(p.Done)
		}
		select {
		case <-ctx.Done():
			return nil, errors.New("still running after an hour, check it on that server")
		case <-time.After(bulkPollEvery):
		}
		pollCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
		st, body, err := get(pollCtx, path)
		cancel()
		switch {
		case err != nil || st >= 500:
			if misses++; misses > bulkMaxMisses {
				return nil, errors.New("lost contact while it was running, check it on that server")
			}
			status = 0
		case st == http.StatusOK:
			return body, nil
		case st == http.StatusAccepted:
			status, answer, misses = st, body, 0
		default:
			_ = json.Unmarshal(body, &p)
			if p.Error != "" {
				return nil, errors.New(p.Error)
			}
			return nil, fmt.Errorf("answered %d while it was running", st)
		}
	}
}

// getFrom reads a small answer of a member with the session the admin has there
func (m *Manager) getFrom(ctx context.Context, n Node, u *admindb.User, ip, path string) (int, []byte, error) {
	s, err := m.nodeLogin(n, u, ip)
	if err != nil {
		return 0, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, n.URL+path, nil)
	if err != nil {
		return 0, nil, err
	}
	m.sessMu.Lock()
	for _, c := range s.cookies {
		req.AddCookie(c)
	}
	m.sessMu.Unlock()
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Forwarded-For", ip)
	client := &http.Client{Transport: m.client(n).Transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRPCBody))
	return resp.StatusCode, body, err
}

// getLocal is getFrom for the master itself
func getLocal(ctx context.Context, r *http.Request, next http.Handler, path string) (int, []byte, error) {
	out := r.Clone(ctx)
	out.Method, out.Body, out.ContentLength = http.MethodGet, http.NoBody, 0
	out.URL = &url.URL{Path: path}
	out.RequestURI = path
	for _, h := range []string{"Accept-Encoding", "Content-Type", "Content-Length"} {
		out.Header.Del(h)
	}
	rec := &pageRecorder{header: http.Header{}, status: http.StatusOK}
	next.ServeHTTP(rec, out)
	return rec.status, rec.body.Bytes(), nil
}
