package handlers

import (
	"crypto/rand"
	"log"
	"net/http"
	"runtime"
	"runtime/debug"
	"sync"
	"time"

	"openadmin/internal/auth"
	"openadmin/internal/webtemplates"
)

const (
	bulkMaxBody  = 1 << 20
	bulkMaxItems = 2000
	bulkMaxTime  = 3 * time.Hour
)

// bulkAsyncHeader is sent by bulk-actions.js, it gets a job to ask about when the run takes longer than bulkAnswerIn
const bulkAsyncHeader = "X-Bulk-Async"

// under the 30s and 100s limits of the proxies in front, a var for tests
var bulkAnswerIn = 8 * time.Second

// uniqueBulkItems drops empty and repeated items, a repeated one would run twice
func uniqueBulkItems(items []string) []string {
	seen := make(map[string]bool, len(items))
	out := make([]string, 0, len(items))
	for _, it := range items {
		if it != "" && !seen[it] {
			seen[it] = true
			out = append(out, it)
		}
	}
	return out
}

// bulkWorkers leaves half of the cores to the websites
func bulkWorkers(most int) int { return min(max(runtime.NumCPU()/2, 2), most) }

// runBulkItems runs one group per worker and keeps the results in the order of items
func runBulkItems(items []string, workers int, group func(string) string, run func(string) BulkResult) []BulkResult {
	results := make([]BulkResult, len(items))
	groups := map[string][]int{}
	var keys []string
	for i, it := range items {
		k := group(it)
		if _, ok := groups[k]; !ok {
			keys = append(keys, k)
		}
		groups[k] = append(groups[k], i)
	}
	next := make(chan []int)
	var wg sync.WaitGroup
	for range min(workers, len(keys)) {
		wg.Go(func() {
			for idx := range next {
				for _, i := range idx {
					results[i] = runBulkItem(items[i], run)
				}
			}
		})
	}
	for _, k := range keys {
		next <- groups[k]
	}
	close(next)
	wg.Wait()
	return results
}

// a panic outside of the http server's own goroutine would take the whole panel down
func runBulkItem(item string, run func(string) BulkResult) (res BulkResult) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("bulk item %s: panic: %v\n%s", item, p, debug.Stack())
			res = BulkResult{Message: "Internal error."}
		}
		if res.Item == "" {
			res.Item = item
		}
	}()
	return run(item)
}

type bulkJob struct {
	mu       sync.Mutex
	done     int
	total    int
	owner    string
	act      webtemplates.BulkAction
	results  []BulkResult
	finished chan struct{}
}

func (j *bulkJob) progress() map[string]any {
	j.mu.Lock()
	defer j.mu.Unlock()
	return map[string]any{"done": j.done, "total": j.total}
}

var (
	bulkJobsMu sync.Mutex
	bulkJobs   = map[string]*bulkJob{}
)

func dropBulkJob(id string) {
	bulkJobsMu.Lock()
	delete(bulkJobs, id)
	bulkJobsMu.Unlock()
}

// serveBulkJob runs work and answers with its results, or with a job id when the page can wait for them
func serveBulkJob(sessions *auth.Manager, w http.ResponseWriter, r *http.Request, act webtemplates.BulkAction, total int, work func(progress func()) []BulkResult) {
	job := &bulkJob{total: total, owner: bulkJobOwner(r), act: act, finished: make(chan struct{})}
	go func() {
		defer close(job.finished)
		defer func() {
			if p := recover(); p != nil {
				log.Printf("bulk %s: panic: %v\n%s", act.Key, p, debug.Stack())
				job.results = []BulkResult{{Item: act.Label, Message: "Internal error."}}
			}
		}()
		job.results = work(func() {
			job.mu.Lock()
			job.done++
			job.mu.Unlock()
		})
	}()

	// the server cuts every answer after 30s, the run went on but the page got an error
	longStream(w, bulkMaxTime)
	if r.Header.Get(bulkAsyncHeader) == "" {
		<-job.finished
		finishBulk(sessions, w, r, act, job.results)
		return
	}
	select {
	case <-job.finished:
		finishBulk(sessions, w, r, act, job.results)
		return
	case <-time.After(bulkAnswerIn):
	}
	id := rand.Text()
	bulkJobsMu.Lock()
	bulkJobs[id] = job
	bulkJobsMu.Unlock()
	go func() {
		<-job.finished
		time.AfterFunc(10*time.Minute, func() { dropBulkJob(id) })
	}()
	answer := job.progress()
	answer["job"] = id
	writeJSONStatus(w, http.StatusAccepted, answer)
}

func bulkJobOwner(r *http.Request) string {
	if u := auth.CurrentUser(r); u != nil {
		return u.Username
	}
	return ""
}

// ServeBulkJob handles GET /bulk-jobs/{id}: the progress, or the same answer the bulk request would have given once it's done
func ServeBulkJob(sessions *auth.Manager) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		bulkJobsMu.Lock()
		job := bulkJobs[id]
		bulkJobsMu.Unlock()
		if job == nil || job.owner != bulkJobOwner(r) {
			writeJSONError(w, http.StatusNotFound, "This bulk action is no longer running, reload the page.")
			return
		}
		select {
		case <-job.finished:
			dropBulkJob(id)
			finishBulk(sessions, w, r, job.act, job.results)
		case <-time.After(time.Second):
			writeJSONStatus(w, http.StatusAccepted, job.progress())
		}
	}
}
