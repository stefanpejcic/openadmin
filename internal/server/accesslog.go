package server

import (
	"bufio"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"time"

	"openadmin/internal/bootstrap"
)

// always logs, the original gunicorn accesslog wasn't tied to dev_mode either
func NewAccessLogger() (*log.Logger, error) {
	f, err := os.OpenFile(bootstrap.AccessLogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, err
	}
	return log.New(f, "", 0), nil
}

// one line per request with IP, request line, status, size and duration
func AccessLogMiddleware(logger *log.Logger, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(rec, r)
		logger.Printf("%s %q %s %d %d %s",
			GetClientIP(r), r.Method+" "+r.URL.RequestURI(), r.Proto,
			rec.status, rec.size, time.Since(start))
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	size   int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	n, err := r.ResponseWriter.Write(b)
	r.size += n
	return n, err
}

// embedding ResponseWriter doesn't pass on Hijacker, without this websocket Upgrade fails with "response does not implement http.Hijacker"
func (r *statusRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := r.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("underlying ResponseWriter does not support hijacking")
	}
	return hj.Hijack()
}

// Unwrap lets http.ResponseController reach the connection, long streams extend their write deadline through it
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

// Flush passes through to the real Flusher, same embedding gap as Hijack, streamed output like /user/new needs it
func (r *statusRecorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}
