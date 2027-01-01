// Lets a /api route reuse the HTML page's handler: the JSON body becomes form values and the flash + redirect the page ends with becomes a JSON reply.
package handlers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"openadmin/internal/auth"
)

// apiUI wraps a UI handler for a bearer-token request, use it inside one of the RequireAPI* middlewares
func apiUI(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r = auth.WithCurrentUser(r, APIUserFromContext(r))
		if !apiJSONToForm(r) {
			writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
			return
		}
		r.Header.Set("X-Requested-With", "XMLHttpRequest")
		var flashes []auth.Flash
		r = auth.WithFlashCapture(r, &flashes)
		bw := &apiUIWriter{w: w}
		next(bw, r)
		bw.finish(flashes)
	}
}

// apiJSONToForm copies a JSON object body into r.Form/r.PostForm and leaves the body readable for handlers that decode JSON themselves
func apiJSONToForm(r *http.Request) bool {
	if !strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		return true
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, 10<<20))
	if err != nil {
		return false
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	vals := url.Values{}
	for k, v := range r.URL.Query() {
		vals[k] = append(vals[k], v...)
	}
	if len(bytes.TrimSpace(raw)) > 0 {
		var body map[string]interface{}
		if json.Unmarshal(raw, &body) != nil {
			return false
		}
		for k, v := range body {
			switch t := v.(type) {
			case []interface{}:
				for _, item := range t {
					vals.Add(k, apiFormString(item))
				}
			default:
				vals.Set(k, apiFormString(t))
			}
		}
	}
	r.Form = vals
	r.PostForm = vals
	return true
}

func apiFormString(v interface{}) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		// a ticked checkbox, the handlers test for "1" or for any value
		if t {
			return "1"
		}
		return ""
	case float64:
		return fmt.Sprint(t)
	default:
		b, _ := json.Marshal(t)
		return string(b)
	}
}

// apiUIWriter passes JSON and downloads through, everything else (redirects, pages, plain text) is held back and answered as JSON
type apiUIWriter struct {
	w       http.ResponseWriter
	status  int
	held    bool
	html    bool
	buf     bytes.Buffer
	started bool
	query   url.Values
}

func (b *apiUIWriter) Header() http.Header { return b.w.Header() }

func (b *apiUIWriter) WriteHeader(code int) {
	if b.started {
		return
	}
	b.started = true
	b.status = code
	h := b.w.Header()
	ct := h.Get("Content-Type")
	if code >= 300 && code < 400 || !(strings.Contains(ct, "json") || h.Get("Content-Disposition") != "" || strings.HasPrefix(ct, "application/")) {
		b.held = true
		b.html = strings.Contains(ct, "html") || code >= 300 && code < 400
		// some pages hand a value to the next page in the redirect, like the cluster invite code
		if u, err := url.Parse(h.Get("Location")); err == nil {
			b.query = u.Query()
			delete(b.query, "next")
		}
		h.Del("Location")
		return
	}
	b.w.WriteHeader(code)
}

func (b *apiUIWriter) Write(p []byte) (int, error) {
	if !b.started {
		if b.w.Header().Get("Content-Type") == "" {
			b.w.Header().Set("Content-Type", http.DetectContentType(p))
		}
		b.WriteHeader(http.StatusOK)
	}
	if b.held {
		if b.buf.Len() < 1<<20 {
			b.buf.Write(p)
		}
		return len(p), nil
	}
	return b.w.Write(p)
}

func (b *apiUIWriter) Flush() {
	if f, ok := b.w.(http.Flusher); ok && b.started && !b.held {
		f.Flush()
	}
}

// Unwrap lets longStream reach the connection, a big download would stop after 30s
func (b *apiUIWriter) Unwrap() http.ResponseWriter { return b.w }

func (b *apiUIWriter) finish(flashes []auth.Flash) {
	if b.started && !b.held {
		return
	}
	h := b.w.Header()
	h.Del("Content-Type")
	h.Del("Content-Length")
	h.Del("X-Content-Type-Options")
	var errs, warns, msgs []string
	for _, f := range flashes {
		switch f.Category {
		case "error", "danger":
			errs = append(errs, f.Message)
		case "warning":
			warns = append(warns, f.Message)
		default:
			msgs = append(msgs, f.Message)
		}
	}
	text := ""
	if !b.html {
		text = strings.TrimSpace(b.buf.String())
	}
	switch {
	case b.status >= 400:
		msg := strings.Join(errs, " ")
		if msg == "" {
			msg = text
		}
		if msg == "" {
			msg = http.StatusText(b.status)
		}
		writeJSONError(b.w, b.status, msg)
	case len(errs) > 0:
		writeJSONError(b.w, http.StatusBadRequest, strings.Join(errs, " "))
	default:
		msg := strings.Join(msgs, " ")
		if msg == "" {
			msg = text
		}
		if msg == "" && len(warns) == 0 {
			msg = "OK"
		}
		out := map[string]interface{}{"success": true, "message": msg}
		if len(warns) > 0 {
			out["warning"] = strings.Join(warns, " ")
		}
		for k, v := range b.query {
			if _, taken := out[k]; !taken && len(v) > 0 && v[0] != "" {
				out[k] = v[0]
			}
		}
		writeJSON(b.w, out)
	}
}
