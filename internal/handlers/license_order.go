package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"openadmin/internal/activity"
)

// a trial or a license ordered without leaving OpenAdmin, my.openpanel.com makes the account and answers with the key
var (
	LicenseOrderPath = "/etc/openpanel/openadmin/config/license_order.json"
	licenseOrderURL  = "https://my.openpanel.com/panel-order.php"
	licenseOrderHTTP = &http.Client{Timeout: 60 * time.Second}
	// one request at a time, a second click must not order twice
	licenseOrderMu sync.Mutex
)

const (
	licenseOrderCode = "code" // waits for the code from the email
	licenseOrderPay  = "pay"  // waits for the payment
)

// licenseOrder is saved until the key is active, so a reload or another browser goes on with it. The token never leaves the server.
type licenseOrder struct {
	Token string `json:"token"`
	Plan  string `json:"plan"`
	Email string `json:"email"`
	Stage string `json:"stage"`
	Key   string `json:"key,omitempty"`
	At    int64  `json:"at"`
}

type LicenseOrder struct {
	// Restart loads OpenAdmin again with the new license
	Restart func()
}

type licenseOrderError struct {
	Message string `json:"error"`
	Field   string `json:"field"`
	status  int
}

func (e *licenseOrderError) Error() string { return e.Message }

func loadLicenseOrder() licenseOrder {
	var o licenseOrder
	raw, err := os.ReadFile(LicenseOrderPath)
	if err != nil || json.Unmarshal(raw, &o) != nil {
		return licenseOrder{}
	}
	// the code works for 15 minutes, an order for a week
	limit := 7 * 24 * time.Hour
	if o.Stage == licenseOrderCode {
		limit = 15 * time.Minute
	}
	if time.Since(time.Unix(o.At, 0)) > limit && o.Key == "" {
		return licenseOrder{}
	}
	return o
}

func saveLicenseOrder(o licenseOrder) error {
	raw, err := json.Marshal(o)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(LicenseOrderPath), 0755); err != nil {
		return err
	}
	tmp := LicenseOrderPath + ".new"
	if err := os.WriteFile(tmp, raw, 0600); err != nil {
		return err
	}
	return os.Rename(tmp, LicenseOrderPath)
}

func licenseOrderCall(ctx context.Context, body map[string]any, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, licenseOrderURL, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := licenseOrderHTTP.Do(req)
	if err != nil {
		return &licenseOrderError{Message: "No answer from my.openpanel.com, try again.", status: http.StatusBadGateway}
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err == nil && resp.StatusCode == http.StatusOK && json.Unmarshal(data, out) == nil {
		return nil
	}
	e := &licenseOrderError{status: resp.StatusCode}
	if json.Unmarshal(data, e) != nil || e.Message == "" {
		return &licenseOrderError{Message: "my.openpanel.com didn't answer as expected, try again.", status: http.StatusBadGateway}
	}
	if e.status < 400 || e.status >= 500 {
		e.status = http.StatusBadGateway
	}
	return e
}

func writeLicenseOrderError(w http.ResponseWriter, err error) {
	var e *licenseOrderError
	if !errors.As(err, &e) {
		e = &licenseOrderError{Message: sentenceFromErr(err), status: http.StatusInternalServerError}
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.status)
	_ = json.NewEncoder(w).Encode(e)
}

func licenseOrderView(o licenseOrder) map[string]any {
	out := map[string]any{"enterprise": licenseType() == "Enterprise"}
	if o.Token != "" {
		out["order"] = map[string]string{"plan": o.Plan, "email": o.Email, "stage": o.Stage}
	}
	return out
}

// ServeState handles GET /license/order: an order that isn't finished, and the prices
func (l *LicenseOrder) ServeState(w http.ResponseWriter, r *http.Request) {
	out := licenseOrderView(loadLicenseOrder())
	if r.URL.Query().Get("prices") == "1" {
		var plans map[string]any
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if licenseOrderCall(ctx, map[string]any{"do": "plans"}, &plans) == nil {
			out["prices"] = plans
		}
	}
	writeJSON(w, out)
}

// ServeStart handles POST /license/order/start, a code goes to the email address
func (l *LicenseOrder) ServeStart(w http.ResponseWriter, r *http.Request) {
	activity.Describe(r.Context(), "Started an order of an OpenPanel license")
	if licenseType() == "Enterprise" {
		writeJSONError(w, http.StatusConflict, "This server already has an Enterprise license.")
		return
	}
	licenseOrderMu.Lock()
	defer licenseOrderMu.Unlock()
	body := map[string]any{"do": "start", "terms": r.PostFormValue("terms") == "1"}
	for _, k := range []string{"plan", "first", "last", "email", "country"} {
		body[k] = strings.TrimSpace(r.PostFormValue(k))
	}
	var out struct {
		Token string `json:"token"`
	}
	if err := licenseOrderCall(r.Context(), body, &out); err != nil {
		writeLicenseOrderError(w, err)
		return
	}
	o := licenseOrder{Token: out.Token, Plan: body["plan"].(string), Email: body["email"].(string), Stage: licenseOrderCode, At: time.Now().Unix()}
	if err := saveLicenseOrder(o); err != nil {
		writeLicenseOrderError(w, err)
		return
	}
	writeJSON(w, licenseOrderView(o))
}

// ServeConfirm handles POST /license/order/confirm with the code from the email
func (l *LicenseOrder) ServeConfirm(w http.ResponseWriter, r *http.Request) {
	activity.Describe(r.Context(), "Confirmed an order of an OpenPanel license")
	licenseOrderMu.Lock()
	defer licenseOrderMu.Unlock()
	l.next(w, r, map[string]any{"do": "confirm", "code": strings.TrimSpace(r.PostFormValue("code"))}, licenseOrderCode)
}

// ServeCheck handles POST /license/order/check, asked while the payment page is open
func (l *LicenseOrder) ServeCheck(w http.ResponseWriter, r *http.Request) {
	activity.Describe(r.Context(), activityNothing)
	licenseOrderMu.Lock()
	defer licenseOrderMu.Unlock()
	l.next(w, r, map[string]any{"do": "status"}, licenseOrderPay)
}

var licenseKeyRe = regexp.MustCompile(`^[A-Za-z]+-[A-Za-z0-9]{6,64}$`)

// next asks my.openpanel.com and turns the license on as soon as there is a key
func (l *LicenseOrder) next(w http.ResponseWriter, r *http.Request, body map[string]any, stage string) {
	o := loadLicenseOrder()
	if o.Token == "" || o.Stage != stage && o.Key == "" {
		// the background check may have been faster
		if licenseType() == "Enterprise" {
			writeJSON(w, map[string]bool{"active": true})
			return
		}
		writeJSONError(w, http.StatusNotFound, "This order was not found, start again.")
		return
	}
	// the browser may close, the order is made anyway and its key must be saved
	active, err := l.advance(context.WithoutCancel(r.Context()), &o, body)
	if err != nil {
		writeLicenseOrderError(w, err)
		return
	}
	if !active {
		writeJSON(w, licenseOrderView(o))
		return
	}
	activity.Describe(r.Context(), "Turned on the OpenPanel license ordered in OpenAdmin")
	writeJSON(w, map[string]bool{"active": true})
}

// advance saves the key once there is one and turns the license on, licenseOrderMu is held
func (l *LicenseOrder) advance(ctx context.Context, o *licenseOrder, body map[string]any) (bool, error) {
	if o.Key == "" {
		body["token"] = o.Token
		var out struct {
			Key string `json:"key"`
		}
		if err := licenseOrderCall(ctx, body, &out); err != nil {
			return false, err
		}
		was := *o
		o.Stage = licenseOrderPay
		if licenseKeyRe.MatchString(out.Key) {
			o.Key = out.Key
		}
		if *o != was {
			if err := saveLicenseOrder(*o); err != nil {
				return false, err
			}
		}
	}
	if o.Key == "" {
		return false, nil
	}
	if msg := activateLicenseKey(o.Key); msg != "" {
		return false, &licenseOrderError{Message: "The license is ready, but it could not be turned on: " + msg + " The key is also in your email.", status: http.StatusBadGateway}
	}
	_ = os.Remove(LicenseOrderPath)
	if fileExists(SetupStatePath) {
		_, _ = updateSetupState(func(st *setupState) { st.Done["license"] = "done" })
	}
	if l.Restart != nil {
		l.Restart()
	} else {
		restartAdmin()
	}
	return true, nil
}

// Watch turns on a license that was paid after the browser was closed
func (l *LicenseOrder) Watch(ctx context.Context, every time.Duration) {
	tick := time.NewTicker(every)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			l.checkPaid(ctx)
		}
	}
}

func (l *LicenseOrder) checkPaid(ctx context.Context) {
	licenseOrderMu.Lock()
	defer licenseOrderMu.Unlock()
	o := loadLicenseOrder()
	if o.Token == "" || o.Stage != licenseOrderPay || licenseType() == "Enterprise" {
		return
	}
	if _, err := l.advance(ctx, &o, map[string]any{"do": "status"}); err != nil {
		log.Printf("license order: %v", err)
	}
}

// ServePay handles POST /license/order/pay with a fresh link to the payment page
func (l *LicenseOrder) ServePay(w http.ResponseWriter, r *http.Request) {
	activity.Describe(r.Context(), "Opened the payment of an OpenPanel license")
	o := loadLicenseOrder()
	if o.Token == "" || o.Stage != licenseOrderPay {
		writeJSONError(w, http.StatusNotFound, "This order was not found, start again.")
		return
	}
	var out struct {
		URL string `json:"url"`
	}
	if err := licenseOrderCall(r.Context(), map[string]any{"do": "pay", "token": o.Token}, &out); err != nil {
		writeLicenseOrderError(w, err)
		return
	}
	if !strings.HasPrefix(out.URL, "https://my.openpanel.com/") {
		writeJSONError(w, http.StatusBadGateway, "The payment page could not be opened, try again.")
		return
	}
	writeJSON(w, map[string]string{"url": out.URL})
}

// ServeForget handles POST /license/order/forget, an order that was already made stays on my.openpanel.com
func (l *LicenseOrder) ServeForget(w http.ResponseWriter, r *http.Request) {
	activity.Describe(r.Context(), "Closed an order of an OpenPanel license")
	licenseOrderMu.Lock()
	defer licenseOrderMu.Unlock()
	if err := os.Remove(LicenseOrderPath); err != nil && !os.IsNotExist(err) {
		writeLicenseOrderError(w, err)
		return
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// activateLicenseKey checks and saves a key, the message says why it wasn't accepted
func activateLicenseKey(key string) string {
	stdout, _, err := licenseRunOpenCLI("opencli", "license", key, "--json", "--no-restart")
	if err == nil {
		return ""
	}
	var out struct {
		Error string `json:"error"`
	}
	if json.Unmarshal([]byte(strings.TrimSpace(stdout)), &out) == nil && out.Error != "" {
		return out.Error
	}
	return "This key was not accepted. Check it, or the license is used on another server."
}
