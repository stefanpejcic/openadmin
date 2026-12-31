package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

// licenseShop plays my.openpanel.com, the code is 123456 and the third check finds the payment
type licenseShop struct {
	sync.Mutex
	calls  []string
	plan   string
	checks int
	payAt  int
	key    string
	payURL string
}

func fakeLicenseShop(t *testing.T, e *setupEnv) *licenseShop {
	t.Helper()
	s := &licenseShop{payAt: 3, key: "enterprise-good123456", payURL: "https://my.openpanel.com/pay"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.Lock()
		defer s.Unlock()
		var in map[string]any
		_ = json.NewDecoder(r.Body).Decode(&in)
		do, _ := in["do"].(string)
		s.calls = append(s.calls, do)
		no := func(code int, field, msg string) {
			w.WriteHeader(code)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": msg, "field": field})
		}
		if do != "plans" && do != "start" && in["token"] != "tok" {
			no(404, "", "This order was not found, start again.")
			return
		}
		key := ""
		switch do {
		case "plans":
			_ = json.NewEncoder(w).Encode(map[string]any{"monthly": 14.95, "annually": 149.5})
			return
		case "start":
			if in["first"] == "" {
				no(400, "first", "Enter your first name.")
				return
			}
			if in["email"] == "nope" {
				no(400, "email", "This is not an email address.")
				return
			}
			s.plan, s.checks = in["plan"].(string), 0
			_ = json.NewEncoder(w).Encode(map[string]string{"token": "tok"})
			return
		case "pay":
			_ = json.NewEncoder(w).Encode(map[string]string{"url": s.payURL})
			return
		case "confirm":
			if in["code"] != "123456" {
				no(400, "code", "This code is not right.")
				return
			}
			if s.plan == "trial" {
				key = s.key
			}
		case "status":
			if s.checks++; s.checks >= s.payAt {
				key = s.key
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"key": key})
	}))
	t.Cleanup(srv.Close)
	swapSetup(t, &licenseOrderURL, srv.URL)
	swapSetup(t, &LicenseOrderPath, e.path("license_order.json"))
	e.shop = s
	return s
}

var orderForm = url.Values{"plan": {"trial"}, "first": {"Test"}, "last": {"Customer"}, "email": {"test@example.com"}, "country": {"RS"}, "terms": {"1"}}

func orderFormWith(k, v string) url.Values {
	f := url.Values{}
	for n, x := range orderForm {
		f[n] = x
	}
	f.Set(k, v)
	return f
}

func (e *setupEnv) order(t *testing.T, path string, form url.Values, code int, want string) {
	t.Helper()
	if form == nil {
		form = url.Values{}
	}
	got, answer := e.post("/license/order/"+path, form)
	body, _ := json.Marshal(answer)
	if got != code || !strings.Contains(string(body), want) {
		t.Fatalf("%s: %d %s, want %d with %q", path, got, body, code, want)
	}
}

func TestLicenseOrderTrial(t *testing.T) {
	e := newSetupEnv(t, "Community")
	e.order(t, "start", orderFormWith("first", ""), 400, `"field":"first"`)
	e.order(t, "start", orderFormWith("email", "nope"), 400, `"field":"email"`)
	e.order(t, "confirm", url.Values{"code": {"123456"}}, 404, "start again")
	e.order(t, "start", orderForm, 200, `"stage":"code"`)
	if st, err := os.Stat(LicenseOrderPath); err != nil || st.Mode().Perm() != 0600 {
		t.Fatalf("the order file must be private: %v %v", st, err)
	}
	if _, body := e.get("/license/order"); strings.Contains(body, "tok\"") || !strings.Contains(body, "test@example.com") {
		t.Fatalf("state: %s", body)
	}
	e.order(t, "check", nil, 404, "start again")
	e.order(t, "confirm", url.Values{"code": {"000000"}}, 400, "not right")
	// the setup was open, so it ticks the license too
	if _, err := updateSetupState(func(*setupState) {}); err != nil {
		t.Fatal(err)
	}
	e.order(t, "confirm", url.Values{"code": {"123456"}}, 200, `"active":true`)
	if licenseType() != "Enterprise" || e.restarts.Load() != 1 || fileExists(LicenseOrderPath) || loadSetupState().Done["license"] != "done" {
		t.Fatal("the trial is not turned on")
	}
	e.order(t, "start", orderForm, 409, "already has")
}

func TestLicenseOrderPaid(t *testing.T) {
	e := newSetupEnv(t, "Community")
	e.order(t, "start", orderFormWith("plan", "annually"), 200, `"stage":"code"`)
	e.order(t, "pay", nil, 404, "start again")
	e.order(t, "confirm", url.Values{"code": {"123456"}}, 200, `"stage":"pay"`)
	e.order(t, "pay", nil, 200, "https://my.openpanel.com/pay")
	e.shop.payURL = "https://example.com/pay"
	e.order(t, "pay", nil, 502, "could not be opened")
	e.order(t, "check", nil, 200, `"stage":"pay"`)
	e.order(t, "check", nil, 200, `"stage":"pay"`)
	e.order(t, "check", nil, 200, `"active":true`)
	if licenseType() != "Enterprise" {
		t.Fatal("the license is not turned on")
	}
}

// a key that could not be turned on is kept, the next try doesn't order again
func TestLicenseOrderKeepsKey(t *testing.T) {
	e := newSetupEnv(t, "Community")
	e.shop.key = "enterprise-bad1234567"
	e.order(t, "start", orderForm, 200, "code")
	e.order(t, "confirm", url.Values{"code": {"123456"}}, 502, "could not be turned on")
	n := len(e.shop.calls)
	e.order(t, "check", nil, 502, "could not be turned on")
	if len(e.shop.calls) != n || loadLicenseOrder().Key == "" {
		t.Fatal("the key was asked for again")
	}
	e.order(t, "forget", nil, 200, "ok")
	e.order(t, "forget", nil, 200, "ok")
	if fileExists(LicenseOrderPath) {
		t.Fatal("the order is still there")
	}
	// something that isn't a key never reaches the command
	e.shop.key = "--help"
	e.order(t, "start", orderForm, 200, "code")
	e.order(t, "confirm", url.Values{"code": {"123456"}}, 200, `"stage":"pay"`)
}

func TestLicenseOrderOldAndOffline(t *testing.T) {
	e := newSetupEnv(t, "Community")
	for stage, age := range map[string]time.Duration{licenseOrderCode: 16 * time.Minute, licenseOrderPay: 8 * 24 * time.Hour} {
		if err := saveLicenseOrder(licenseOrder{Token: "tok", Stage: stage, At: time.Now().Add(-age).Unix()}); err != nil {
			t.Fatal(err)
		}
		if loadLicenseOrder().Token != "" {
			t.Fatalf("%s order is still used after %s", stage, age)
		}
	}
	licenseOrderURL = "http://127.0.0.1:1"
	e.order(t, "start", orderForm, 502, "No answer from my.openpanel.com")
	html := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("<html>")) }))
	defer html.Close()
	licenseOrderURL = html.URL
	e.order(t, "start", orderForm, 502, "as expected")
}

func TestLicenseOrderIsNotForResellers(t *testing.T) {
	e := newSetupEnv(t, "Community")
	e.get("/as/reseller")
	for _, p := range []string{"start", "confirm", "check", "pay", "forget"} {
		if code, _ := e.post("/license/order/"+p, orderForm); code != http.StatusForbidden {
			t.Errorf("a reseller got %d from %s", code, p)
		}
	}
	if code, _ := e.get("/license/order"); code == http.StatusOK {
		t.Error("a reseller can see the order")
	}
	if len(e.shop.calls) != 0 {
		t.Errorf("my.openpanel.com was asked: %v", e.shop.calls)
	}
}

// the browser was closed, the payment came later
func TestLicenseOrderPaidLater(t *testing.T) {
	e := newSetupEnv(t, "Community")
	l := &LicenseOrder{Restart: func() { e.restarts.Add(1) }}
	l.checkPaid(t.Context())
	e.order(t, "start", orderFormWith("plan", "monthly"), 200, "code")
	l.checkPaid(t.Context())
	if len(e.shop.calls) != 1 {
		t.Fatalf("asked before the code was confirmed: %v", e.shop.calls)
	}
	e.order(t, "confirm", url.Values{"code": {"123456"}}, 200, `"stage":"pay"`)
	for range 3 {
		l.checkPaid(t.Context())
	}
	if licenseType() != "Enterprise" || e.restarts.Load() != 1 || fileExists(LicenseOrderPath) {
		t.Fatal("the paid license is not turned on")
	}
	// the page that was still open finds it active
	e.order(t, "check", nil, 200, `"active":true`)
}
