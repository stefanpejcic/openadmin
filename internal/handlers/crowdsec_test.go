package handlers

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"openadmin/internal/auth"
)

const crowdsecTestDecisions = `[{"created_at":"2026-11-30T11:55:00Z","kind":"cscli","scenario":"blocked from OpenAdmin","events_count":1,
"source":{"value":"203.0.113.90"},"decisions":[{"duration":"1h","origin":"cscli","scenario":"blocked from OpenAdmin","type":"ban","value":"203.0.113.90"}]},
{"created_at":"2026-11-30T11:50:19Z","scenario":"crowdsecurity/http-probing","events_count":12,
"source":{"value":"203.0.113.77","cn":"NL","as_name":"Example Net"},
"decisions":[{"duration":"3h59m12.5s","origin":"crowdsec","scenario":"crowdsecurity/http-probing","type":"ban","value":"203.0.113.77"},
{"duration":"-2m3s","origin":"cscli","scenario":"old","type":"ban","value":"203.0.113.78"}]}]`

const crowdsecTestMetrics = `{"decisions":{"crowdsecurity/ssh-bf":{"crowdsec":{"ban":1}},"ssh:bruteforce":{"CAPI":{"ban":14996}},"http:scan":{"CAPI":{"ban":3200}},"firehol_cybercrime":{"lists":{"ban":40}}}}`

// fakeCrowdsec records every command and answers the ones the page reads
func fakeCrowdsec(t *testing.T, status string, fail bool) *[]string {
	t.Helper()
	calls := []string{}
	orig := crowdsecRun
	crowdsecRun = func(ctx context.Context, name string, args ...string) (string, error) {
		line := name + " " + strings.Join(args, " ")
		calls = append(calls, line)
		switch {
		case strings.HasPrefix(line, "opencli crowdsec status"):
			return status, nil
		case strings.HasPrefix(line, "cscli decisions list"), strings.HasPrefix(line, "cscli alerts list"):
			return crowdsecTestDecisions, nil
		case strings.HasPrefix(line, "cscli metrics show decisions"):
			return crowdsecTestMetrics, nil
		}
		if fail {
			return "", errors.New("exit status 1")
		}
		return "", nil
	}
	t.Cleanup(func() { crowdsecRun = orig })
	return &calls
}

func crowdsecPost(t *testing.T, form url.Values) (string, bool) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPost, "/security/crowdsec", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.RemoteAddr = "198.51.100.9:4444"
	_ = r.ParseForm()
	return (&CrowdSec{}).action(r.Context(), r)
}

func TestCrowdsecBansSkipExpiredAndTrimScenario(t *testing.T) {
	fakeCrowdsec(t, `{}`, false)
	bans := crowdsecBans(context.Background())
	// manual ban plus the detected one, the expired one is dropped, newest first
	if len(bans) != 2 || bans[0].Origin != "cscli" || bans[0].IP != "203.0.113.90" {
		t.Fatalf("want the manual and the detected ban, got %+v", bans)
	}
	b := bans[1]
	if b.IP != "203.0.113.77" || b.Reason != "http-probing" || b.Expires != "3h 59m" || b.Country != "NL" || b.Created != "2026-11-30 11:50" {
		t.Fatalf("unexpected ban: %+v", b)
	}
}

func TestCrowdsecAlertsMarkBanned(t *testing.T) {
	fakeCrowdsec(t, `{}`, false)
	alerts := crowdsecAlerts(context.Background())
	if len(alerts) != 1 || !alerts[0].Banned || alerts[0].Events != 12 || alerts[0].Network != "Example Net" {
		t.Fatalf("unexpected alerts: %+v", alerts)
	}
}

func TestCrowdsecBanBuildsCommand(t *testing.T) {
	calls := fakeCrowdsec(t, `{}`, false)
	msg, ok := crowdsecPost(t, url.Values{"action": {"ban"}, "ip": {"203.0.113.0/24"}, "duration": {"7d"}, "reason": {"spam; rm -rf $(x)"}})
	if !ok {
		t.Fatalf("ban failed: %s", msg)
	}
	want := "cscli decisions add --range 203.0.113.0/24 --duration 168h --reason spam rm -rf x"
	if len(*calls) != 1 || (*calls)[0] != want {
		t.Fatalf("got %q, want %q", *calls, want)
	}
}

func TestCrowdsecBanRejectsBadInput(t *testing.T) {
	calls := fakeCrowdsec(t, `{}`, false)
	orig := crowdsecServerIPs
	crowdsecServerIPs = func() []net.IP { return []net.IP{net.ParseIP("192.0.2.10")} }
	t.Cleanup(func() { crowdsecServerIPs = orig })
	for _, ip := range []string{"", "not-an-ip", "203.0.113.5; id", "--all", "198.51.100.9", "198.51.100.0/24",
		"0.0.0.0/0", "::/0", "203.0.0.0/8", "2001:db8::/16", "127.0.0.1", "127.0.0.0/8", "::1", "10.0.0.5", "172.16.0.0/16",
		"192.168.1.5", "169.254.1.1", "0.0.0.0", "fd00::1", "192.0.2.10", "192.0.2.0/24"} {
		if msg, ok := crowdsecPost(t, url.Values{"action": {"ban"}, "ip": {ip}}); ok {
			t.Fatalf("ban of %q went through: %s", ip, msg)
		}
	}
	if _, ok := crowdsecPost(t, url.Values{"action": {"unban"}, "ip": {"--all"}}); ok {
		t.Fatal("unban --all went through")
	}
	if _, ok := crowdsecPost(t, url.Values{"action": {"sharing"}, "sharing": {"maybe"}}); ok {
		t.Fatal("bad sharing value went through")
	}
	if len(*calls) != 0 {
		t.Fatalf("no command should run for rejected input, got %q", *calls)
	}
}

func TestCrowdsecActionsReportFailure(t *testing.T) {
	fakeCrowdsec(t, `{}`, true)
	for _, form := range []url.Values{
		{"action": {"unban"}, "ip": {"203.0.113.77"}},
		{"action": {"sharing"}, "sharing": {"off"}},
		{"action": {"start"}},
		{"action": {"refresh"}},
		{"action": {"nope"}},
	} {
		if msg, ok := crowdsecPost(t, form); ok {
			t.Fatalf("%v should fail, got %q", form, msg)
		}
	}
}

func TestCrowdsecStatusParsesOpencliJSON(t *testing.T) {
	fakeCrowdsec(t, `{"installed":true,"running":true,"bouncer_running":false,"registered":true,"sharing":false,"version":"1.8.2","blocked_local":3,"blocked_community":15000}`, false)
	st := crowdsecStatus(context.Background())
	if !st.Installed || !st.Running || st.BouncerRunning || st.Sharing || st.Version != "1.8.2" || st.BlockedLocal != 3 || st.BlockedCommunity != 15000 {
		t.Fatalf("unexpected status: %+v", st)
	}
}

func TestCrowdsecLeft(t *testing.T) {
	for in, want := range map[string]string{"3h59m12.5s": "3h 59m", "45s": "under a minute", "12m3s": "12m", "167h59m": "6d 23h", "-5s": "expired", "junk": "junk"} {
		if got := crowdsecLeft(in); got != want {
			t.Errorf("crowdsecLeft(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestServeCrowdSecRendersPage(t *testing.T) {
	fakeCrowdsec(t, `{"installed":true,"running":true,"bouncer_running":true,"registered":true,"sharing":true,"version":"1.8.2","blocked_local":1,"blocked_community":15000}`, false)
	cs := &CrowdSec{Sessions: auth.NewManager("test-secret", false)}
	rec := httptest.NewRecorder()
	cs.ServeCrowdSec(rec, httptest.NewRequest(http.MethodGet, "/security/crowdsec", nil))
	body := rec.Body.String()
	for _, want := range []string{"Blocked now", "203.0.113.77", "http-probing", "3h 59m", "15000", "Recent detections", `name="action" value="unban"`, "What the CrowdSec lists block", "ssh:bruteforce", "14996"} {
		if !strings.Contains(body, want) {
			t.Errorf("page is missing %q", want)
		}
	}
	if strings.Contains(body, "is not running") {
		t.Error("page shows a not running warning while everything runs")
	}
}

func TestServeCrowdSecNotInstalledOffersInstall(t *testing.T) {
	fakeCrowdsec(t, `{"installed":false}`, false)
	cs := &CrowdSec{Sessions: auth.NewManager("test-secret", false)}
	rec := httptest.NewRecorder()
	cs.ServeCrowdSec(rec, httptest.NewRequest(http.MethodGet, "/security/crowdsec", nil))
	body := rec.Body.String()
	if !strings.Contains(body, "/security/crowdsec/install") || strings.Contains(body, "Blocked now") {
		t.Fatal("not installed page should only offer the install")
	}
}

func TestServeCrowdSecStoppedShowsStart(t *testing.T) {
	fakeCrowdsec(t, `{"installed":true,"running":false,"bouncer_running":false,"sharing":true,"version":"1.8.2"}`, false)
	cs := &CrowdSec{Sessions: auth.NewManager("test-secret", false)}
	rec := httptest.NewRecorder()
	cs.ServeCrowdSec(rec, httptest.NewRequest(http.MethodGet, "/security/crowdsec", nil))
	if body := rec.Body.String(); !strings.Contains(body, "CrowdSec is not running") || !strings.Contains(body, `name="action" value="start"`) {
		t.Fatal("stopped page should offer to start CrowdSec")
	}
}

func TestCrowdsecBanChecksSocketAddressBehindFakedHeader(t *testing.T) {
	calls := fakeCrowdsec(t, `{}`, false)
	form := url.Values{"action": {"ban"}, "ip": {"198.51.100.9"}}
	r := httptest.NewRequest(http.MethodPost, "/security/crowdsec", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("X-Forwarded-For", "203.0.113.200")
	r.RemoteAddr = "198.51.100.9:4444"
	_ = r.ParseForm()
	if msg, ok := (&CrowdSec{}).action(r.Context(), r); ok || len(*calls) != 0 {
		t.Fatalf("ban of the admin's own socket address went through: %s %q", msg, *calls)
	}
}

func TestCrowdsecUnbanOnlyDeletesLocalDecisions(t *testing.T) {
	calls := fakeCrowdsec(t, `{}`, false)
	msg, ok := crowdsecPost(t, url.Values{"action": {"unban"}, "ip": {"203.0.113.77"}})
	if !ok {
		t.Fatalf("unban failed: %s", msg)
	}
	want := []string{
		"cscli decisions delete --ip 203.0.113.77 --origin crowdsec",
		"cscli decisions delete --ip 203.0.113.77 --origin cscli",
	}
	if strings.Join(*calls, "|") != strings.Join(want, "|") {
		t.Fatalf("got %q, want %q", *calls, want)
	}
}

func TestCrowdsecListCountsOnlyPulledLists(t *testing.T) {
	fakeCrowdsec(t, "", false)
	got := crowdsecListCounts(context.Background())
	want := []CrowdSecListCount{
		{Reason: "ssh:bruteforce", Source: "Community blocklist", Count: 14996},
		{Reason: "http:scan", Source: "Community blocklist", Count: 3200},
		{Reason: "firehol_cybercrime", Source: "Subscribed blocklist", Count: 40},
	}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("row %d: got %v, want %v", i, got[i], want[i])
		}
	}
}
