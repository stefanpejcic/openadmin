package handlers

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openadmin/internal/auth"
)

const didJSON = `{"minutes":10,"requests":4966,"refused":4860,"bytes":2048,"partial":true,"guess":"Looks like password guessing on the WordPress login of example.com.","sites":[{"domain":"example.com","user":"john","requests":4712},{"domain":"example.net","user":"","requests":254}],"paths":[{"path":"POST /wp-login.php","domain":"example.com","requests":4102,"status":403}],"agents":[{"name":"python-requests/2.32","requests":4966}]}`

func trafficView(t *testing.T, line string) notifView {
	t.Helper()
	n := parseNotification(line)
	if n.Details == nil {
		t.Fatal("details not read")
	}
	return newNotifView(n, notificationSettingKey(n))
}

func TestTrafficDetails(t *testing.T) {
	old := firewallCommandAvailableRun
	firewallCommandAvailableRun = func(string) bool { return true }
	defer func() { firewallCommandAvailableRun = old }()
	now := time.Now().Format(notificationTimeFormat)
	head := `{"id":"ab","time":"` + now + `","status":"unread","severity":"warning","category":"traffic","source":"sentinel",`

	v := trafficView(t, head+`"title":"High traffic from 203.0.113.99","message":"203.0.113.99 (port 443: 812 conns | domains: example.com)","details":{"reported":{},"did":{"203.0.113.99":`+didJSON+`}}}`)
	if v.Value != "812" || !strings.Contains(v.Text, "password guessing") || v.Stats[0].Text != "4,966+" || len(v.Groups) != 3 {
		t.Fatalf("%+v", v)
	}
	if s := v.Groups[0].Items[0]; s.Href != "/domains/log/example.com?ip=203.0.113.99" || s.Text != "john · 4,712 requests" {
		t.Errorf("%+v", s)
	}
	if v.BlockIP != "203.0.113.99" {
		t.Error("no block button")
	}
	v = trafficView(t, head+`"title":"High traffic from 203.0.113.99","message":"203.0.113.99 (port 443: 812 conns | domains: example.com | blocked for 60 min)","details":{"did":{"203.0.113.99":`+didJSON+`}}}`)
	if v.Note != "From 203.0.113.99 · port 443 · blocked for 60 min" || len(v.Items) != 0 {
		t.Errorf("%q %+v", v.Note, v.Items)
	}
	if v.BlockIP != "" {
		t.Error("it is blocked already")
	}
	v = trafficView(t, head+`"title":"High traffic from 2 IPs","message":"203.0.113.99 (port 443: 812 conns)\n198.51.100.4 (port 443: 300 conns)","details":{"did":{"203.0.113.99":`+didJSON+`}}}`)
	if len(v.Items) != 2 || v.Items[0].Sub == "" || v.Items[1].Sub != "" || v.BlockIP != "" || len(v.Groups) != 0 {
		t.Errorf("%+v", v)
	}
	v = trafficView(t, head+`"title":"Possible SYN flood","message":"Port 443: 1240 connections in SYN_RECV state.","details":{"kind":"syn","traffic":{"addresses":1180,"sources":[{"ip":"198.51.100.23","count":14}],"cookies":true,"working":212,"guess":"They are fake."}}}`)
	if v.Stats[0].Text != "1,180" || v.Stats[1].Text != "On" || !strings.Contains(v.Text, "They are fake.") || v.Groups[0].Items[0].Text != "14 half-open" {
		t.Errorf("%+v", v)
	}
	v = trafficView(t, head+`"title":"High total connections","message":"5410 total connections on ports 80/443","details":{"kind":"traffic","traffic":`+strings.TrimSuffix(didJSON, "}")+`,"addresses":2914,"sources":[{"ip":"203.0.113.99","count":812}]}}}`)
	if len(v.Groups) != 3 || v.Groups[0].Items[0].Href != "/domains/log/example.com" || v.Groups[1].Title != "Most connections from" {
		t.Errorf("%+v", v)
	}
}

func TestBlockIPFromNotification(t *testing.T) {
	oldLog, oldCSF, oldRun := NotificationsLogPath, firewallCommandAvailableRun, notifBlockRun
	defer func() { NotificationsLogPath, firewallCommandAvailableRun, notifBlockRun = oldLog, oldCSF, oldRun }()
	NotificationsLogPath = filepath.Join(t.TempDir(), "n.log")
	line := `{"id":"ab","time":"2026-12-30 10:00:00","status":"unread","severity":"warning","title":"High traffic from 2 IPs","message":"203.0.113.99 (port 443: 812 conns)\n10.0.0.5 (port 443: 300 conns)"}`
	if err := os.WriteFile(NotificationsLogPath, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	firewallCommandAvailableRun = func(string) bool { return true }
	var got []string
	notifBlockRun = func(ip string) error { got = append(got, ip); return nil }
	n := &Notifications{Sessions: auth.NewManager("test-secret", false)}
	post := func(ip, from string) {
		r := httptest.NewRequest(http.MethodPost, "/notifications/block_ip/1", strings.NewReader(url.Values{"id": {"ab"}, "ip": {ip}}.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		r.RemoteAddr = from + ":1234"
		r.SetPathValue("line_number", "1")
		n.HandleBlockIP(httptest.NewRecorder(), r)
	}
	post("198.51.100.1", "192.0.2.1")    // not in the alert
	post("10.0.0.5", "192.0.2.1")        // private
	post("203.0.113.99", "203.0.113.99") // the admin
	post("203.0.113.99; id", "192.0.2.1")
	if got != nil {
		t.Fatalf("blocked %v", got)
	}
	post("203.0.113.99", "192.0.2.1")
	if len(got) != 1 || got[0] != "203.0.113.99" {
		t.Fatalf("blocked %v", got)
	}
}
