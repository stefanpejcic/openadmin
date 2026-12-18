package handlers

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestTrackArgsScope(t *testing.T) {
	join := func(s *resellerScope, q string) (string, bool) {
		v, _ := url.ParseQuery(q)
		args, _, _, ok := trackArgs(s, v)
		return strings.Join(args, " "), ok
	}
	tail := " --limit=50 --offset=0"
	if got, ok := join(nil, ""); !ok || got != "email-track list --json --all"+tail {
		t.Fatalf("admin: %s", got)
	}
	if got, ok := join(nil, "user=bob&per_page=9999&page=2"); !ok || got != "email-track list --json --user=bob --limit=500 --offset=500" {
		t.Fatalf("admin, one user: %s", got)
	}
	s := &resellerScope{Reseller: "r", users: map[string]bool{"ana": true, "SUSPENDED_20261218000000_zoe": true}}
	if got, ok := join(s, ""); !ok || got != "email-track list --json --user=ana,zoe"+tail {
		t.Fatalf("reseller: %s", got)
	}
	if got, ok := join(s, "user=zoe"); !ok || got != "email-track list --json --user=zoe"+tail {
		t.Fatalf("own suspended user: %s", got)
	}
	for _, q := range []string{"user=bob", "user=ana,bob", "user=--all", "user=SUSPENDED_20261218000000_bob"} {
		if got, ok := join(s, q); ok {
			t.Fatalf("%s is not theirs: %s", q, got)
		}
	}
	// nobody must never turn into everybody
	if got, ok := join(&resellerScope{Reseller: "r"}, ""); ok {
		t.Fatalf("reseller without users: %s", got)
	}
}

func TestServeTrackJSON(t *testing.T) {
	orig := trackRun
	t.Cleanup(func() { trackRun = orig })
	trackRun = func(context.Context, ...string) ([]byte, error) {
		return []byte(`{"days":10,"total":120,"counts":{"delivered":120},"rows":[{"user":"ana","id":"x"}]}`), nil
	}
	rec := httptest.NewRecorder()
	(&Emails{}).ServeTrack(rec, httptest.NewRequest("GET", "/emails/track?output=json", nil))
	var out struct {
		Pages  int
		Emails []struct{ User string }
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || out.Pages != 3 || len(out.Emails) != 1 || out.Emails[0].User != "ana" {
		t.Fatalf("%v %s", err, rec.Body.String())
	}
}
