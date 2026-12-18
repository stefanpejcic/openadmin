package handlers

import (
	"net/http/httptest"
	"testing"
)

func TestRedirectAfterSave(t *testing.T) {
	rec := httptest.NewRecorder()
	if !redirectAfterSave(rec, httptest.NewRequest("POST", "/settings/modules?type=plugin", nil)) {
		t.Fatal("a saved form should redirect")
	}
	if loc := rec.Header().Get("Location"); rec.Code != 303 || loc != "/settings/modules?type=plugin" {
		t.Fatalf("got %d to %q", rec.Code, loc)
	}
	if rec := httptest.NewRecorder(); redirectAfterSave(rec, httptest.NewRequest("POST", "/settings/general?output=json", nil)) {
		t.Fatal("output=json keeps its json answer")
	}
}
