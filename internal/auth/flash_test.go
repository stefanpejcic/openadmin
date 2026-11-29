package auth

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// a command's whole stderr used to overflow the session cookie, Save failed and the flash was lost
func TestAddFlashLongMessageSurvivesTheCookie(t *testing.T) {
	mgr := NewManager("test-secret", false)
	rec := httptest.NewRecorder()
	if err := AddFlash(rec, httptest.NewRequest("POST", "/", nil), mgr, strings.Repeat("é", 6000), "error"); err != nil {
		t.Fatalf("AddFlash: %v", err)
	}
	cookies := rec.Result().Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected the session cookie to be set")
	}
	req := httptest.NewRequest("GET", "/", nil)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	flashes := PopFlashes(httptest.NewRecorder(), req, mgr)
	if len(flashes) != 1 || len(flashes[0].Message) > maxFlashLen+len("…") || !strings.HasSuffix(flashes[0].Message, "…") {
		t.Fatalf("expected one shortened flash, got %d flashes", len(flashes))
	}
	if !strings.HasPrefix(flashes[0].Message, "éé") || strings.ContainsRune(flashes[0].Message, '�') {
		t.Fatal("the message must be cut on a character boundary")
	}
}
