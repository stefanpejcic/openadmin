package handlers

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestServeSearchEmails(t *testing.T) {
	orig := EmailsAccountsFile
	EmailsAccountsFile = filepath.Join(t.TempDir(), "postfix-accounts.cf")
	t.Cleanup(func() { EmailsAccountsFile = orig })
	os.WriteFile(EmailsAccountsFile, []byte("info@a.com|{SHA512-CRYPT}x\nsales@b.com|{SHA512-CRYPT}y\nbob@info.org|{SHA512-CRYPT}z\n"), 0o600)

	e := &Emails{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /search/emails/{query}", e.ServeSearchEmails)

	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, httptest.NewRequest("GET", "/search/emails/INFO", nil))
	var rows [][]string
	if err := json.Unmarshal(rec.Body.Bytes(), &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 || rows[0][0] != "bob@info.org" || rows[1][0] != "info@a.com" {
		t.Fatalf("got %v", rows)
	}
}
