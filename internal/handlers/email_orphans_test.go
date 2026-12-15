package handlers

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// orphanFixture: info@x.com has an account, old@x.com and sales@gone.com are folders without one, plus things that must never be listed
func orphanFixture(t *testing.T) string {
	mail := emailRoutingFixture(t)
	resetEmailOrphansCache()
	t.Cleanup(resetEmailOrphansCache)
	for _, d := range []string{"x.com/info/cur", "x.com/old/cur", "gone.com/sales/new", "x.com/.hidden", "lost+found/a"} {
		os.MkdirAll(filepath.Join(mail, d), 0o755)
	}
	os.WriteFile(filepath.Join(mail, "x.com/old/cur/1.mail"), []byte("0123456789"), 0o644)
	outside := t.TempDir()
	os.WriteFile(filepath.Join(outside, "keep"), []byte("x"), 0o644)
	os.Symlink(outside, filepath.Join(mail, "x.com", "link"))
	os.Symlink(outside, filepath.Join(mail, "evil.com"))
	return mail
}

func orphanEmails(list []emailOrphan) string {
	var s []string
	for _, o := range list {
		s = append(s, o.Email)
	}
	return strings.Join(s, " ")
}

func TestFindEmailOrphans(t *testing.T) {
	mail := orphanFixture(t)
	got := findEmailOrphans(mail, emailAccountsFromFile(), true)
	if orphanEmails(got) != "old@x.com sales@gone.com" {
		t.Fatalf("got %q", orphanEmails(got))
	}
	if got[0].Bytes != 10 || got[0].Modified.IsZero() {
		t.Fatalf("size/mtime of old@x.com: %d %v", got[0].Bytes, got[0].Modified)
	}
	// an account list that couldn't be read must not turn every mailbox into an orphan
	if n := len(findEmailOrphans(mail, nil, false)); n != 0 {
		t.Fatalf("no accounts should list nothing, got %d", n)
	}
}

func TestDeleteEmailOrphans(t *testing.T) {
	mail := orphanFixture(t)
	e := &Emails{}
	post := func(body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		e.ServeDeleteEmailOrphans(w, httptest.NewRequest("POST", "/emails/api/orphan-delete", strings.NewReader(body)))
		return w
	}

	if w := post(`{"emails":["old@x.com"]}`); w.Code != 200 {
		t.Fatalf("delete old@x.com: %d %s", w.Code, w.Body)
	}
	if _, err := os.Stat(filepath.Join(mail, "x.com/old")); !os.IsNotExist(err) {
		t.Fatal("old@x.com is still there")
	}

	// an address with an account, a symlink, a made up path: all refused, all left alone
	for _, bad := range []string{"info@x.com", "link@x.com", "../../etc@x.com", "sales@evil.com"} {
		if w := post(`{"emails":["` + bad + `"]}`); w.Code == 200 {
			t.Fatalf("%s should be refused: %s", bad, w.Body)
		}
	}
	if _, err := os.Stat(filepath.Join(mail, "x.com/info/cur")); err != nil {
		t.Fatal("info@x.com was deleted")
	}
	if _, err := os.Lstat(filepath.Join(mail, "x.com/link")); err != nil {
		t.Fatal("the symlink was removed")
	}

	// an account created after the page loaded keeps its emails
	os.WriteFile(EmailsAccountsFile, []byte("info@x.com|x\nsales@gone.com|x\n"), 0o644)
	if w := post(`{"emails":["sales@gone.com"]}`); w.Code == 200 {
		t.Fatalf("sales@gone.com has an account now: %s", w.Body)
	}
	if _, err := os.Stat(filepath.Join(mail, "gone.com/sales")); err != nil {
		t.Fatal("sales@gone.com was deleted")
	}

	if w := post(`{"emails":[]}`); w.Code != 400 {
		t.Fatalf("empty list: %d", w.Code)
	}
}

// with email_storage_location=user_dir the mail is in /home/<ctx>/mail/<domain>, the delete stays inside that home
func TestEmailOrphansUserDir(t *testing.T) {
	emailRoutingFixture(t)
	resetEmailOrphansCache()
	t.Cleanup(resetEmailOrphansCache)
	homes := t.TempDir()
	orig := emailHomesGlob
	emailHomesGlob = filepath.Join(homes, "*", "mail")
	t.Cleanup(func() { emailHomesGlob = orig })
	os.MkdirAll(filepath.Join(homes, "ctx1", "mail", "y.com", "old", "cur"), 0o755)

	got := findEmailOrphans("user_dir", emailAccountsFromFile(), false)
	if len(got) != 1 || got[0].Email != "old@y.com" || got[0].Root != filepath.Join(homes, "ctx1") || got[0].Rel != filepath.Join("mail", "y.com", "old") {
		t.Fatalf("got %+v", got)
	}
}

func TestFmtOrphanSize(t *testing.T) {
	for b, want := range map[int64]string{0: "0 B", 512: "512 B", 2048: "2.0 KB", 4 << 30: "4.0 GB"} {
		if got := fmtOrphanSize(b); got != want {
			t.Errorf("%d: got %q, want %q", b, got, want)
		}
	}
}

func TestEmailBulkRouteDelete(t *testing.T) {
	var call *BulkCall
	call, _ = emailAccountsBulkRoute("delete", "1", "a@x.com")
	if call == nil || call.JSON.(map[string]any)["delete_emails"] != true {
		t.Fatalf("delete with the checkbox: %+v", call)
	}
	call, _ = emailAccountsBulkRoute("delete", "0", "a@x.com")
	if call == nil || call.JSON.(map[string]any)["delete_emails"] != false {
		t.Fatalf("delete without the checkbox: %+v", call)
	}
}
