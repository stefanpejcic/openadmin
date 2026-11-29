package server

import (
	"bytes"
	"crypto/tls"
	"io"
	"log"
	"os"
	"path/filepath"
	"testing"
)

func leafOf(t *testing.T, certFile, keyFile string) []byte {
	t.Helper()
	c, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	return c.Certificate[0]
}

func TestCertReloaderPicksUpNewCertWithoutRestart(t *testing.T) {
	orig := certRecheckInterval
	certRecheckInterval = 0
	t.Cleanup(func() { certRecheckInterval = orig })

	aCert, aKey := generateSelfSignedCert(t, t.TempDir())
	bCert, bKey := generateSelfSignedCert(t, t.TempDir())
	cur := [2]string{aCert, aKey}
	have := true
	source := func() (string, string, bool) { return cur[0], cur[1], have }

	r, err := newCertReloader(aCert, aKey, source, log.New(io.Discard, "", 0))
	if err != nil {
		t.Fatal(err)
	}
	got := func() []byte {
		c, err := r.GetCertificate(nil)
		if err != nil || c == nil {
			t.Fatalf("GetCertificate: %v", err)
		}
		return c.Certificate[0]
	}
	if !bytes.Equal(got(), leafOf(t, aCert, aKey)) {
		t.Fatal("expected the first cert")
	}

	// custom cert set from the SSL page: another pair of files
	cur = [2]string{bCert, bKey}
	if !bytes.Equal(got(), leafOf(t, bCert, bKey)) {
		t.Fatal("expected the switched-to cert")
	}

	// renewal in place: same paths, new content
	cCert, cKey := generateSelfSignedCert(t, t.TempDir())
	copyFile(t, cCert, bCert)
	copyFile(t, cKey, bKey)
	future := modTime(bCert).Add(2e9)
	os.Chtimes(bCert, future, future)
	os.Chtimes(bKey, future, future)
	if !bytes.Equal(got(), leafOf(t, cCert, cKey)) {
		t.Fatal("expected the renewed cert")
	}

	// a broken pair keeps serving the last good cert
	badDir := t.TempDir()
	badCert, badKey := filepath.Join(badDir, "fullchain.pem"), filepath.Join(badDir, "key.pem")
	os.WriteFile(badCert, []byte("not a cert"), 0o644)
	os.WriteFile(badKey, []byte("not a key"), 0o644)
	cur = [2]string{badCert, badKey}
	if !bytes.Equal(got(), leafOf(t, cCert, cKey)) {
		t.Fatal("a broken cert must not replace the working one")
	}

	// no cert anywhere: keep the last one instead of failing handshakes
	have = false
	if !bytes.Equal(got(), leafOf(t, cCert, cKey)) {
		t.Fatal("expected the last good cert when the source has none")
	}
}

func copyFile(t *testing.T, from, to string) {
	t.Helper()
	b, err := os.ReadFile(from)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(to, b, 0o644); err != nil {
		t.Fatal(err)
	}
}
