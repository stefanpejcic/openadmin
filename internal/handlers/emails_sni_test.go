package handlers

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestEmailConnectionInfoSNI(t *testing.T) {
	dir := t.TempDir()
	origEnv, origList, origMX, origHost := EmailsMailserverEnvFile, emailsSNIList, emailsMXIPs, emailsHostIPs
	t.Cleanup(func() {
		EmailsMailserverEnvFile, emailsSNIList, emailsMXIPs, emailsHostIPs = origEnv, origList, origMX, origHost
		emailsMXCache.m = map[string]emailsMXEntry{}
	})
	EmailsMailserverEnvFile = filepath.Join(dir, "mailserver.env")
	emailsSNIList = filepath.Join(dir, "sni.list")
	os.WriteFile(EmailsMailserverEnvFile, []byte("OVERRIDE_HOSTNAME=server.example.net\nSSL_TYPE=manual\n"), 0o644)
	os.WriteFile(emailsSNIList, []byte("example.com\nelsewhere.com\n"), 0o644)
	emailsHostIPs = func(string) []string { return []string{"203.0.113.9"} }
	emailsMXIPs = func(d string) ([]string, error) {
		switch d {
		case "example.com":
			return []string{"203.0.113.9"}, nil
		case "elsewhere.com":
			return []string{"192.0.2.1"}, nil
		}
		return nil, errors.New("no such host")
	}

	cases := map[string]string{
		"info@example.com":   "mail.example.com",
		"info@elsewhere.com": "server.example.net",
		"info@notlisted.com": "server.example.net",
	}
	for addr, want := range cases {
		if got := emailConnectionInfo(addr, "198.51.100.7"); got.Host != want || !got.SSL {
			t.Errorf("%s: host %q ssl %v, want %q", addr, got.Host, got.SSL, want)
		}
	}

	// no TLS on the mailserver, no mail.<domain> either
	os.WriteFile(EmailsMailserverEnvFile, []byte("OVERRIDE_HOSTNAME=\nSSL_TYPE=\n"), 0o644)
	if got := emailConnectionInfo("info@example.com", "198.51.100.7"); got.Host != "198.51.100.7" || got.SSL {
		t.Errorf("no tls: %+v", got)
	}
}
