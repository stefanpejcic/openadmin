package handlers

import (
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
)

func TestHSTSToggleNeedsValidCert(t *testing.T) {
	origFetch := caddyConfigFetch
	caddyConfigFetch = func() ([]byte, error) { return nil, os.ErrNotExist }
	resetCaddyTLSIndexCache()
	t.Cleanup(func() { caddyConfigFetch = origFetch; resetCaddyTLSIndexCache() })

	const auto, custom, none = "tls { on_demand }\nreverse_proxy x", "tls /x/fullchain.pem /x/key.pem\nreverse_proxy x", "reverse_proxy x"
	day := 24 * time.Hour
	cases := []struct {
		name, domain, conf, certFile string
		left                         time.Duration
		action, want                 string // want "" means it got as far as running opencli
	}{
		{"no ssl", "a.com", none, "", 0, "On", "HSTS needs SSL on the domain first."},
		{"not issued", "a.com", auto, "", 0, "On", "not issued yet"},
		{"expired", "a.com", auto, "acme-v02.api.letsencrypt.org-directory/a.com/a.com.crt", -day, "On", "has expired"},
		{"expired custom", "a.com", custom, "custom/a.com/fullchain.pem", -day, "On", "has expired"},
		{"onion", "abc.onion", none, "", 0, "On", "Not available for .onion domains."},
		{"valid", "a.com", auto, "acme-v02.api.letsencrypt.org-directory/a.com/a.com.crt", 60 * day, "On", ""},
		{"expiring soon", "a.com", auto, "acme-v02.api.letsencrypt.org-directory/a.com/a.com.crt", 5 * day, "On", ""},
		{"valid custom", "a.com", custom, "custom/a.com/fullchain.pem", 60 * day, "On", ""},
		{"turning off is never blocked", "a.com", auto, "", 0, "Off", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			db, _, err := sqlmock.New()
			if err != nil {
				t.Fatal(err)
			}
			defer db.Close()
			t.Setenv("PATH", t.TempDir()) // never the real opencli
			withScratchCaddyDomainsDir(t)
			ssl := withScratchSSLBaseDir(t)
			if err := os.WriteFile(filepath.Join(CaddyDomainsConfDir, c.domain+".conf"), []byte(c.conf), 0o644); err != nil {
				t.Fatal(err)
			}
			if c.certFile != "" {
				writeTestCert(t, filepath.Join(ssl, c.certFile), time.Now().Add(c.left))
			}
			srv, client := newDomainsTestServer(t, &Domains{MySQL: db}, "admin")
			resp, err := client.PostForm(srv.URL+"/domains/hsts/toggle", url.Values{"domain_name": {c.domain}, "hsts_action": {c.action}})
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			blocked := strings.Contains(string(body), "HSTS not enabled for")
			if c.want == "" {
				if blocked || !strings.Contains(string(body), "able HSTS for domain") {
					t.Fatalf("should have reached opencli, got %s", truncate(string(body)))
				}
			} else if !blocked || !strings.Contains(string(body), c.want) {
				t.Fatalf("want %q, got %s", c.want, truncate(string(body)))
			}
		})
	}
}

func TestHSTSToggleGrayedOutWithoutCert(t *testing.T) {
	db, mock, err := sqlmock.New(sqlmock.QueryMatcherOption(sqlmock.QueryMatcherRegexp))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mock.MatchExpectationsInOrder(false)
	mock.ExpectQuery("(?i)from domains").WillReturnRows(sqlmock.NewRows(
		[]string{"domain_id", "docroot", "domain_url", "php_version", "username"}).
		AddRow(1, "/var/www/html/a", "nocert.com", "8.3", "alice").
		AddRow(2, "/var/www/html/b", "hascert.com", "8.3", "alice"))
	withScratchCaddyDomainsDir(t)
	ssl := withScratchSSLBaseDir(t)
	for _, d := range []string{"nocert.com", "hascert.com"} {
		if err := os.WriteFile(filepath.Join(CaddyDomainsConfDir, d+".conf"), []byte("tls { on_demand }\nreverse_proxy x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeTestCert(t, filepath.Join(ssl, "acme-v02.api.letsencrypt.org-directory/hascert.com/hascert.com.crt"), time.Now().Add(60*24*time.Hour))

	srv, client := newDomainsTestServer(t, &Domains{MySQL: db}, "admin")
	resp, err := client.Get(srv.URL + "/domains")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	button := func(domain string) string {
		_, rest, ok := strings.Cut(string(body), `action="/domains/hsts/toggle"`)
		for ok && !strings.Contains(strings.SplitN(rest, "</form>", 2)[0], `value="`+domain+`"`) {
			_, rest, ok = strings.Cut(rest, `action="/domains/hsts/toggle"`)
		}
		if !ok {
			t.Fatalf("no HSTS toggle for %s in %s", domain, truncate(string(body)))
		}
		_, b, _ := strings.Cut(strings.SplitN(rest, "</form>", 2)[0], "<button")
		return strings.SplitN(b, `role="switch"`, 2)[0]
	}
	if b := button("nocert.com"); !strings.Contains(b, "\n                        disabled\n") || !strings.Contains(b, "the certificate is not issued yet.") {
		t.Fatalf("nocert.com should be disabled with the reason: %s", b)
	}
	if b := button("hascert.com"); strings.Contains(b, "\n                        disabled\n") || !strings.Contains(b, "Click to enable HSTS") {
		t.Fatalf("hascert.com should be enabled: %s", b)
	}
}
