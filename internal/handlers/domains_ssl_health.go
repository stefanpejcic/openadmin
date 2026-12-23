// This file computes per-domain SSL certificate health for the /domains
// list page (expired / expiring soon / missing / unreadable cert file), in
// addition to the existing automatic/custom/none classification in
// domains.go (readCaddyFileForDomain), which is left untouched.
//
// The authoritative source for *where a custom certificate actually lives*
// is Caddy's own live admin API config (it resolves the tls_connection_policy
// -> certificate_selection tag -> certificates.load_files path for us,
// which is more trustworthy than guessing). That call is local but still a
// network round trip, so it gets a hard 5s timeout and the result is cached
// for 5 minutes so a slow/unreachable Caddy admin API can't slow down every
// page load. If the call fails or times out, domain cert paths are instead
// guessed from the on-disk naming convention opencli itself uses
// (/etc/openpanel/caddy/ssl/<custom|acme-v02.api.letsencrypt.org-directory>/<domain>/...).
//
// Either way, once a candidate certificate path is known, it's read and
// parsed locally (crypto/x509) to determine actual expiry -- Caddy's config
// dump never contains that, live or not.
package handlers

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// sslBaseDir is where opencli stores/mirrors certificate files on the host.
var sslBaseDir = "/etc/openpanel/caddy/ssl"

// path Caddy uses for certs inside its container, swapped for sslBaseDir to read them from the host
var caddyCertContainerPrefix = "/data/caddy/certificates/"

// Caddy's local admin API, only the http and tls apps, that's enough to resolve cert paths
var caddyConfigAdminURL = "http://localhost:2019/config/apps"

// how long to wait on the admin API before using the on-disk names
const caddyConfigTimeout = 5 * time.Second

// a fetched or failed result is reused this long before /domains asks the admin API again
const caddyConfigCacheTTL = 5 * time.Minute

// sslExpiringSoonWindow is how far out "expiring soon" looks.
const sslExpiringSoonWindow = 14 * 24 * time.Hour

// swapped in tests so there's no real request
var caddyConfigFetch = func() ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), caddyConfigTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, caddyConfigAdminURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := caddyAdminHTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("caddy admin API returned status %d", resp.StatusCode)
	}
	return io.ReadAll(resp.Body)
}

// caddyAppsConfig is the subset of `GET /config/apps` this file cares about.
type caddyAppsConfig struct {
	HTTP struct {
		Servers map[string]struct {
			TLSConnectionPolicies []struct {
				Match []struct {
					SNI []string `json:"sni"`
				} `json:"match"`
				CertificateSelection struct {
					AnyTag []string `json:"any_tag"`
				} `json:"certificate_selection"`
			} `json:"tls_connection_policies"`
		} `json:"servers"`
	} `json:"http"`
	TLS struct {
		Automation struct {
			Policies []struct {
				OnDemand bool     `json:"on_demand"`
				Subjects []string `json:"subjects"`
			} `json:"policies"`
		} `json:"automation"`
		Certificates struct {
			LoadFiles []struct {
				Certificate string   `json:"certificate"`
				Tags        []string `json:"tags"`
			} `json:"load_files"`
		} `json:"certificates"`
	} `json:"tls"`
}

// caddyTLSIndex is the parsed, host-path-translated result of a config fetch.
type caddyTLSIndex struct {
	// lowercased SNI from tls_connection_policies to the cert path on the host
	customCertPaths map[string]string
	ok              bool
}

func translateCaddyCertPath(containerPath string) string {
	if rest, cut := strings.CutPrefix(containerPath, caddyCertContainerPrefix); cut {
		return filepath.Join(sslBaseDir, rest)
	}
	return containerPath
}

// fetchCaddyTLSIndex does one admin API call, ok false on any error means use the on-disk names
func fetchCaddyTLSIndex() caddyTLSIndex {
	body, err := caddyConfigFetch()
	if err != nil {
		return caddyTLSIndex{ok: false}
	}

	var cfg caddyAppsConfig
	if err := json.Unmarshal(body, &cfg); err != nil {
		return caddyTLSIndex{ok: false}
	}

	certByTag := map[string]string{}
	for _, lf := range cfg.TLS.Certificates.LoadFiles {
		for _, tag := range lf.Tags {
			certByTag[tag] = lf.Certificate
		}
	}

	customPaths := map[string]string{}
	for _, srv := range cfg.HTTP.Servers {
		for _, pol := range srv.TLSConnectionPolicies {
			if len(pol.CertificateSelection.AnyTag) == 0 {
				continue
			}
			certPath, ok := certByTag[pol.CertificateSelection.AnyTag[0]]
			if !ok {
				continue
			}
			hostPath := translateCaddyCertPath(certPath)
			for _, m := range pol.Match {
				for _, sni := range m.SNI {
					customPaths[strings.ToLower(sni)] = hostPath
				}
			}
		}
	}

	return caddyTLSIndex{customCertPaths: customPaths, ok: true}
}

var (
	caddyTLSIndexMu        sync.Mutex
	caddyTLSIndexCache     caddyTLSIndex
	caddyTLSIndexFetchedAt time.Time
)

// getCaddyTLSIndex refetches at most once per TTL, failures are cached too so a dead admin API isn't hit on every page load
func getCaddyTLSIndex() caddyTLSIndex {
	caddyTLSIndexMu.Lock()
	defer caddyTLSIndexMu.Unlock()

	if !caddyTLSIndexFetchedAt.IsZero() && time.Since(caddyTLSIndexFetchedAt) < caddyConfigCacheTTL {
		return caddyTLSIndexCache
	}

	caddyTLSIndexCache = fetchCaddyTLSIndex()
	caddyTLSIndexFetchedAt = time.Now()
	return caddyTLSIndexCache
}

// resetCaddyTLSIndexCache is for tests
func resetCaddyTLSIndexCache() {
	caddyTLSIndexMu.Lock()
	defer caddyTLSIndexMu.Unlock()
	caddyTLSIndexCache = caddyTLSIndex{}
	caddyTLSIndexFetchedAt = time.Time{}
}

// domainCertPath is the cert to check for the domain, "" for sslType none
func domainCertPath(domain, sslType string, idx caddyTLSIndex) string {
	switch sslType {
	case "custom":
		if idx.ok {
			if p, ok := idx.customCertPaths[strings.ToLower(domain)]; ok {
				return p
			}
		}
		return filepath.Join(sslBaseDir, "custom", domain, "fullchain.pem")
	case "automatic":
		// on-demand certs never show up in Caddy's config, so this is always the on-disk name
		return filepath.Join(sslBaseDir, "acme-v02.api.letsencrypt.org-directory", domain, domain+".crt")
	default:
		return ""
	}
}

// domainSSLHealth is the outcome of checking one domain's certificate file.
type domainSSLHealth struct {
	// "" is fine, otherwise expiring, expired, missing or unreadable
	Status   string
	NotAfter time.Time // zero if unknown
}

// checkDomainSSLHealth parses the leaf cert, the first PEM block, for expiry, sslType comes from readCaddyFileForDomain
func checkDomainSSLHealth(domain, sslType string, idx caddyTLSIndex) domainSSLHealth {
	path := domainCertPath(domain, sslType, idx)
	if path == "" {
		return domainSSLHealth{}
	}

	notAfter, status := certNotAfter(path)
	if status != "" {
		return domainSSLHealth{Status: status}
	}

	switch {
	case time.Now().After(notAfter):
		return domainSSLHealth{Status: "expired", NotAfter: notAfter}
	case time.Until(notAfter) <= sslExpiringSoonWindow:
		return domainSSLHealth{Status: "expiring", NotAfter: notAfter}
	default:
		return domainSSLHealth{NotAfter: notAfter}
	}
}

type certExpiry struct {
	notAfter time.Time
	status   string
}

var certCache fileCache[certExpiry]

// certNotAfter parses the leaf cert's expiry, cached until the file changes; status is "missing" or "unreadable" on failure
func certNotAfter(path string) (time.Time, string) {
	e, ok := certCache.get(path, parseCertExpiry)
	if !ok {
		return time.Time{}, "missing"
	}
	return e.notAfter, e.status
}

func parseCertExpiry(path string) certExpiry {
	data, err := os.ReadFile(path)
	if err != nil {
		return certExpiry{status: "missing"}
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return certExpiry{status: "unreadable"}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return certExpiry{status: "unreadable"}
	}
	return certExpiry{notAfter: cert.NotAfter}
}
