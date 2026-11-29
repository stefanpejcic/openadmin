package server

import (
	"crypto/tls"
	"log"
	"os"
	"sync"
	"time"
)

// certRecheckInterval is how often a TLS handshake may look at the cert files again, a var so tests don't wait
var certRecheckInterval = 30 * time.Second

// CertSource returns the cert/key pair the server should use right now (custom
// cert, Let's Encrypt, ...), ok is false when there is none
type CertSource func() (certFile, keyFile string, ok bool)

// certReloader serves the panel certificate and picks up a renewed or replaced one
// (Let's Encrypt renewal, custom cert set or removed from the SSL page) without a
// restart. A pair that fails to load is logged and the previous one stays in use,
// so a bad paste never takes https down.
type certReloader struct {
	mu       sync.Mutex
	source   CertSource
	logger   *log.Logger
	certFile string
	keyFile  string
	certMod  time.Time
	keyMod   time.Time
	cert     *tls.Certificate
	checked  time.Time
	// the pair that last failed to load, so a broken cert is logged once and not every recheck
	failed string
}

func newCertReloader(certFile, keyFile string, source CertSource, logger *log.Logger) (*certReloader, error) {
	if logger == nil {
		logger = log.Default()
	}
	r := &certReloader{source: source, logger: logger}
	if err := r.load(certFile, keyFile); err != nil {
		return nil, err
	}
	r.checked = time.Now()
	return r, nil
}

func (r *certReloader) load(certFile, keyFile string) error {
	certMod, keyMod := modTime(certFile), modTime(keyFile)
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return err
	}
	r.cert, r.certFile, r.keyFile, r.certMod, r.keyMod = &cert, certFile, keyFile, certMod, keyMod
	return nil
}

// GetCertificate is the tls.Config hook, it never fails once a first cert was loaded
func (r *certReloader) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if time.Since(r.checked) >= certRecheckInterval {
		r.checked = time.Now()
		r.refresh()
	}
	return r.cert, nil
}

func (r *certReloader) refresh() {
	certFile, keyFile := r.certFile, r.keyFile
	if r.source != nil {
		if c, k, ok := r.source(); ok {
			certFile, keyFile = c, k
		}
	}
	certMod, keyMod := modTime(certFile), modTime(keyFile)
	if certFile == r.certFile && keyFile == r.keyFile && certMod.Equal(r.certMod) && keyMod.Equal(r.keyMod) {
		return
	}
	sig := certFile + "|" + keyFile + "|" + certMod.String() + "|" + keyMod.String()
	if sig == r.failed {
		return
	}
	if err := r.load(certFile, keyFile); err != nil {
		r.failed = sig
		r.logger.Printf("HTTPS - could not load certificate %s: %v, still serving %s", certFile, err, r.certFile)
		return
	}
	r.failed = ""
	r.logger.Printf("HTTPS - certificate reloaded from %s", certFile)
}

func modTime(path string) time.Time {
	st, err := os.Stat(path)
	if err != nil {
		return time.Time{}
	}
	return st.ModTime()
}
