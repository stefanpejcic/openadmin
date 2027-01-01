package handlers

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"time"
)

// certFile is one part of what opencli prints for a domain: the certificate, the chain or the private key
type certFile struct{ ID, Name, Text string }

// certDetails is what the SSL page says about the certificate of a domain
type certDetails struct {
	State       string // valid, soon, expired, early or self when nobody signed it
	Title       string
	From, Until string
	Passed      int // how much of its time is over, in percent
	Issuer      string
	Names       []string
	Key         string
	Signature   string
	Serial      string
	Fingerprint string
}

// splitCertFiles finds the PEM blocks in the text. Text without one is kept whole so nothing gets hidden.
func splitCertFiles(text string) (files []certFile, leaf *x509.Certificate) {
	var chain []string
	var cert, key string
	// a custom certificate saved without a new line at the end is glued to the key
	rest := []byte(strings.ReplaceAll(text, "----------BEGIN ", "-----\n-----BEGIN "))
	for {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			break
		}
		block := strings.TrimSpace(string(pem.EncodeToMemory(b)))
		switch {
		case strings.HasSuffix(b.Type, "PRIVATE KEY"):
			key = block
		case b.Type == "CERTIFICATE" && cert == "":
			cert = block
			leaf, _ = x509.ParseCertificate(b.Bytes)
		case b.Type == "CERTIFICATE":
			chain = append(chain, block)
		}
	}
	if cert != "" {
		files = append(files, certFile{"cert", "Certificate", cert})
	}
	if len(chain) > 0 {
		files = append(files, certFile{"chain", "Chain", strings.Join(chain, "\n")})
	}
	if key != "" {
		files = append(files, certFile{"key", "Private key", key})
	}
	if files == nil && text != "" {
		files = []certFile{{"all", "Files", text}}
	}
	return files, leaf
}

func describeCert(c *x509.Certificate, now time.Time) *certDetails {
	if c == nil {
		return nil
	}
	const day = "2 January 2006"
	d := &certDetails{
		From: c.NotBefore.UTC().Format(day), Until: c.NotAfter.UTC().Format(day),
		Names: c.DNSNames, Signature: c.SignatureAlgorithm.String(),
		Serial:      strings.ToUpper(c.SerialNumber.Text(16)),
		Fingerprint: fmt.Sprintf("%X", sha256.Sum256(c.Raw)),
	}
	for _, ip := range c.IPAddresses {
		d.Names = append(d.Names, ip.String())
	}
	if len(d.Names) == 0 && c.Subject.CommonName != "" {
		d.Names = []string{c.Subject.CommonName}
	}
	d.Issuer = strings.Join(c.Issuer.Organization, ", ")
	if cn := c.Issuer.CommonName; d.Issuer == "" {
		d.Issuer = cn
	} else if cn != "" && cn != d.Issuer {
		d.Issuer += " (" + cn + ")"
	}
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		d.Key = fmt.Sprintf("RSA, %d bits", k.N.BitLen())
	case *ecdsa.PublicKey:
		d.Key = "ECDSA, " + k.Curve.Params().Name
	case ed25519.PublicKey:
		d.Key = "Ed25519"
	}
	if all := c.NotAfter.Sub(c.NotBefore); all > 0 {
		d.Passed = min(100, max(0, int(now.Sub(c.NotBefore)*100/all)))
	}
	plural := func(t time.Duration) string {
		if n := int(t.Hours() / 24); n != 1 {
			return fmt.Sprintf("%d days", n)
		}
		return "1 day"
	}
	left := c.NotAfter.Sub(now)
	switch {
	case left <= 0:
		d.State, d.Title = "expired", "Expired "+plural(-left)+" ago"
		if -left < 24*time.Hour {
			d.Title = "Expired today"
		}
	case now.Before(c.NotBefore):
		d.State, d.Title = "early", "Not valid until "+d.From
	case left < 24*time.Hour:
		d.State, d.Title = "soon", "Expires within a day"
	case left < 14*24*time.Hour:
		d.State, d.Title = "soon", "Expires in "+plural(left)
	default:
		d.State, d.Title = "valid", "Valid for "+plural(left)
	}
	if d.State != "expired" && c.Issuer.String() == c.Subject.String() {
		d.State, d.Title = "self", "Self-signed, browsers show a warning"
	}
	return d
}
