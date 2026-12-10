package handlers

import (
	"context"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"time"
)

// emailsSNIList is written by opencli email-sni, the domains whose mail.<domain> the mailserver serves with its own certificate (OpenPanel#1432)
var emailsSNIList = "/etc/openpanel/caddy/mail_domains/sni.list"

func emailsSNIDomains() map[string]bool {
	b, err := os.ReadFile(emailsSNIList)
	if err != nil {
		return nil
	}
	out := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.ToLower(strings.TrimSpace(l)); l != "" {
			out[l] = true
		}
	}
	return out
}

// emailsMXIPs is every address the domain's MX hosts resolve to, a domain without MX counts by its own address (RFC 5321 implicit MX)
var emailsMXIPs = func(domain string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	mxs, err := net.DefaultResolver.LookupMX(ctx, domain)
	var de *net.DNSError
	if (err == nil && len(mxs) == 0) || (errors.As(err, &de) && de.IsNotFound) {
		return net.DefaultResolver.LookupHost(ctx, domain)
	}
	if err != nil {
		return nil, err
	}
	var ips []string
	for _, mx := range mxs {
		if addrs, err := net.DefaultResolver.LookupHost(ctx, mx.Host); err == nil {
			ips = append(ips, addrs...)
		}
	}
	return ips, nil
}

// emailsHostIPs resolves the mailserver hostname, it's on this server too
var emailsHostIPs = func(host string) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	addrs, _ := net.DefaultResolver.LookupHost(ctx, host)
	return addrs
}

var emailsMXCache = struct {
	sync.Mutex
	m map[string]emailsMXEntry
}{m: map[string]emailsMXEntry{}}

type emailsMXEntry struct {
	here bool
	at   time.Time
}

// emailsMXHere is true when one of the domain's MX hosts is this server, cached for 10 minutes
func emailsMXHere(domain, publicIP, hostname string) bool {
	key := domain + "|" + publicIP + "|" + hostname
	emailsMXCache.Lock()
	if e, ok := emailsMXCache.m[key]; ok && time.Since(e.at) < 10*time.Minute {
		emailsMXCache.Unlock()
		return e.here
	}
	emailsMXCache.Unlock()

	ours := map[string]bool{publicIP: true}
	for _, ip := range emailsHostIPs(hostname) {
		ours[ip] = true
	}
	here := false
	if ips, err := emailsMXIPs(domain); err == nil {
		for _, ip := range ips {
			if ours[ip] {
				here = true
				break
			}
		}
	}
	emailsMXCache.Lock()
	emailsMXCache.m[key] = emailsMXEntry{here, time.Now()}
	emailsMXCache.Unlock()
	return here
}

// emailsDomainHost swaps the hostname for mail.<domain> when the mailserver has that certificate and the domain's MX points here
func emailsDomainHost(conn emailConnInfo, publicIP string) emailConnInfo {
	_, domain, ok := strings.Cut(strings.ToLower(conn.Address), "@")
	if !ok || !conn.SSL || !emailsSNIDomains()[domain] {
		return conn
	}
	if emailsMXHere(domain, publicIP, conn.Host) {
		conn.Host = "mail." + domain
	}
	return conn
}
