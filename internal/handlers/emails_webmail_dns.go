package handlers

import (
	"context"
	"errors"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"
)

// webmailHostMissing is true only on a clean "no such host", a resolver that's down or slow doesn't count
var webmailHostMissing = func(host string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := net.DefaultResolver.LookupHost(ctx, strings.TrimSuffix(host, ".")+".")
	var de *net.DNSError
	return errors.As(err, &de) && de.IsNotFound
}

var webmailDNSCache = struct {
	sync.Mutex
	m map[string]webmailDNSEntry
}{m: map[string]webmailDNSEntry{}}

type webmailDNSEntry struct {
	missing bool
	at      time.Time
}

// webmailDomainUnresolved caches a hit for 10 minutes and a miss for one, so a new DNS record is picked up fast
func webmailDomainUnresolved(host string) bool {
	webmailDNSCache.Lock()
	e, ok := webmailDNSCache.m[host]
	webmailDNSCache.Unlock()
	if ok && ((e.missing && time.Since(e.at) < time.Minute) || (!e.missing && time.Since(e.at) < 10*time.Minute)) {
		return e.missing
	}
	missing := webmailHostMissing(host)
	webmailDNSCache.Lock()
	webmailDNSCache.m[host] = webmailDNSEntry{missing, time.Now()}
	webmailDNSCache.Unlock()
	return missing
}

// webmailUnresolvedHost is the configured webmail domain when it has no DNS record, "" otherwise
func webmailUnresolvedHost(webmailURL string) string {
	u, err := url.Parse(webmailURL)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || isIPv4(u.Hostname()) {
		return ""
	}
	if webmailDomainUnresolved(u.Hostname()) {
		return u.Hostname()
	}
	return ""
}

// webmailLinkBase is where webmail links go, ip:8080 while the webmail domain has no DNS record or none is known
func webmailLinkBase(publicIP string) string {
	webmailURL := getWebmailDomain(publicIP)
	if publicIP == "" {
		return webmailURL
	}
	if webmailURL == "" || webmailUnresolvedHost(webmailURL) != "" {
		return "http://" + publicIP + ":8080/"
	}
	return webmailURL
}
