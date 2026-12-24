package server

import (
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestGetClientIP(t *testing.T) {
	TrustedProxy = func(a netip.Addr) bool { return a.String() == "198.51.100.1" }
	t.Cleanup(func() { TrustedProxy = nil })
	cases := []struct{ name, cf, xff, remoteAddr, want string }{
		{"direct", "", "", "203.0.113.3:1234", "203.0.113.3"},
		{"direct with faked headers", "1.1.1.1", "2.2.2.2", "203.0.113.3:1234", "203.0.113.3"},
		{"direct ipv6", "", "2.2.2.2", "[2001:db8::1]:1234", "2001:db8::1"},
		{"behind caddy", "", "203.0.113.9", "127.0.0.1:1234", "203.0.113.9"},
		{"behind caddy, client faked the first hop", "1.1.1.1", "2.2.2.2, 203.0.113.9", "[::1]:1234", "203.0.113.9"},
		{"cloudflare straight to the port", "203.0.113.9", "203.0.113.9", "172.64.1.1:1234", "203.0.113.9"},
		{"cloudflare, then caddy", "203.0.113.9", "172.64.1.1", "127.0.0.1:1234", "203.0.113.9"},
		{"cluster master", "", "203.0.113.9", "198.51.100.1:1234", "203.0.113.9"},
		{"loopback without headers", "", "", "127.0.0.1:1234", "127.0.0.1"},
		{"junk forwarded for", "", "<script>", "127.0.0.1:1234", "127.0.0.1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			req.RemoteAddr = c.remoteAddr
			if c.cf != "" {
				req.Header.Set("CF-Connecting-IP", c.cf)
			}
			if c.xff != "" {
				req.Header.Set("X-Forwarded-For", c.xff)
			}
			if got := GetClientIP(req); got != c.want {
				t.Fatalf("expected %q, got %q", c.want, got)
			}
		})
	}
}
