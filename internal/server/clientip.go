package server

import (
	"net"
	"net/http"
	"strings"
)

// CF-Connecting-IP, then the first X-Forwarded-For, then the peer, no allowlist since only Caddy or Cloudflare can reach us at the network level
func GetClientIP(r *http.Request) string {
	if cf := r.Header.Get("CF-Connecting-IP"); cf != "" {
		return cf
	}
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		first := strings.Split(xff, ",")[0]
		return strings.TrimSpace(first)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}
