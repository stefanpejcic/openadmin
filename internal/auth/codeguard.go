package auth

import (
	"net/netip"
	"sync"
	"time"
)

const (
	codeTries  = 10
	codeWindow = 10 * time.Minute
	codeUsed   = 2 * time.Minute // a code is good for 90 seconds
)

// CodeGuard limits 2FA codes per account, whoever has the password could otherwise guess from many addresses, and lets a code in only once
type CodeGuard struct {
	mu    sync.Mutex
	tries map[int64][]time.Time
	used  map[int64]map[string]time.Time
}

// Codes is shared by the page and the API
var Codes = &CodeGuard{tries: map[int64][]time.Time{}, used: map[int64]map[string]time.Time{}}

// Check counts one try and is false after too many, ok says if code is right. With an empty code nothing is remembered as used
func (g *CodeGuard) Check(userID int64, code string, now time.Time, ok func() bool) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	var recent []time.Time
	for _, t := range g.tries[userID] {
		if now.Sub(t) < codeWindow {
			recent = append(recent, t)
		}
	}
	if len(recent) >= codeTries {
		g.tries[userID] = recent
		return false
	}
	g.tries[userID] = append(recent, now)
	for c, t := range g.used[userID] {
		if now.Sub(t) >= codeUsed {
			delete(g.used[userID], c)
		}
	}
	if _, again := g.used[userID][code]; again || !ok() {
		return false
	}
	delete(g.tries, userID)
	if code == "" {
		return true
	}
	if g.used[userID] == nil {
		g.used[userID] = map[string]time.Time{}
	}
	g.used[userID][code] = now
	return true
}

// limitKey is the address limits are counted for, an IPv6 visitor has a whole /64 to pick from
func limitKey(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil || a.Unmap().Is4() {
		return ip
	}
	p, err := a.WithZone("").Prefix(64)
	if err != nil {
		return ip
	}
	return p.String()
}
