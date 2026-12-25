package handlers

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"openadmin/internal/config"
	"openadmin/internal/iplookup"
)

// IPCountriesCachePath keeps the countries over a restart, var so tests can point it elsewhere
var IPCountriesCachePath = "/var/cache/openadmin/ip-countries.json"

const (
	ipCountryKeep  = 30 * 24 * time.Hour
	ipCountryRetry = time.Hour
	// one page never asks for more than this at once
	ipCountriesMax = 100
)

// ipCountryLookup is swapped out in tests
var ipCountryLookup = iplookup.Country

type ipCountry struct {
	Code string    `json:"code"`
	At   time.Time `json:"at"`
}

// fresh is false when the IP should be asked for again, one without an answer is retried sooner
func (c ipCountry) fresh() bool {
	age := time.Since(c.At)
	return age < ipCountryRetry || (c.Code != "" && age < ipCountryKeep)
}

var ipCountries struct {
	mu sync.Mutex
	// the file m was read from, empty before the first use
	path string
	m    map[string]ipCountry
}

// countryService is what is set in Settings > OpenPanel > Privacy
func countryService() string {
	return config.Load(OpenpanelSettingsConfigPath).Get("PANEL", iplookup.CountryKey, "")
}

// ipCountryKey has the service in it, so a changed one is asked right away
func ipCountryKey(service, ip string) string { return service + " " + ip }

// loadIPCountries needs the lock
func loadIPCountries() {
	if ipCountries.path == IPCountriesCachePath {
		return
	}
	ipCountries.path, ipCountries.m = IPCountriesCachePath, map[string]ipCountry{}
	if b, err := os.ReadFile(IPCountriesCachePath); err == nil {
		_ = json.Unmarshal(b, &ipCountries.m)
	}
	if ipCountries.m == nil {
		ipCountries.m = map[string]ipCountry{}
	}
}

func cachedCountry(service, ip string) (code string, hit bool) {
	ipCountries.mu.Lock()
	defer ipCountries.mu.Unlock()
	loadIPCountries()
	c := ipCountries.m[ipCountryKey(service, ip)]
	return c.Code, c.fresh()
}

// countriesForIPs asks only for the IPs that aren't in the cache, a few at a time
func countriesForIPs(service string, ips []string) map[string]string {
	out := map[string]string{}
	if iplookup.Off(service) {
		return out
	}
	var mu sync.Mutex
	var wg sync.WaitGroup
	found := map[string]ipCountry{}
	slots := make(chan struct{}, 8)
	for _, ip := range ips {
		if code, hit := cachedCountry(service, ip); hit {
			mu.Lock()
			out[ip] = code
			mu.Unlock()
			continue
		}
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			code := ipCountryLookup(context.Background(), service, ip)
			mu.Lock()
			out[ip], found[ip] = code, ipCountry{Code: code, At: time.Now()}
			mu.Unlock()
		})
	}
	wg.Wait()
	if len(found) == 0 {
		return out
	}
	ipCountries.mu.Lock()
	defer ipCountries.mu.Unlock()
	loadIPCountries()
	for ip, c := range found {
		ipCountries.m[ipCountryKey(service, ip)] = c
	}
	for k, c := range ipCountries.m {
		if !c.fresh() {
			delete(ipCountries.m, k)
		}
	}
	if b, err := json.Marshal(ipCountries.m); err == nil {
		_ = writeFileAtomic(IPCountriesCachePath, b)
	}
	return out
}

func countryCodeForIP(ip string) string {
	if ip == "" {
		return ""
	}
	return countriesForIPs(countryService(), []string{ip})[ip]
}

// publicIPAddress is false for private and local ones, they have no country and are never sent anywhere
func publicIPAddress(s string) bool {
	ip := net.ParseIP(s)
	return ip != nil && ip.IsGlobalUnicast() && !ip.IsPrivate()
}

// texts is everything in the view that can have an IP in it
func (v notifView) texts() []string {
	out := []string{v.Value, v.Label, v.Note, v.Text}
	for _, it := range append(append([]notifItem{}, v.Stats...), v.Items...) {
		out = append(out, it.Name, it.Text)
	}
	return out
}

// notificationCountries has the country of every public IP on the page, empty for one that still has to be asked for; nil when the lookup is off
func notificationCountries(rows []notificationRow) map[string]string {
	service := countryService()
	if iplookup.Off(service) {
		return nil
	}
	out := map[string]string{}
	for _, r := range rows {
		for _, text := range r.View.texts() {
			for _, ip := range notifIPRe.FindAllString(text, -1) {
				if _, seen := out[ip]; seen || !publicIPAddress(ip) {
					continue
				}
				if code, hit := cachedCountry(service, ip); !hit || code != "" {
					out[ip] = code
				}
			}
		}
	}
	return out
}

// ServeCountries handles GET /notifications/countries?ip=..., for the IPs the page didn't have a flag for yet
func (n *Notifications) ServeCountries(w http.ResponseWriter, r *http.Request) {
	var ips []string
	seen := map[string]bool{}
	for _, ip := range r.URL.Query()["ip"] {
		if !seen[ip] && publicIPAddress(ip) && len(ips) < ipCountriesMax {
			seen[ip] = true
			ips = append(ips, ip)
		}
	}
	writeJSON(w, countriesForIPs(countryService(), ips))
}
