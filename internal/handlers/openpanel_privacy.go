package handlers

import (
	"cmp"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"

	"openadmin/internal/config"
	"openadmin/internal/iplookup"
)

// serviceFacts is what the admin reads about a service, shown by privacy_facts in _privacy.html
type serviceFacts struct {
	Sends, To, For, IfOff string
}

// privacyService is one outside service in Settings > OpenPanel > Privacy, on is the value that turns it on when it was off
type privacyService struct {
	Key, Name, On string
	serviceFacts
	// Default is the address when none is set, services without one can't be replaced
	Default string
	// Hint and Guide are for the address field
	Hint, Guide string
	// Address is what is set now, empty for the default one
	Address string
	Enabled bool
}

const docsURL = "https://openpanel.com/docs/"

// the switches write off into the same setting that can hold the address of an own service
var privacyServices = []privacyService{
	{Key: iplookup.IPKey, Name: "Public IP lookup", On: iplookup.DefaultIPURL,
		serviceFacts: serviceFacts{Sends: "nothing, the service only sees the IP of this server", For: "DNS records of new domains", IfOff: "the current IP is saved here, change it if the server gets a new one"},
		Default:      iplookup.DefaultIPURL, Hint: "It must return only the IP address. You can also enter the IP of this server.", Guide: docsURL + "articles/dev-experience/selfhosted-ip-and-country-api/"},
	{Key: iplookup.CountryKey, Name: "Country lookup", On: iplookup.DefaultCountryURL,
		serviceFacts: serviceFacts{Sends: "IP addresses users log in from, and those in notifications", For: "country in the login history, login emails and notifications", IfOff: "no country is shown"},
		Default:      iplookup.DefaultCountryURL, Hint: "The IP is added at the end, or in place of {ip}.", Guide: docsURL + "articles/dev-experience/selfhosted-ip-and-country-api/"},
	{Key: "screenshots", Name: "Website screenshots", On: "local",
		serviceFacts: serviceFacts{Sends: "domains of websites", For: "pictures of websites in OpenPanel", IfOff: "no pictures"},
		Default:      "https://api.openpanel.com/screenshots", Hint: "The domain is added at the end.", Guide: docsURL + "articles/dev-experience/selfhosted-screenshots-api/"},
	{Key: "favicons", Name: "Website icons", On: "",
		serviceFacts: serviceFacts{Sends: "domains of websites", For: "icons next to websites", IfOff: "a generic icon"},
		Default:      "https://www.google.com/s2/favicons?domain=", Hint: "The domain is added at the end.", Guide: docsURL + "opencli/config/#favicons"},
	{Key: "temporary_links", Name: "Temporary links", On: "https://preview.openpanel.org/index.php",
		serviceFacts: serviceFacts{Sends: "the domain, and visits through the link", For: "opening a website before its domain points here", IfOff: "no Live Preview button"},
		Default:      "https://preview.openpanel.org/index.php", Guide: docsURL + "articles/dev-experience/selfhosted-temporary-links-api/"},
	{Key: "eol_url", Name: "Support dates", On: "https://api.openpanel.com/eol/",
		serviceFacts: serviceFacts{Sends: "names of the OS, PHP, Node.js and Python", For: "warnings about unsupported versions, and lists of Node.js and Python versions", IfOff: "no warnings, users type the version"},
		Default:      "https://api.openpanel.com/eol/", Hint: "It must answer like endoflife.date.", Guide: docsURL + "opencli/config/#eol_url"},
	{Key: "vulnerability_check", Name: "WordPress vulnerability checks", On: "yes",
		serviceFacts: serviceFacts{Sends: "the WordPress version, names of plugins and themes", To: "api.openpanel.com", For: "finding known vulnerabilities on websites", IfOff: "websites aren't checked"}},
	{Key: "image_versions", Name: "Image versions", On: "yes",
		serviceFacts: serviceFacts{Sends: "names of images", To: "hub.docker.com, mcr.microsoft.com", For: "lists of versions to choose from", IfOff: "you and users type the version"}},
	{Key: "suffix_list", Name: "Domain endings", On: "yes",
		serviceFacts: serviceFacts{Sends: "nothing, the server only downloads the list", To: "api.openpanel.com", For: "refusing domains with an ending that doesn't exist, and telling domains from subdomains", IfOff: "domains with any ending can be added"}},
	{Key: "cloudflare_ranges", Name: "Cloudflare IP ranges", On: "yes",
		serviceFacts: serviceFacts{Sends: "nothing, the server only downloads the list", To: "api.openpanel.com", For: "domains that only Cloudflare can reach", IfOff: "no new domains can be restricted to Cloudflare, those that are keep the last list"}},
}

// facts of the services that aren't in privacyServices, they have their own fields
var otherServiceFacts = map[string]serviceFacts{
	"rbl":       {Sends: "the IP of this server, over DNS", To: "Spamhaus, SpamCop, Barracuda and others", For: "a daily check if mail from this server is blocked", IfOff: "no check"},
	"pagespeed": {Sends: "domains of websites, every night", To: "www.googleapis.com", For: "speed scores of websites", IfOff: "no scores"},
	"pwned":     {Sends: "the first 5 characters of the hash of a new password", To: "api.pwnedpasswords.com", For: "refusing leaked passwords", IfOff: "leaked passwords are accepted"},
	"gravatar":  {Sends: "a hash of the email address of users", To: "www.gravatar.com", For: "profile pictures", IfOff: "the first letter of the username"},
	"usage":     {Sends: "one anonymous report a week: totals of users, domains and websites, versions, module use", To: "api.openpanel.com", For: "deciding what we improve in OpenPanel", IfOff: "nothing is lost, you still see the numbers"},
}

func privacyRows(cfg config.Data) []privacyService {
	rows := make([]privacyService, len(privacyServices))
	for i, s := range privacyServices {
		v := cfg.Get("PANEL", s.Key, "")
		s.Enabled = !iplookup.Off(v) && (s.Key != iplookup.IPKey || iplookup.FixedIP(v) == "")
		if s.Default != "" {
			if s.Address = serviceAddress(cfg, s.Key); s.Address == s.On {
				s.Address = ""
			}
			s.To = addressHost(cmp.Or(s.Address, s.Default))
		}
		rows[i] = s
	}
	return rows
}

// ourServices are the ones that send something to openpanel.com or openpanel.org
func ourServices(cfg config.Data) (ours []privacyService) {
	for _, s := range privacyRows(cfg) {
		if !strings.HasPrefix(s.Sends, "nothing") && (strings.HasSuffix(s.To, ".openpanel.com") || strings.HasSuffix(s.To, ".openpanel.org")) {
			ours = append(ours, s)
		}
	}
	return ours
}

// serviceAddress is what the address field shows, a turned off service has none
func serviceAddress(cfg config.Data, key string) string {
	if v := cfg.Get("PANEL", key, ""); !iplookup.Off(v) {
		return v
	}
	return ""
}

// ownPublicIP is this server's address when it's known and public
func ownPublicIP() string {
	if ip := net.ParseIP(chromeSite.PublicIP); ip != nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
		return ip.String()
	}
	return ""
}

// addressHost is the short name of the service that is used now
func addressHost(address string) string {
	if u, err := url.Parse(address); err == nil && u.Host != "" {
		return u.Host
	}
	return address
}

// savePrivacyForm runs after the address fields are in cfg, before is the config from disk
func savePrivacyForm(r *http.Request, before, cfg config.Data) (errs []string) {
	for _, s := range privacyServices {
		field := "privacy_" + s.Key
		if !formHasKey(r, field) {
			continue
		}
		old, now := before.Get("PANEL", s.Key, ""), cfg.Get("PANEL", s.Key, "")
		on := r.PostFormValue(field) == "yes"
		if s.Key == iplookup.IPKey {
			ip := iplookup.FixedIP(now)
			// settings applied to the whole cluster bring the master's address along
			if addr, err := netip.ParseAddr(ip); err == nil && ClusterManager != nil && ClusterManager.IsMasterAddr(addr) {
				ip = ""
			}
			switch {
			case on && ip != "" && ip == iplookup.FixedIP(old):
				cfg.Set("PANEL", s.Key, s.On)
			case !on:
				if ip == "" {
					ip = ownPublicIP()
				}
				if ip == "" {
					errs = append(errs, "Error: the public IP address of this server isn't known, enter it under Public IP service to turn the lookup off.")
					cfg.Set("PANEL", s.Key, old)
					continue
				}
				cfg.Set("PANEL", s.Key, ip)
			}
			continue
		}
		switch {
		case !on:
			cfg.Set("PANEL", s.Key, "off")
		case iplookup.Off(now), now == "" && (iplookup.Off(old) || s.Key == "screenshots" || s.Key == "temporary_links"):
			cfg.Set("PANEL", s.Key, s.On)
		}
	}
	if stats := r.PostFormValue("usage_stats"); stats == "on" || stats == "off" {
		share := "off"
		if stats == "on" && r.PostFormValue("usage_stats_share") == "on" {
			share = "on"
		}
		cfg.Set("PANEL", "usage_stats", stats)
		cfg.Set("PANEL", "usage_stats_share", share)
		if share == "off" {
			forgetUsageID()
		}
	}
	if formHasKey(r, "privacy_rbl") {
		want := "no"
		if r.PostFormValue("privacy_rbl") == "yes" {
			want = "yes"
		}
		if want != rblSetting() {
			runOpenCLINotificationUpdate("rbl", want)
		}
	}
	return errs
}

// rblSetting is the daily mail blocklist check, on when it isn't set
func rblSetting() string {
	if config.Load(NotificationsConfigPath).Get("DEFAULT", "rbl", "") == "no" {
		return "no"
	}
	return "yes"
}
