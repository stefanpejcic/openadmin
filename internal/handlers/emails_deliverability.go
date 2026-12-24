package handlers

import (
	"context"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/paneldb"
	"openadmin/internal/webtemplates"
)

// same files the user panel's /emails/deliverability compares DNS against
var (
	DKIMKeysBasePath = "/usr/local/mail/openmail/docker-data/dms/config/opendkim/keys"
	ZoneTemplatePath = "/etc/openpanel/bind9/zone_template.txt"
)

const (
	deliverabilityWorkers  = 16
	deliverabilityTimeout  = 4 * time.Second
	deliverabilityCacheTTL = 5 * time.Minute
)

var quotedChunkRe = regexp.MustCompile(`"([^"]*)"`)

// dnsModuleOff is true when the admin turned the DNS module off, DNS records aren't looked up then
func dnsModuleOff() bool {
	mods, ok := enabledModulesCache.get(ModulesConfigFilePath, parseEnabledModules)
	return ok && mods != nil && !slices.Contains(mods, "dns")
}

// lookupTXT is swapped in tests so they never hit real DNS
var lookupTXT = func(ctx context.Context, name string) []string {
	ctx, cancel := context.WithTimeout(ctx, deliverabilityTimeout)
	defer cancel()
	records, _ := net.DefaultResolver.LookupTXT(ctx, name)
	return records
}

type deliverabilityRecord struct {
	Status   string `json:"status"` // ok, missing, mismatch, unverified or wrong_ip
	Current  string `json:"current"`
	Expected string `json:"expected"`
}

type deliverabilityRow struct {
	Domain   string               `json:"domain"`
	Owner    string               `json:"owner"`
	ServerIP string               `json:"server_ip"`
	OK       bool                 `json:"ok"`
	DKIM     deliverabilityRecord `json:"dkim"`
	SPF      deliverabilityRecord `json:"spf"`
	DMARC    deliverabilityRecord `json:"dmarc"`
	// the domain has a local zone, without one there's no DNS editor to send the admin to
	HasZone bool `json:"has_zone"`
}

// expectedDKIM joins the quoted chunks of the TXT record the mailserver generated for domain
func expectedDKIM(domain string) string {
	raw, err := os.ReadFile(DKIMKeysBasePath + "/" + domain + "/mail.txt")
	if err != nil {
		return ""
	}
	var sb strings.Builder
	for _, m := range quotedChunkRe.FindAllStringSubmatch(string(raw), -1) {
		sb.WriteString(m[1])
	}
	return sb.String()
}

// zoneTemplateRecord pulls the quoted value of the first zone template line containing marker
func zoneTemplateRecord(template, marker string) string {
	for _, line := range strings.Split(template, "\n") {
		if strings.Contains(line, marker) {
			if m := quotedChunkRe.FindStringSubmatch(line); m != nil {
				return m[1]
			}
		}
	}
	return ""
}

func firstWithPrefix(records []string, prefix string) string {
	for _, r := range records {
		if strings.HasPrefix(strings.ToLower(r), prefix) {
			return r
		}
	}
	return ""
}

// checkDeliverability mirrors the user panel's checkDomainDeliverability
func checkDeliverability(ctx context.Context, domain, serverIP, zoneTemplate string) deliverabilityRow {
	row := deliverabilityRow{Domain: domain, ServerIP: serverIP}

	row.DKIM.Expected = expectedDKIM(domain)
	if txt := lookupTXT(ctx, "mail._domainkey."+domain); len(txt) > 0 {
		row.DKIM.Current = txt[0]
	}
	switch {
	case row.DKIM.Current == "":
		row.DKIM.Status = "missing"
	// a record in DNS but no key here to compare it with (no key for the domain, or the mailserver can't be read) is not a mismatch
	case row.DKIM.Expected == "":
		row.DKIM.Status = "unverified"
	case strings.TrimSpace(row.DKIM.Current) == strings.TrimSpace(row.DKIM.Expected):
		row.DKIM.Status = "ok"
	default:
		row.DKIM.Status = "mismatch"
	}

	row.SPF.Expected = "v=spf1 ip4:" + serverIP + " +a +mx ~all"
	if t := zoneTemplateRecord(zoneTemplate, "spf1"); t != "" {
		row.SPF.Expected = strings.ReplaceAll(t, "{server_ip}", serverIP)
	}
	row.SPF.Current = firstWithPrefix(lookupTXT(ctx, domain), "v=spf1")
	switch {
	case row.SPF.Current == "":
		row.SPF.Status = "missing"
	case serverIP != "" && strings.Contains(row.SPF.Current, "ip4:"+serverIP):
		row.SPF.Status = "ok"
	default:
		row.SPF.Status = "wrong_ip"
	}

	row.DMARC.Expected = "v=DMARC1; p=none;"
	if t := zoneTemplateRecord(zoneTemplate, "_dmarc"); t != "" {
		row.DMARC.Expected = t
	}
	row.DMARC.Current = firstWithPrefix(lookupTXT(ctx, "_dmarc."+domain), "v=dmarc1")
	row.DMARC.Status = "missing"
	if row.DMARC.Current != "" {
		row.DMARC.Status = "ok"
	}

	row.OK = row.DKIM.Status == "ok" && row.SPF.Status == "ok" && row.DMARC.Status == "ok"
	return row
}

type deliverabilityResult struct {
	at   time.Time
	rows []deliverabilityRow
}

var (
	deliverabilityCacheMu sync.Mutex
	deliverabilityCache   deliverabilityResult
)

// allDeliverability checks every domain on the server, a few at a time, cached for a few minutes since it's all DNS
func (e *Emails) allDeliverability(refresh bool) []deliverabilityRow {
	deliverabilityCacheMu.Lock()
	cached := deliverabilityCache
	deliverabilityCacheMu.Unlock()
	if !refresh && !cached.at.IsZero() && time.Since(cached.at) < deliverabilityCacheTTL {
		return cached.rows
	}
	if e.MySQL == nil {
		return nil
	}
	domains, err := paneldb.GetAllDomains(e.MySQL)
	if err != nil {
		return nil
	}
	zoneTemplate := ""
	if raw, err := os.ReadFile(ZoneTemplatePath); err == nil {
		zoneTemplate = string(raw)
	}

	rows := make([]deliverabilityRow, len(domains))
	ips := map[string]string{}
	var wg sync.WaitGroup
	sem := make(chan struct{}, deliverabilityWorkers)
	for i, d := range domains {
		domain, _ := d["domain_url"].(string)
		owner, _ := d["username"].(string)
		ip, ok := ips[owner]
		if !ok {
			// a dedicated IP is what the user's SPF has to allow, otherwise the server's
			if ip = firstIPFor(owner); ip == "" {
				ip = e.PublicIP
			}
			ips[owner] = ip
		}
		wg.Add(1)
		go func(i int, domain, owner, ip string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			rows[i] = checkDeliverability(context.Background(), strings.ToLower(domain), ip, zoneTemplate)
			rows[i].Owner = owner
		}(i, domain, owner, ip)
	}
	wg.Wait()
	sort.Slice(rows, func(i, j int) bool { return rows[i].Domain < rows[j].Domain })

	deliverabilityCacheMu.Lock()
	deliverabilityCache = deliverabilityResult{at: time.Now(), rows: rows}
	deliverabilityCacheMu.Unlock()
	return rows
}

// deliverabilityPTR is the reverse DNS problem the security center last found, shown above the domains
type deliverabilityPTR struct {
	Label string `json:"label"`
	Now   string `json:"now"`
	Act   string `json:"act"`
}

// securityPTR reuses the security center's saved PTR check, refresh runs that check again, ok only when it needs fixing
func securityPTR(refresh bool) (deliverabilityPTR, bool) {
	var rep *secReport
	if refresh {
		rep = refreshSecurityPTR(context.Background())
	} else {
		secCache.Lock()
		rep = secCache.report
		secCache.Unlock()
	}
	if rep == nil {
		return deliverabilityPTR{}, false
	}
	for _, row := range securityRows(rep, 0, 0, -1) {
		if row.ID == "ptr" && row.Status == "todo" {
			return deliverabilityPTR{Label: row.Label, Now: row.Now, Act: row.Act}, true
		}
	}
	return deliverabilityPTR{}, false
}

type deliverabilityPageData struct {
	webtemplates.Chrome
	DNSOff    bool
	CSRFToken string
	Flashes   []auth.Flash
}

// ServeDeliverability handles GET /emails/deliverability, the rows come from ?output=json so the page itself opens right away
func (e *Emails) ServeDeliverability(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("output") == "json" {
		if dnsModuleOff() {
			w.WriteHeader(http.StatusForbidden)
			writeJSON(w, map[string]string{"error": "The DNS module is off, so DNS records aren't checked."})
			return
		}
		scope := scopeFor(r, e.MySQL)
		refresh := r.URL.Query().Get("refresh") != ""
		cached := filterRows(scope, e.allDeliverability(refresh), func(d deliverabilityRow) bool { return scope.AllowsDomain(d.Domain) })
		// a copy, the cached rows are shared and a zone can be added or removed while they're cached
		rows := make([]deliverabilityRow, len(cached))
		for i, d := range cached {
			d.HasZone = fileExists(filepath.Join(BindZonesDir, d.Domain+".zone"))
			rows[i] = d
		}
		ptr := []deliverabilityPTR{}
		if !scope.IsReseller() {
			if p, ok := securityPTR(refresh); ok {
				ptr = append(ptr, p)
			}
		}
		writeJSON(w, map[string]interface{}{"domains": rows, "ptr": ptr})
		return
	}
	webtemplates.Render(w, "emails_deliverability.html", deliverabilityPageData{
		Chrome:    buildChrome(r, "Email deliverability"),
		DNSOff:    dnsModuleOff(),
		CSRFToken: csrf.Token(r),
		Flashes:   auth.PopFlashes(w, r, e.Sessions),
	})
}
