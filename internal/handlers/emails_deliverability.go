package handlers

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/url"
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
	deliverabilityWorkers  = 32
	deliverabilityTimeout  = 4 * time.Second
	deliverabilityCacheTTL = 5 * time.Minute
	deliverabilityPageSize = 100
)

// deliverabilityPageWait is how long opening the page waits for DNS, what isn't in by then shows as being checked
var deliverabilityPageWait = 2 * time.Second

var quotedChunkRe = regexp.MustCompile(`"([^"]*)"`)

// dnsModuleOff is true when the admin turned the DNS module off, DNS records aren't looked up then
func dnsModuleOff() bool {
	mods, ok := enabledModulesCache.get(ModulesConfigFilePath, parseEnabledModules)
	return ok && mods != nil && !slices.Contains(mods, "dns")
}

// lookupTXT is swapped in tests so they never hit real DNS, failed means DNS gave no answer, which isn't the same as no record
var lookupTXT = func(ctx context.Context, name string) (records []string, failed bool) {
	ctx, cancel := context.WithTimeout(ctx, deliverabilityTimeout)
	defer cancel()
	records, err := net.DefaultResolver.LookupTXT(ctx, name)
	var dnsErr *net.DNSError
	return records, err != nil && (!errors.As(err, &dnsErr) || !dnsErr.IsNotFound)
}

type deliverabilityRecord struct {
	Status   string // ok, missing, mismatch, unverified, wrong_ip or failed, empty before the first check
	Current  string
	Expected string
}

func (rec deliverabilityRecord) Label() string {
	switch rec.Status {
	case "ok":
		return "OK"
	case "missing":
		return "Missing"
	case "mismatch":
		return "Mismatch"
	case "wrong_ip":
		return "Wrong IP"
	case "unverified":
		return "Not verified"
	case "failed":
		return "No answer"
	}
	return "Checking"
}

type deliverabilityRow struct {
	Domain, Owner, ServerIP string
	DKIM, SPF, DMARC        deliverabilityRecord
	// the domain has a local zone, without one there's no DNS editor to send the admin to
	HasZone bool
}

// Overall is ok, bad, unverified or empty before the first check. A DKIM record with no key here to compare it with, or DNS that didn't answer, doesn't mean the domain needs changes
func (d deliverabilityRow) Overall() string {
	overall := "ok"
	for _, rec := range []deliverabilityRecord{d.DKIM, d.SPF, d.DMARC} {
		switch rec.Status {
		case "":
			return ""
		case "ok":
		case "unverified", "failed":
			overall = "unverified"
		default:
			return "bad"
		}
	}
	return overall
}

func (d deliverabilityRow) OverallLabel() string {
	switch d.Overall() {
	case "ok":
		return "Good"
	case "bad":
		return "Needs changes"
	case "unverified":
		return "Not verified"
	}
	return "Checking"
}

type deliverabilityDetail struct {
	Type, Name string
	deliverabilityRecord
}

// Details are the three records with the name each one is published under
func (d deliverabilityRow) Details() []deliverabilityDetail {
	return []deliverabilityDetail{{"DKIM", "mail._domainkey." + d.Domain, d.DKIM}, {"SPF", d.Domain, d.SPF}, {"DMARC", "_dmarc." + d.Domain, d.DMARC}}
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

	names := [3]string{"mail._domainkey." + domain, domain, "_dmarc." + domain}
	var txt [3][]string
	var failed [3]bool
	var wg sync.WaitGroup
	for i, name := range names {
		wg.Add(1)
		go func() {
			defer wg.Done()
			txt[i], failed[i] = lookupTXT(ctx, name)
		}()
	}
	wg.Wait()

	row.DKIM.Expected = expectedDKIM(domain)
	if len(txt[0]) > 0 {
		row.DKIM.Current = txt[0][0]
	}
	switch {
	case failed[0]:
		row.DKIM.Status = "failed"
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
	row.SPF.Current = firstWithPrefix(txt[1], "v=spf1")
	switch {
	case failed[1]:
		row.SPF.Status = "failed"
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
	row.DMARC.Current = firstWithPrefix(txt[2], "v=dmarc1")
	switch {
	case failed[2]:
		row.DMARC.Status = "failed"
	case row.DMARC.Current != "":
		row.DMARC.Status = "ok"
	default:
		row.DMARC.Status = "missing"
	}
	return row
}

type deliverabilityResult struct {
	at  time.Time
	row deliverabilityRow
}

// deliverabilityChecks keeps the last result of every domain, so the page never waits for all of them
type deliverabilityChecks struct {
	mu      sync.Mutex
	results map[string]deliverabilityResult
	pending map[string]chan struct{}
	running bool
}

var deliverability = &deliverabilityChecks{results: map[string]deliverabilityResult{}, pending: map[string]chan struct{}{}}

// last is the newest result of the domain with who owns it now
func (c *deliverabilityChecks) last(d deliverabilityRow) deliverabilityRow {
	c.mu.Lock()
	res, ok := c.results[d.Domain]
	c.mu.Unlock()
	if !ok || res.row.ServerIP != d.ServerIP {
		return d
	}
	res.row.Owner = d.Owner
	return res.row
}

func (c *deliverabilityChecks) fresh(d deliverabilityRow) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	res, ok := c.results[d.Domain]
	return ok && res.row.ServerIP == d.ServerIP && time.Since(res.at) < deliverabilityCacheTTL
}

// expire makes every result due again, they still show until the new ones are in
func (c *deliverabilityChecks) expire() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for name, res := range c.results {
		res.at = time.Time{}
		c.results[name] = res
	}
}

// check looks one domain up, or waits for the lookup of it that's already going
func (c *deliverabilityChecks) check(d deliverabilityRow, zoneTemplate string) {
	c.mu.Lock()
	if wait, ok := c.pending[d.Domain]; ok {
		c.mu.Unlock()
		<-wait
		return
	}
	done := make(chan struct{})
	c.pending[d.Domain] = done
	c.mu.Unlock()
	row := checkDeliverability(context.Background(), d.Domain, d.ServerIP, zoneTemplate)
	c.mu.Lock()
	c.results[d.Domain] = deliverabilityResult{at: time.Now(), row: row}
	delete(c.pending, d.Domain)
	c.mu.Unlock()
	close(done)
}

// checkNow looks the domains of one page up at once and waits up to deliverabilityPageWait, late ones are still saved
func (c *deliverabilityChecks) checkNow(rows []deliverabilityRow, zoneTemplate string) {
	var wg sync.WaitGroup
	for _, d := range rows {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.check(d, zoneTemplate)
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(deliverabilityPageWait):
	}
}

// checkRest brings every domain that has no fresh result up to date in the background, one run at a time
func (c *deliverabilityChecks) checkRest(all []deliverabilityRow, zoneTemplate string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running {
		return
	}
	c.running = true
	go func() {
		jobs := make(chan deliverabilityRow)
		var wg sync.WaitGroup
		for range deliverabilityWorkers {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for d := range jobs {
					if !c.fresh(d) {
						c.check(d, zoneTemplate)
					}
				}
			}()
		}
		exists := make(map[string]bool, len(all))
		for _, d := range all {
			exists[d.Domain] = true
			jobs <- d
		}
		close(jobs)
		wg.Wait()
		c.mu.Lock()
		// domains deleted from the server don't stay in memory
		for name := range c.results {
			if !exists[name] {
				delete(c.results, name)
			}
		}
		c.running = false
		c.mu.Unlock()
	}()
}

// deliverabilityDomains lists every domain with the address its SPF has to allow, nothing is looked up yet
func (e *Emails) deliverabilityDomains() ([]deliverabilityRow, error) {
	if e.MySQL == nil {
		return nil, errors.New("no database")
	}
	domains, err := paneldb.GetAllDomains(e.MySQL)
	if err != nil {
		return nil, err
	}
	rows := make([]deliverabilityRow, 0, len(domains))
	ips := map[string]string{}
	for _, d := range domains {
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
		rows = append(rows, deliverabilityRow{Domain: strings.ToLower(domain), Owner: owner, ServerIP: ip})
	}
	return rows, nil
}

// deliverabilityPTR is the reverse DNS problem the security center last found, shown as a notification when the page opens
type deliverabilityPTR struct {
	Label, Now, Act string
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
	DNSOff, DBDown         bool
	Rows                   []deliverabilityRow
	Pager                  *listPager
	Total, Bad, Unchecked  int
	Status                 string
	SortCol, SortDirection string
	SortExtra              url.Values
	Again                  string
	CSRFToken              string
	Flashes                []auth.Flash
}

var (
	deliverabilitySortKeys = map[string]bool{"domain": true, "owner": true, "dkim": true, "spf": true, "dmarc": true, "status": true}
	// problems first
	deliverabilityOrder = map[string]int{"missing": 0, "bad": 0, "mismatch": 1, "wrong_ip": 1, "failed": 2, "unverified": 2, "ok": 3, "": 4}
)

func sortDeliverability(rows []deliverabilityRow, col, direction string) {
	sort.Slice(rows, func(i, j int) bool { return rows[i].Domain < rows[j].Domain })
	key := map[string]func(deliverabilityRow) string{
		"dkim":   func(d deliverabilityRow) string { return d.DKIM.Status },
		"spf":    func(d deliverabilityRow) string { return d.SPF.Status },
		"dmarc":  func(d deliverabilityRow) string { return d.DMARC.Status },
		"status": deliverabilityRow.Overall,
	}[col]
	switch {
	case key != nil:
		sortBy(rows, direction, func(a, b deliverabilityRow) bool { return deliverabilityOrder[key(a)] < deliverabilityOrder[key(b)] })
	case col == "owner":
		sortBy(rows, direction, func(a, b deliverabilityRow) bool {
			return stripSuspendedPrefix(a.Owner) < stripSuspendedPrefix(b.Owner)
		})
	case direction == "desc":
		slices.Reverse(rows)
	}
}

// ServeDeliverability handles GET /emails/deliverability. Only the domains on the page are looked up while it opens, the others are checked in the background and shown with their last result
func (e *Emails) ServeDeliverability(w http.ResponseWriter, r *http.Request) {
	data := deliverabilityPageData{
		Chrome:    buildChrome(r, "Email deliverability"),
		DNSOff:    dnsModuleOff(),
		CSRFToken: csrf.Token(r),
		Flashes:   auth.PopFlashes(w, r, e.Sessions),
	}
	if data.DNSOff {
		webtemplates.Render(w, "emails_deliverability.html", data)
		return
	}
	scope := scopeFor(r, e.MySQL)
	params := r.URL.Query()
	refresh := params.Get("refresh") != ""
	params.Del("refresh")

	all, err := e.deliverabilityDomains()
	data.DBDown = err != nil
	mine := filterRows(scope, all, func(d deliverabilityRow) bool { return scope.AllowsDomain(d.Domain) })
	rows := make([]deliverabilityRow, len(mine))
	for i, d := range mine {
		rows[i] = deliverability.last(d)
	}
	data.Total = len(rows)

	data.SortCol, data.SortDirection = readSort(r, deliverabilitySortKeys)
	sortDeliverability(rows, data.SortCol, data.SortDirection)
	if s := params.Get("status"); s == "bad" || s == "ok" || s == "unverified" {
		data.Status = s
	}
	var match func(deliverabilityRow) bool
	if data.Status != "" {
		match = func(d deliverabilityRow) bool { return d.Overall() == data.Status }
	}
	data.Rows, data.Pager = pageRowsOf(r, rows, deliverabilityPageSize, func(d deliverabilityRow) string { return d.Domain + " " + stripSuspendedPrefix(d.Owner) }, match)

	raw, _ := os.ReadFile(ZoneTemplatePath)
	zoneTemplate := string(raw)
	if refresh {
		deliverability.expire()
	}
	var due []deliverabilityRow
	for _, d := range data.Rows {
		if refresh || d.Overall() == "" {
			due = append(due, d)
		}
	}
	if len(due) > 0 {
		deliverability.checkNow(due, zoneTemplate)
	}
	deliverability.checkRest(all, zoneTemplate)
	if refresh {
		if !scope.IsReseller() {
			securityPTR(true)
		}
		// reloading the page doesn't look everything up again
		http.Redirect(w, r, strings.TrimSuffix(r.URL.Path+"?"+params.Encode(), "?"), http.StatusSeeOther)
		return
	}

	for i, d := range data.Rows {
		d = deliverability.last(d)
		d.HasZone = fileExists(filepath.Join(BindZonesDir, d.Domain+".zone"))
		data.Rows[i] = d
	}
	for _, d := range mine {
		switch deliverability.last(d).Overall() {
		case "bad":
			data.Bad++
		case "":
			data.Unchecked++
		}
	}
	// once per visit, not again on every page, search or sort
	if !scope.IsReseller() && r.URL.RawQuery == "" {
		if p, ok := securityPTR(false); ok {
			category := "warning"
			if p.Label == "At risk" {
				category = "error"
			}
			data.Flashes = append(data.Flashes, auth.Flash{Category: category, Message: "Reverse DNS (PTR): " + p.Now + " " + p.Act + " Details are in the Security center."})
		}
	}
	data.SortExtra = url.Values{}
	for _, k := range []string{"q", "status"} {
		if v := params.Get(k); v != "" {
			data.SortExtra.Set(k, v)
		}
	}
	params.Set("refresh", "1")
	data.Again = "?" + params.Encode()
	webtemplates.Render(w, "emails_deliverability.html", data)
}
