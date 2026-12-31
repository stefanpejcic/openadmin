package handlers

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"openadmin/internal/auth"
	"openadmin/internal/bootstrap"
	"openadmin/internal/safefile"
)

// setupDomain is how far the domain got: ssl, panel, admin, then ready. Error says what stopped it
type setupDomain struct {
	Name  string `json:"name,omitempty"`
	Stage string `json:"stage,omitempty"`
	Error string `json:"error,omitempty"`
}

// setupDNSResult is where a domain points: here, cloudflare, other, ipv6 or none
type setupDNSResult struct {
	Domain string   `json:"domain"`
	State  string   `json:"state"`
	IPs    []string `json:"ips,omitempty"`
}

// setupLookup asks public DNS servers, the server's own resolver can keep an old answer for hours, swapped in tests
var setupLookup = func(ctx context.Context, domain string) ([]net.IP, error) {
	var last error
	for _, server := range []string{"1.1.1.1:53", "8.8.8.8:53", ""} {
		res := &net.Resolver{}
		if server != "" {
			res.PreferGo = true
			res.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, server)
			}
		}
		try, cancel := context.WithTimeout(ctx, 3*time.Second)
		ips, err := res.LookupIP(try, "ip", domain)
		cancel()
		if err == nil {
			return ips, nil
		}
		var dnsErr *net.DNSError
		if errors.As(err, &dnsErr) && dnsErr.IsNotFound {
			return nil, nil
		}
		last = err
	}
	return nil, last
}

// setupLocalIPs are the addresses of this server's own interfaces, swapped in tests
var setupLocalIPs = func() []net.IP {
	var out []net.IP
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok {
			out = append(out, n.IP)
		}
	}
	return out
}

func (s *Setup) checkDNS(ctx context.Context, domain string) (setupDNSResult, error) {
	res := setupDNSResult{Domain: domain}
	ips, err := setupLookup(ctx, domain)
	if err != nil {
		return res, err
	}
	local := setupLocalIPs()
	if ip := net.ParseIP(s.PublicIP); ip != nil {
		local = append(local, ip)
	}
	isOurs := func(ip net.IP) bool { return slices.ContainsFunc(local, ip.Equal) }
	isCF := func(ip net.IP) bool {
		return slices.ContainsFunc(secCloudflareNets, func(n *net.IPNet) bool { return n.Contains(ip) })
	}
	var v4, v6 []net.IP
	for _, ip := range ips {
		res.IPs = append(res.IPs, ip.String())
		if ip.To4() != nil {
			v4 = append(v4, ip)
		} else {
			v6 = append(v6, ip)
		}
	}
	all := func(list []net.IP, f func(net.IP) bool) bool {
		return !slices.ContainsFunc(list, func(ip net.IP) bool { return !f(ip) })
	}
	switch {
	case len(ips) == 0:
		res.State = "none"
	case all(ips, isCF):
		res.State = "cloudflare"
	case !all(v4, isOurs) || len(v4) == 0 && !all(v6, isOurs):
		res.State = "other"
	case !all(v6, isOurs):
		// Let's Encrypt goes over IPv6 first, a record left from an older server breaks the certificate
		res.State = "ipv6"
	default:
		res.State = "here"
	}
	return res, nil
}

func setupDomainName(v string) (string, error) {
	d := strings.ToLower(strings.TrimSpace(v))
	d = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(d, "https://"), "http://"), "/")
	if !isDomain(d) || len(d) > 253 {
		return "", setupBad("domain", "Enter a domain like panel.example.com.")
	}
	return d, nil
}

// ServeDNS handles POST /onboarding/dns: where the domain points right now
func (s *Setup) ServeDNS(w http.ResponseWriter, r *http.Request) {
	domain, err := setupDomainName(r.PostFormValue("domain"))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	res, err := s.checkDNS(r.Context(), domain)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "The DNS servers did not answer, try again.")
		return
	}
	writeJSON(w, res)
}

// applyServer saves the domain only when it points here, otherwise the server keeps its address and nobody is locked out
func (s *Setup) applyServer(v map[string]string) error {
	if strings.TrimSpace(v["domain"]) == "" {
		return nil
	}
	domain, err := setupDomainName(v["domain"])
	if err != nil {
		return err
	}
	st := loadSetupState()
	if st.Domain.Name == domain && st.Domain.Error == "" && (st.Domain.Stage == "ready" || setupJobList()["domain"].State == "run") {
		return nil
	}
	s.startDomain(domain)
	return nil
}

// ServeDomainRetry handles POST /onboarding/domain/retry
func (s *Setup) ServeDomainRetry(w http.ResponseWriter, r *http.Request) {
	st := loadSetupState()
	if st.Domain.Name == "" {
		writeJSONError(w, http.StatusBadRequest, "No domain was set.")
		return
	}
	if setupJobList()["domain"].State != "run" {
		s.startDomain(st.Domain.Name)
	}
	writeJSON(w, s.status(loadSetupState(), auth.CurrentUser(r)))
}

func setSetupDomain(d setupDomain) {
	_, _ = updateSetupState(func(st *setupState) { st.Domain = d })
}

// how often and how long the certificate and the two panels are checked, short in tests
var setupDomainPoll, setupDomainWait = time.Second, 3 * time.Minute

// startDomain sets the domain, waits for its certificate and checks both panels on it, the page stays on its address meanwhile
func (s *Setup) startDomain(domain string) {
	setSetupDomain(setupDomain{Name: domain, Stage: "dns"})
	startSetupJob("domain", func() (string, error) {
		// another domain was entered in the meantime, this one doesn't matter anymore
		old := func() bool { return loadSetupState().Domain.Name != domain }
		fail := func(stage, msg string) (string, error) {
			if old() {
				return "", nil
			}
			setSetupDomain(setupDomain{Name: domain, Stage: stage, Error: msg})
			return "", errors.New(msg)
		}
		res, err := s.checkDNS(context.Background(), domain)
		if err != nil {
			return fail("dns", "The DNS servers did not answer, try again.")
		}
		if res.State != "here" && res.State != "cloudflare" {
			return fail("dns", domain+" does not point to this server yet.")
		}
		if old() {
			return "", nil
		}
		setSetupDomain(setupDomain{Name: domain, Stage: "ssl"})
		started := time.Now()
		if generalAdminDomain() != domain {
			// with a mail server this one waits for the certificate itself, the checks below don't have to wait for it
			setupJobs.wg.Go(func() {
				generalSetDomainRun(domain)
				_ = os.WriteFile(GeneralOpenadminRestartFlagPath, []byte("Restart needed"), 0644)
				setupReloadPanel()
			})
		}
		wait := func(ok func() bool) bool {
			for end := time.Now().Add(setupDomainWait); time.Now().Before(end) && !old(); time.Sleep(setupDomainPoll) {
				if ok() {
					return true
				}
			}
			return false
		}
		if !wait(func() bool { return setupHasCert(domain) }) {
			return fail("ssl", setupCertReason(domain, started))
		}
		setSetupDomain(setupDomain{Name: domain, Stage: "panel"})
		setupReloadPanel()
		if !wait(func() bool { return setupHTTPS(domain, generalOpenpanelPort()) }) {
			return fail("panel", "OpenPanel does not open on "+domain+" yet.")
		}
		setSetupDomain(setupDomain{Name: domain, Stage: "admin"})
		// OpenAdmin takes the new certificate when it loads again at the end, until then it's enough that it can be loaded
		if !wait(func() bool { return setupHTTPS(domain, generalOpenadminPort()) || setupCertLoads(domain) }) {
			return fail("admin", "OpenAdmin does not open on "+domain+" yet.")
		}
		setSetupDomain(setupDomain{Name: domain, Stage: "ready"})
		return "", nil
	})
}

var setupHasCert = func(domain string) bool {
	_, ok := bootstrap.CheckSSLExists(domain)
	return ok
}

// setupCertLoads tells if the certificate and its key belong together, cover the domain and are valid now
var setupCertLoads = func(domain string) bool {
	p, ok := bootstrap.CheckSSLExists(domain)
	if !ok {
		return false
	}
	pair, err := tls.LoadX509KeyPair(p.CertFile, p.KeyFile)
	if err != nil {
		return false
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	return err == nil && leaf.VerifyHostname(domain) == nil && time.Now().Before(leaf.NotAfter)
}

// nil means the ones of the system, tests add their own
var setupRootCAs *x509.CertPool

// setupHTTPS opens the domain on this server with a certificate check, the way a browser would, swapped in tests
var setupHTTPS = func(domain, port string) bool {
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS12, RootCAs: setupRootCAs},
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort("127.0.0.1", port))
		},
	}
	defer tr.CloseIdleConnections()
	c := &http.Client{Timeout: 5 * time.Second, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	// with the port in the address, OpenAdmin drops requests without it
	resp, err := c.Get("https://" + net.JoinHostPort(domain, port) + "/")
	var unknown x509.UnknownAuthorityError
	if errors.As(err, &unknown) {
		// an own certificate the admin uploaded, it works even if this server doesn't know who signed it
		p, ok := bootstrap.CheckSSLExists(domain)
		return ok && p.CertType == "custom"
	}
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	_ = resp.Body.Close()
	return resp.StatusCode < 500
}

var setupCaddyLog = func(since time.Time) string {
	out, _ := exec.Command("podman", "logs", "--since", since.Format(time.RFC3339), "caddy").CombinedOutput()
	return string(out)
}

// setupCertReason reads why there is no certificate from Caddy's log
func setupCertReason(domain string, since time.Time) string {
	reason := "There is no certificate yet, it can take a few more minutes. You can go on and try again later."
	for _, line := range strings.Split(setupCaddyLog(since), "\n") {
		if !strings.Contains(line, domain) || !strings.Contains(line, "error") {
			continue
		}
		l := strings.ToLower(line)
		switch {
		case strings.Contains(l, "ratelimited"):
			return "Let's Encrypt gave out too many certificates for this domain lately. Try again tomorrow or use another subdomain."
		case strings.Contains(l, "caa"):
			return "A CAA record of the domain does not allow Let's Encrypt."
		case strings.Contains(l, "nxdomain"), strings.Contains(l, "no valid a records"):
			reason = "Let's Encrypt does not see the DNS record yet. Try again in a few minutes."
		case strings.Contains(l, "timeout during connect"), strings.Contains(l, "connection refused"), strings.Contains(l, "firewall"):
			reason = "Let's Encrypt can't reach port 80. Open it at your provider, then try again."
		}
	}
	return reason
}

// --- staying signed in on the new address ---

// SetupLoginPath has the hash of the one login link for the new address, it works once and for five minutes
var SetupLoginPath = "/etc/openpanel/openadmin/config/setup_login.json"

const setupLoginFor = 5 * time.Minute

type setupLogin struct {
	Hash    string    `json:"hash"`
	UserID  int64     `json:"user_id"`
	Keep    bool      `json:"keep"`
	Expires time.Time `json:"expires"`
}

var setupLoginMu sync.Mutex

func setupLoginHash(token string) string {
	sum := sha256.Sum256([]byte("openadmin setup " + token))
	return hex.EncodeToString(sum[:])
}

func newSetupLogin(userID int64, keep bool) (string, error) {
	setupLoginMu.Lock()
	defer setupLoginMu.Unlock()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	token := hex.EncodeToString(b)
	raw, err := json.Marshal(setupLogin{Hash: setupLoginHash(token), UserID: userID, Keep: keep, Expires: time.Now().Add(setupLoginFor)})
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(SetupLoginPath), 0755); err != nil {
		return "", err
	}
	return token, safefile.Write(SetupLoginPath, raw, 0600)
}

// takeSetupLogin gives the account behind the token and removes it, a wrong token leaves the right one alone
func takeSetupLogin(token string) (setupLogin, bool) {
	setupLoginMu.Lock()
	defer setupLoginMu.Unlock()
	raw, err := os.ReadFile(SetupLoginPath)
	if err != nil {
		return setupLogin{}, false
	}
	var l setupLogin
	if json.Unmarshal(raw, &l) != nil || l.Hash == "" || l.Hash != setupLoginHash(token) {
		return setupLogin{}, false
	}
	if err := os.Remove(SetupLoginPath); err != nil {
		return setupLogin{}, false
	}
	return l, time.Now().Before(l.Expires)
}

// setupGoTo is where the links of the last page lead
var setupGoTo = map[string]string{"passkey": "/security/passkeys", "tour": "/dashboard?tour=1", "plans": "/plans", "servers": "/server/cluster"}

// ServeLogin handles GET /onboarding/login/{token}, the first page on the new address
func (s *Setup) ServeLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	next := setupGoTo[r.URL.Query().Get("to")]
	if next == "" {
		next = "/dashboard"
	}
	if auth.CurrentUser(r) == nil {
		l, ok := takeSetupLogin(r.PathValue("token"))
		if ok {
			u, err := s.DB.UserByID(l.UserID)
			ok = err == nil && u.IsActive && auth.LoginUserFor(w, r, s.Sessions, u, clientIP(r), l.Keep) == nil
		}
		if !ok {
			http.Redirect(w, r, "/login", http.StatusSeeOther)
			return
		}
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// ServeFinish handles POST /onboarding/finish: closes the setup and, when the domain works, moves this admin to it
func (s *Setup) ServeFinish(w http.ResponseWriter, r *http.Request) {
	if err := dismissQuickStart(); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "The setup could not be closed.")
		return
	}
	st, err := updateSetupState(func(st *setupState) { st.Celebrated = true })
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "The setup could not be saved.")
		return
	}
	u := auth.CurrentUser(r)
	host, _, splitErr := net.SplitHostPort(r.Host)
	if splitErr != nil {
		host = r.Host
	}
	if st.Domain.Stage != "ready" || strings.EqualFold(host, st.Domain.Name) || r.PostFormValue("switch") != "1" {
		writeJSON(w, map[string]string{"url": ""})
		return
	}
	// a login that ends with the browser stays that way
	keep := true
	if sess, err := s.Sessions.Get(r); err == nil {
		keep = sess.Values["until"] == nil
	}
	token, err := newSetupLogin(u.ID, keep)
	if err != nil {
		writeJSON(w, map[string]string{"url": ""})
		return
	}
	// this process still serves the old address, a new one takes over with the domain's certificate
	setupJobs.wg.Go(func() {
		waitSetupJobs(setupFinishWait)
		if s.Restart != nil {
			s.Restart()
			return
		}
		restartAdmin()
	})
	writeJSON(w, map[string]string{"url": "https://" + net.JoinHostPort(st.Domain.Name, generalOpenadminPort()) + "/onboarding/login/" + token})
}

// setupFinishWait is how long the last page waits for jobs that would stop with this process
var setupFinishWait = 20 * time.Second
