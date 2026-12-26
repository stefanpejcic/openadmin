package handlers

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"openadmin/internal/safefile"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// the feed openpanel.com/security/vulnerabilities/ is built from, refreshed daily by the vulnfeed workflow
var secVulnFeedURL = "https://raw.githubusercontent.com/stefanpejcic/OpenPanel/vulnfeed-data/vulnfeed.json"

// SecVulnCachePath keeps the last feed across restarts, so the row isn't empty after an update
var SecVulnCachePath = "/var/cache/openadmin/vulnfeed.json"

type secVulnSaved struct {
	Findings []secVulnFinding  `json:"findings"`
	Versions map[string]string `json:"versions"`
	// Patched is the CVEs each package's changelog names as fixed
	Patched map[string][]string `json:"patched"`
	At      time.Time           `json:"at"`
}

type secVulnFinding struct {
	ID        string `json:"id"`
	Component string `json:"component"`
	Title     string `json:"title"`
	Severity  string `json:"severity"`
	Detail    string `json:"detail"`
	Status    string `json:"status"`
}

// the host packages every server runs, read with our own commands and never with the feed's check field
var secVulnTools = []struct {
	name string
	cmd  []string
}{
	{"Podman", []string{"podman", "--version"}},
	{"crun", []string{"crun", "--version"}},
	{"runc", []string{"runc", "--version"}},
	{"aardvark-dns", []string{"/usr/libexec/podman/aardvark-dns", "--version"}},
	{"aardvark-dns", []string{"/usr/lib/podman/aardvark-dns", "--version"}},
}

var secVulnFeedRun = func(ctx context.Context) ([]secVulnFinding, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, secVulnFeedURL, nil)
	if err != nil {
		return nil, err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("vulnerability feed: %s", res.Status)
	}
	var feed struct {
		Findings []secVulnFinding `json:"findings"`
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(&feed); err != nil {
		return nil, err
	}
	return feed.Findings, nil
}

var secVulnVersionsRun = func(ctx context.Context) map[string]string {
	out := map[string]string{}
	for _, t := range secVulnTools {
		if out[t.name] != "" {
			continue
		}
		b, err := exec.CommandContext(ctx, t.cmd[0], t.cmd[1:]...).Output()
		if err != nil {
			continue
		}
		if v := secVersionRe.FindString(string(b)); v != "" {
			out[t.name] = v
		}
	}
	return out
}

var secCVERe = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

// secVulnPatchedRun lists the CVEs each package's own changelog says are fixed, distros backport fixes without moving the upstream version
var secVulnPatchedRun = func(ctx context.Context) map[string][]string {
	out := map[string][]string{}
	for _, name := range []string{"Podman", "crun", "runc", "aardvark-dns"} {
		pkg := strings.ToLower(name)
		var text []byte
		if b, err := exec.CommandContext(ctx, "rpm", "-q", "--changelog", pkg).Output(); err == nil {
			text = b
		} else if f, err := os.Open("/usr/share/doc/" + pkg + "/changelog.Debian.gz"); err == nil {
			if z, err := gzip.NewReader(f); err == nil {
				text, _ = io.ReadAll(io.LimitReader(z, 4<<20))
			}
			f.Close()
		}
		seen := map[string]bool{}
		for _, id := range secCVERe.FindAll(text, -1) {
			if !seen[string(id)] {
				seen[string(id)] = true
				out[name] = append(out[name], string(id))
			}
		}
	}
	return out
}

var secVulnCache struct {
	sync.Mutex
	findings []secVulnFinding
	versions map[string]string
	patched  map[string][]string
	// at is when the feed last came in, next when to ask for it again
	at, next time.Time
	fetching bool
	loaded   bool
}

// secVulnSaveLocked keeps the feed and the host's versions for the next start
func secVulnSaveLocked() {
	c := &secVulnCache
	if c.findings == nil {
		return
	}
	if b, err := json.Marshal(secVulnSaved{c.findings, c.versions, c.patched, c.at}); err == nil {
		_ = os.MkdirAll(filepath.Dir(SecVulnCachePath), 0o755)
		_ = safefile.Write(SecVulnCachePath, b, 0o600)
	}
}

// secVulnRefreshHost reads the installed versions again, every check does it so an update shows up right away
func secVulnRefreshHost(ctx context.Context) {
	v := secVulnVersionsRun(ctx)
	if len(v) == 0 {
		return
	}
	p := secVulnPatchedRun(ctx)
	c := &secVulnCache
	c.Lock()
	defer c.Unlock()
	c.versions, c.patched = v, p
	secVulnSaveLocked()
}

// secVulnData never waits on the network, a stale or missing feed is fetched in the background for the next check
func secVulnData() ([]secVulnFinding, map[string]string, map[string][]string) {
	c := &secVulnCache
	c.Lock()
	defer c.Unlock()
	if !c.loaded {
		c.loaded = true
		var saved secVulnSaved
		if b, err := os.ReadFile(SecVulnCachePath); err == nil && json.Unmarshal(b, &saved) == nil && saved.Findings != nil {
			c.findings, c.versions, c.patched, c.at = saved.Findings, saved.Versions, saved.Patched, saved.At
			c.next = saved.At.Add(24 * time.Hour)
		}
	}
	if !c.fetching && time.Now().After(c.next) {
		c.fetching = true
		host := c.versions == nil
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			f, err := secVulnFeedRun(ctx)
			if host {
				secVulnRefreshHost(ctx)
			}
			c.Lock()
			defer c.Unlock()
			c.fetching = false
			if err != nil {
				// the old feed stays up, try again soon
				c.next = time.Now().Add(15 * time.Minute)
				return
			}
			c.findings, c.at, c.next = f, time.Now(), time.Now().Add(24*time.Hour)
			secVulnSaveLocked()
		}()
	}
	return c.findings, c.versions, c.patched
}

var (
	secVersionRe = regexp.MustCompile(`\d+\.\d+(\.\d+)?`)
	secRangeRe   = regexp.MustCompile(`(>=|<=|>|<)\s*v?(\d+(?:\.\d+)+)`)
	secToRe      = regexp.MustCompile(`v?(\d+(?:\.\d+)+)\s+to\s+v?(\d+(?:\.\d+)+)`)
	secFixedRe   = regexp.MustCompile(`fixed in v?(\d+(?:\.\d+)+)`)
)

// secCmpVersion compares dotted numbers, -rc and other suffixes are ignored
func secCmpVersion(a, b string) int {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(strings.TrimFunc(pa[i], func(r rune) bool { return r < '0' || r > '9' }))
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(strings.TrimFunc(pb[i], func(r rune) bool { return r < '0' || r > '9' }))
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

// secVulnAffects reads the feed's detail ranges, known is false when no clause gives an upper bound
func secVulnAffects(detail, version string) (affected, known bool, fixed string) {
	// a release that reached the fix of its own branch is fixed, the other branches' ranges overlap it
	branch := secBranchFix(detail, version)
	if branch != "" && secCmpVersion(version, branch) >= 0 {
		return false, true, ""
	}
	for _, clause := range strings.Split(detail, ";") {
		if strings.Contains(clause, "None") {
			continue
		}
		lo, loInc, hi, hiInc := "", true, "", false
		if m := secToRe.FindStringSubmatch(clause); m != nil {
			lo, hi, hiInc = m[1], m[2], true
		}
		for _, m := range secRangeRe.FindAllStringSubmatch(clause, -1) {
			switch m[1] {
			case ">=":
				lo, loInc = m[2], true
			case ">":
				lo, loInc = m[2], false
			case "<=":
				hi, hiInc = m[2], true
			case "<":
				hi, hiInc = m[2], false
			}
		}
		f := ""
		if m := secFixedRe.FindStringSubmatch(clause); m != nil {
			f = m[1]
			if hi == "" {
				hi, hiInc = f, false
			}
		}
		if hi == "" {
			continue
		}
		known = true
		if lo != "" {
			if c := secCmpVersion(version, lo); c < 0 || c == 0 && !loInc {
				continue
			}
		}
		if c := secCmpVersion(version, hi); c < 0 || c == 0 && hiInc {
			if branch != "" {
				f = branch
			}
			return true, true, f
		}
	}
	return false, known, ""
}

// secBranchFix is the fixed version on the same major.minor as version, else the same major
func secBranchFix(detail, version string) string {
	parts := strings.Split(version, ".")
	best, bestLen := "", 0
	for _, m := range secFixedRe.FindAllStringSubmatch(detail, -1) {
		fp := strings.Split(m[1], ".")
		n := 0
		for n < 2 && n < len(fp) && n < len(parts) && fp[n] == parts[n] {
			n++
		}
		if n > bestLen {
			best, bestLen = m[1], n
		}
	}
	return best
}

// secVulnRow lists open advisories that match the versions installed here
func secVulnRow(findings []secVulnFinding, versions map[string]string, patched map[string][]string) SecRow {
	r := SecRow{ID: "known_vulns", Stage: "server", Name: "Known vulnerabilities", Tool: "OpenPanel vulnerability feed",
		Does: "Compares the container runtime on this server (Podman, crun, runc, aardvark-dns) with the advisories OpenPanel tracks every day.",
		Why:  "Every account runs in a container. A hole in the container runtime can let one account reach the server or other accounts, so its updates matter more than most.",
		Rec:  "Install the operating system updates from the [Terminal](/terminal) (dnf upgrade or apt upgrade), then check again. Advisories the installed package's changelog names as fixed are left out, your distribution may still have patched others without saying so. Every advisory OpenPanel tracks is listed on openpanel.com/security/vulnerabilities."}
	if findings == nil || len(versions) == 0 {
		r.State = "unknown"
		r.Now = "Waiting for the vulnerability feed, it shows up on the next check."
		secStatus(&r)
		return r
	}
	type hit struct {
		f     secVulnFinding
		fixed string
	}
	var hits []hit
	unpinned, backported := 0, 0
	var harmless []string
	worst := 0
	rank := map[string]int{"CRITICAL": 3, "HIGH": 2, "MEDIUM": 1}
	for _, f := range findings {
		v, ok := versions[f.Component]
		if !ok || f.Status != "open" && f.Status != "not_affected" {
			continue
		}
		affected, known, fixed := secVulnAffects(f.Detail, v)
		// the version matches, but we checked that the way OpenPanel runs containers is safe from it
		if f.Status == "not_affected" {
			if affected && rank[f.Severity] > 0 && !slices.Contains(patched[f.Component], f.ID) {
				harmless = append(harmless, f.ID)
			}
			continue
		}
		if !known {
			unpinned++
			continue
		}
		if affected && rank[f.Severity] > 0 {
			if slices.Contains(patched[f.Component], f.ID) {
				backported++
				continue
			}
			hits = append(hits, hit{f, fixed})
			worst = max(worst, rank[f.Severity])
		}
	}
	sort.SliceStable(hits, func(i, j int) bool { return rank[hits[i].f.Severity] > rank[hits[j].f.Severity] })
	var have []string
	for _, name := range []string{"Podman", "crun", "runc", "aardvark-dns"} {
		if v := versions[name]; v != "" {
			have = append(have, name+" "+v)
		}
	}
	switch {
	case len(hits) == 0:
		r.State = "on"
		r.Now = "No known critical, high or medium issue affects " + secShortList(have) + "."
		if len(harmless) > 0 {
			r.Now = "No known critical, high or medium issue in " + secShortList(have) + " puts accounts or the server at risk."
		}
	case worst >= 2:
		r.State = "warn"
		r.Now = secPlural(len(hits), "known issue affects", "known issues affect") + " the container runtime on this server."
	default:
		r.State = "partial"
		r.Now = secPlural(len(hits), "medium issue affects", "medium issues affect") + " the container runtime on this server."
	}
	for i, h := range hits {
		if i == 8 {
			r.ActLines = append(r.ActLines, fmt.Sprintf("%d more on openpanel.com.", len(hits)-8))
			break
		}
		line := h.f.Component + " " + versions[h.f.Component] + ": " + h.f.ID + " (" + strings.ToLower(h.f.Severity) + ")"
		if h.fixed != "" {
			line += ", fixed in " + h.fixed
		}
		r.ActLines = append(r.ActLines, line+".")
	}
	if len(harmless) > 0 {
		r.ActLines = append(r.ActLines, secPlural(len(harmless), "advisory matches", "advisories match")+" the installed versions but can't be used against other accounts or the server the way OpenPanel runs containers: "+strings.Join(harmless, ", ")+". If you run containers of your own as root, use only images you trust.")
	}
	if backported > 0 {
		r.ActLines = append(r.ActLines, secPlural(backported, "advisory is", "advisories are")+" left out, the installed package already has the fix.")
	}
	if unpinned > 0 {
		r.ActLines = append(r.ActLines, secPlural(unpinned, "more advisory has", "more advisories have")+" no version range yet, see openpanel.com.")
	}
	secStatus(&r)
	return r
}
