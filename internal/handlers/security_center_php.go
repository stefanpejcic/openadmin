package handlers

import (
	"bufio"
	"database/sql"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

// SecHomeRoot is where account contexts live, tests point it at a temp dir
var SecHomeRoot = "/home"

// secReadTenantFile reads a small file an account owns and can swap out: no symlink, pipe or device, and never more than max bytes
func secReadTenantFile(path string, max int64) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return io.ReadAll(io.LimitReader(f, max))
}

var secPHPCache struct {
	sync.Mutex
	at, report time.Time
	snuffle    map[string]map[string]string
	inis       []secPHPIni
}

// phpState reads every account's compose and php.ini files once per check and keeps them for two minutes, not on each page view
func (s *SecurityCenter) phpState(report time.Time) (map[string]map[string]string, []secPHPIni) {
	c := &secPHPCache
	c.Lock()
	defer c.Unlock()
	if c.snuffle != nil && c.inis != nil && c.report.Equal(report) && time.Since(c.at) < 2*time.Minute {
		return c.snuffle, c.inis
	}
	c.snuffle, c.inis = s.snuffleupagusAccounts(), s.phpInis()
	c.at, c.report = time.Now(), report
	return c.snuffle, c.inis
}

var secFPMServiceRe = regexp.MustCompile(`^(\s+)php-fpm-([0-9]+\.[0-9]+):\s*$`)

// secSnuffleupagusModes reads off, log or block per php-fpm service the way opencli php-snuffleupagus does: from the ini mounted into conf.d
func secSnuffleupagusModes(compose string) map[string]string {
	modes := map[string]string{}
	version, indent := "", -1
	sc := bufio.NewScanner(strings.NewReader(compose))
	for sc.Scan() {
		l := sc.Text()
		t := strings.TrimSpace(l)
		if m := secFPMServiceRe.FindStringSubmatch(l); m != nil {
			version, indent = m[2], len(m[1])
			modes[version] = "off"
			continue
		}
		if version == "" || t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if len(l)-len(strings.TrimLeft(l, " ")) <= indent {
			version = ""
			continue
		}
		if strings.Contains(l, ":/usr/local/etc/php/conf.d/zz-snuffleupagus.ini") {
			switch {
			case strings.Contains(l, "/enforce.ini:"):
				modes[version] = "block"
			case strings.Contains(l, "/simulation.ini:"):
				modes[version] = "log"
			}
		}
	}
	return modes
}

// snuffleupagusAccounts is every account's php-fpm versions and their mode, nil when the panel db can't be read
func (s *SecurityCenter) snuffleupagusAccounts() map[string]map[string]string {
	if s.MySQL == nil {
		return nil
	}
	rows, err := s.MySQL.Query(`SELECT username, server FROM users ORDER BY username`)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := map[string]map[string]string{}
	for rows.Next() {
		var user string
		var server sql.NullString
		if rows.Scan(&user, &server) != nil {
			continue
		}
		ctx := user
		if server.Valid && server.String != "" && server.String != "default" {
			ctx = server.String
		}
		if strings.ContainsAny(ctx, "/.") {
			continue
		}
		b, err := secReadTenantFile(filepath.Join(SecHomeRoot, ctx, "docker-compose.yml"), 4<<20)
		if err != nil {
			continue
		}
		if m := secSnuffleupagusModes(string(b)); len(m) > 0 {
			out[user] = m
		}
	}
	return out
}

// secSnuffleupagusRow counts accounts per mode, an account counts by its strongest version so a single blocking version isn't called off
func secSnuffleupagusRow(installed bool, accounts map[string]map[string]string, serverRules string) (SecRow, bool) {
	if accounts == nil {
		return SecRow{}, false
	}
	r := SecRow{ID: "php_snuffleupagus", Stage: "web", Name: "PHP function guard", Tool: "Snuffleupagus", Optional: true, Docs: "https://openpanel.com/docs/panel/php/snuffleupagus/",
		Does: "Stops PHP from running dangerous functions such as system(), exec() or eval() on uploaded code, per account and PHP version.",
		Why:  "Most hacked websites run a web shell that a vulnerable plugin let in. Blocking the calls it needs stops the shell even when the hole itself is still open.",
		Rec:  "Optional. Users turn it on per PHP version in their panel, or run: opencli php-snuffleupagus <user> <version> block. Start with Log only for a few days, then switch to Block. Add server-wide rules in [PHP settings](/settings/php). It adds about 5 ms to a WordPress page."}
	if !installed {
		r.State = "missing"
		r.Now = "The extension isn't on this server yet. Run opencli update --force to fetch it."
		secStatus(&r)
		return r, true
	}
	var block, log, off []string
	for user, versions := range accounts {
		best := "off"
		for _, m := range versions {
			if m == "block" || m == "log" && best == "off" {
				best = m
			}
		}
		switch best {
		case "block":
			block = append(block, user)
		case "log":
			log = append(log, user)
		default:
			off = append(off, user)
		}
	}
	sort.Strings(block)
	sort.Strings(log)
	total := len(block) + len(log) + len(off)
	switch {
	case total == 0:
		r.State = "off"
		r.Now = "No account runs PHP yet."
	case len(block) == total:
		r.State = "on"
		r.Now = "Blocks dangerous PHP calls for every account."
	case len(block) > 0:
		r.State = "on"
		r.Now = "Blocks for " + secPlural(len(block), "account", "accounts") + ", off for " + secPlural(len(off), "account", "accounts") + secLogOnly(len(log)) + "."
	case len(log) > 0:
		r.State = "partial"
		r.Now = "Only logs dangerous calls for " + secPlural(len(log), "account", "accounts") + ", nothing is blocked."
	default:
		r.State = "off"
		r.Now = "Off for every account."
	}
	if len(block) > 0 {
		r.ActLines = append(r.ActLines, "Block: "+secShortList(block))
	}
	if len(log) > 0 {
		r.ActLines = append(r.ActLines, "Log only: "+secShortList(log))
	}
	if n := secRuleLines(serverRules); n > 0 {
		r.ActLines = append(r.ActLines, "Server rules of your own: "+secPlural(n, "rule", "rules")+".")
	}
	if len(block)+len(log) > 0 {
		r.ActLines = append(r.ActLines, "Users see the calls it caught on their PHP page.")
	}
	secStatus(&r)
	return r, true
}

func secLogOnly(n int) string {
	if n == 0 {
		return ""
	}
	return ", log only for " + secPlural(n, "account", "accounts")
}

// secRuleLines counts lines that aren't blank or comments
func secRuleLines(rules string) (n int) {
	for _, l := range strings.Split(rules, "\n") {
		if t := strings.TrimSpace(l); t != "" && !strings.HasPrefix(t, "#") {
			n++
		}
	}
	return n
}

// secSnuffleupagusInstalled is true once update has put at least one build of the extension in place
var secSnuffleupagusInstalled = func() bool {
	m, _ := filepath.Glob(filepath.Join(spDir, "snuffleupagus_lin_*.so"))
	return len(m) > 0
}
