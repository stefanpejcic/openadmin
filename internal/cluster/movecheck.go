package cluster

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"openadmin/internal/config"
)

const (
	sizeTTL  = 10 * time.Minute
	sizeMax  = 30 * time.Minute
	sizeWait = 15 * time.Second
	sizePoll = time.Second
	warnPct  = 90
)

// LowPrio wraps a disk heavy command, set by main
var LowPrio = func(_ bool, name string, args ...string) (string, []string) { return name, args }

var (
	mailAccountsPath = "/usr/local/mail/openmail/docker-data/dms/config/postfix-accounts.cf"
	mailForwardsPath = "/usr/local/mail/openmail/docker-data/dms/config/postfix-virtual.cf"
	mailComposePath  = "/usr/local/mail/openmail/compose.yml"
	mailPathRe       = regexp.MustCompile(`^/[A-Za-z0-9._/-]*$`)
)

// MoveIssue is one thing wrong with a move, Code is what the admin sends back to accept it
type MoveIssue struct {
	Code string `json:"code"`
	Text string `json:"text"`
}

// MoveCheck is what the admin sees before a move, blockers can't be accepted
type MoveCheck struct {
	Pending  bool        `json:"pending"`
	Blockers []MoveIssue `json:"blockers"`
	Warnings []MoveIssue `json:"warnings"`
	Needed   int64       `json:"needed_bytes"`
	Free     int64       `json:"free_bytes"`
	needs    []string
}

// MoveConfirmError means the move is possible but has warnings nobody accepted yet
type MoveConfirmError struct{ Issues []MoveIssue }

func (e *MoveConfirmError) Error() string {
	var texts, codes []string
	for _, i := range e.Issues {
		texts, codes = append(texts, i.Text), append(codes, i.Code)
	}
	return strings.Join(texts, " ") + " To move it anyway, confirm with accept=" + strings.Join(codes, ",")
}

// verdict is nil when the move can go on with what the admin accepted
func (c *MoveCheck) verdict(accept []string) error {
	if len(c.Blockers) > 0 {
		var texts []string
		for _, b := range c.Blockers {
			texts = append(texts, b.Text)
		}
		return errors.New(strings.Join(texts, " "))
	}
	var open []MoveIssue
	for _, w := range c.Warnings {
		if !hasString(accept, w.Code) {
			open = append(open, w)
		}
	}
	if len(open) > 0 {
		return &MoveConfirmError{Issues: open}
	}
	return nil
}

type duSize struct {
	Bytes  int64 `json:"bytes"`
	Inodes int64 `json:"inodes"`
}

// moveSource is what the account has and needs, Ready is false while its files are still counted
type moveSource struct {
	Ready     bool   `json:"ready"`
	SizeError string `json:"size_error,omitempty"`
	Home      duSize `json:"home"`
	Mail      duSize `json:"mail"`
	MailStore string `json:"mail_store"`
	Addresses int    `json:"addresses"`
	Domains   int    `json:"domains"`
	Zones     int    `json:"zones"`
	FTP       int    `json:"ftp"`
	// averages from opencli docker-collect_stats, 0 without samples
	CPU float64 `json:"cpu"`
	RAM int64   `json:"ram"`

	Context     string   `json:"context"` // linux user and home folder, not always the account's name
	Plan        movePlan `json:"plan"`
	DedicatedIP bool     `json:"dedicated_ip"`
	Version     string   `json:"version"`
	Arch        string   `json:"arch"`
	SSHError    string   `json:"ssh_error,omitempty"`
}

type movePlan struct {
	Name   string            `json:"name"`
	Limits map[string]string `json:"limits,omitempty"`
}

// targetArgs is what the destination has to look for
type targetArgs struct {
	MailStore string `json:"mail_store"`
	Context   string `json:"context"`
	Plan      string `json:"plan"`
}

type fsSpace struct {
	Dev        uint64 `json:"dev"`
	Total      int64  `json:"total"`
	Free       int64  `json:"free"`
	Inodes     int64  `json:"inodes"`
	InodesFree int64  `json:"inodes_free"`
}

type moveTarget struct {
	Home          fsSpace         `json:"home"`
	Mail          fsSpace         `json:"mail"`
	MailStore     string          `json:"mail_store"`
	MailInstalled bool            `json:"mail_installed"`
	DNSOn         bool            `json:"dns_on"`
	Domains       int             `json:"domains"`
	Load          float64         `json:"load"`
	CPUs          int             `json:"cpus"`
	RAMTotal      int64           `json:"ram_total"`
	RAMFree       int64           `json:"ram_free"`
	ContextTaken  bool            `json:"context_taken"`
	Plan          movePlan        `json:"plan"`
	Version       string          `json:"version"`
	Arch          string          `json:"arch"`
	PodmanError   string          `json:"podman_error,omitempty"`
	Running       map[string]bool `json:"running"` // every container there is, true when it runs
}

type sizeResult struct {
	done       bool
	at         time.Time
	home, mail duSize
	err        string
}

func mailStore() string {
	return strings.TrimSpace(config.Load(config.AdminConfigPath).Get("EMAIL", "email_storage_location", ""))
}

func duCount(ctx context.Context, unit string, args ...string) (int64, error) {
	name, full := LowPrio(true, "du", append([]string{"-sc", unit}, args...)...)
	// du exits with 1 when a file disappears while it counts, the total is still good
	out, err := exec.CommandContext(ctx, name, full...).Output()
	if ctx.Err() != nil {
		return 0, errors.New("counting the files took too long")
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	f := strings.Fields(lines[len(lines)-1])
	if len(f) > 0 {
		if n, perr := strconv.ParseInt(f[0], 10, 64); perr == nil {
			return n, nil
		}
	}
	return 0, fmt.Errorf("could not count the files: %v", err)
}

func duOf(ctx context.Context, args ...string) (duSize, error) {
	b, err := duCount(ctx, "-B1", args...)
	if err != nil {
		return duSize{}, err
	}
	i, err := duCount(ctx, "--inodes", args...)
	return duSize{Bytes: b, Inodes: i}, err
}

// measure counts the same files user-transfer copies, it leaves out docker-data except its volumes
func measure(home string, mailDirs []string) sizeResult {
	ctx, cancel := context.WithTimeout(context.Background(), sizeMax)
	defer cancel()
	res := sizeResult{done: true}
	fail := func(err error) sizeResult {
		res.err, res.at = err.Error(), time.Now()
		return res
	}
	args := []string{"--exclude=" + home + "/docker-data", home}
	if st, err := os.Stat(home + "/docker-data/volumes"); err == nil && st.IsDir() {
		args = append(args, home+"/docker-data/volumes")
	}
	var err error
	if res.home, err = duOf(ctx, args...); err != nil {
		return fail(err)
	}
	if len(mailDirs) > 0 {
		if res.mail, err = duOf(ctx, mailDirs...); err != nil {
			return fail(err)
		}
	}
	res.at = time.Now()
	return res
}

// sizeOf answers from the last count, or starts one in the background
func (m *Manager) sizeOf(account, home string, mailDirs []string) sizeResult {
	m.sizeMu.Lock()
	defer m.sizeMu.Unlock()
	if s, ok := m.sizes[account]; ok && (!s.done || time.Since(s.at) < sizeTTL) {
		if s.err != "" {
			delete(m.sizes, account) // the next check tries again
		}
		return s
	}
	if m.sizes == nil {
		m.sizes = map[string]sizeResult{}
	}
	m.sizes[account] = sizeResult{}
	go func() {
		res := measure(home, mailDirs)
		m.sizeMu.Lock()
		m.sizes[account] = res
		m.sizeMu.Unlock()
	}()
	return sizeResult{}
}

// mailAddresses counts the mailboxes and forwarders of these domains
func mailAddresses(domains []string) int {
	own := map[string]bool{}
	for _, d := range domains {
		own[strings.ToLower(d)] = true
	}
	n := 0
	for _, path := range []string{mailAccountsPath, mailForwardsPath} {
		raw, _ := os.ReadFile(path)
		for _, line := range strings.Split(string(raw), "\n") {
			addr := strings.FieldsFunc(line, func(r rune) bool { return r == '|' || r == ' ' || r == '\t' })
			if len(addr) == 0 {
				continue
			}
			if _, d, ok := strings.Cut(addr[0], "@"); ok && own[strings.ToLower(d)] {
				n++
			}
		}
	}
	return n
}

func (m *Manager) moveSource(account, destIP string) (moveSource, error) {
	src := moveSource{MailStore: mailStore(), Version: m.Version, Arch: runtime.GOARCH}
	info, err := m.accountInfo(account)
	if err != nil {
		return src, err
	}
	src.DedicatedIP = info.DedicatedIP
	var home, plan string
	if err := m.MySQL.QueryRow(`SELECT u.server, p.name FROM users u JOIN plans p ON u.plan_id = p.id WHERE u.username = ?`, account).Scan(&home, &plan); err != nil {
		return src, err
	}
	src.Context = home
	if src.Plan, err = m.planLimits(plan); err != nil {
		return src, err
	}
	if home == "" || strings.ContainsAny(home, "/*?[\\") || strings.HasPrefix(home, ".") {
		return src, errors.New("the account has no valid home folder")
	}
	if raw, err := os.ReadFile("/etc/openpanel/ftp/users/" + home + "/users.list"); err == nil {
		for _, line := range strings.Split(string(raw), "\n") {
			if strings.Contains(line, "|") {
				src.FTP++
			}
		}
	}
	src.CPU, src.RAM = averageUsage("/home/" + home + "/resource_usage.txt")
	src.Domains = len(info.Domains)
	src.Addresses = mailAddresses(info.Domains)
	var mailDirs []string
	for _, d := range info.Domains {
		if _, err := os.Stat("/etc/bind/zones/" + d + ".zone"); err == nil {
			src.Zones++
		}
		if strings.HasPrefix(src.MailStore, "/") {
			if st, err := os.Stat(filepath.Join(src.MailStore, d)); err == nil && st.IsDir() {
				mailDirs = append(mailDirs, filepath.Join(src.MailStore, d))
			}
		}
	}
	size := m.sizeOf(account, "/home/"+home, mailDirs)
	src.Ready, src.Home, src.Mail, src.SizeError = size.done, size.home, size.mail, size.err
	if src.Ready && destIP != "" {
		conn, err := net.DialTimeout("tcp", net.JoinHostPort(destIP, "22"), 5*time.Second)
		if err != nil {
			src.SSHError = err.Error()
		} else {
			conn.Close()
		}
	}
	return src, nil
}

// spaceAt looks at the filesystem path would be created on
func spaceAt(path string) (fsSpace, error) {
	for {
		if _, err := os.Stat(path); err == nil || path == "/" {
			break
		}
		path = filepath.Dir(path)
	}
	var st syscall.Stat_t
	var fs syscall.Statfs_t
	if err := syscall.Stat(path, &st); err != nil {
		return fsSpace{}, err
	}
	if err := syscall.Statfs(path, &fs); err != nil {
		return fsSpace{}, err
	}
	bs := int64(fs.Bsize)
	return fsSpace{Dev: uint64(st.Dev), Total: int64(fs.Blocks) * bs, Free: int64(fs.Bavail) * bs, Inodes: int64(fs.Files), InodesFree: int64(fs.Ffree)}, nil
}

var planColumns = []string{"disk_limit", "inodes_limit", "domains_limit", "websites_limit", "email_limit", "ftp_limit", "db_limit", "cpu", "ram"}

// planLimits is empty when there's no plan with that name here
func (m *Manager) planLimits(name string) (movePlan, error) {
	vals := make([]sql.NullString, len(planColumns))
	ptrs := make([]any, len(vals))
	for i := range vals {
		ptrs[i] = &vals[i]
	}
	err := m.MySQL.QueryRow(`SELECT `+strings.Join(planColumns, ", ")+` FROM plans WHERE name = ? LIMIT 1`, name).Scan(ptrs...)
	if errors.Is(err, sql.ErrNoRows) {
		return movePlan{}, nil
	}
	p := movePlan{Name: name, Limits: map[string]string{}}
	for i, c := range planColumns {
		p.Limits[c] = vals[i].String
	}
	return p, err
}

// contextTaken is true when the linux user or its home is already here, user-transfer would copy over it
func contextTaken(name string) bool {
	if name == "" {
		return false
	}
	if _, err := os.Lstat("/home/" + name); err == nil {
		return true
	}
	_, err := user.Lookup(name)
	return err == nil
}

// moveTarget describes this server as a destination
func (m *Manager) moveTarget(a targetArgs) (moveTarget, error) {
	srcStore := a.MailStore
	t := moveTarget{Version: m.Version, Arch: runtime.GOARCH, ContextTaken: contextTaken(a.Context), MailStore: mailStore(), DNSOn: dnsModuleOn(), Running: map[string]bool{}}
	var err error
	if t.Home, err = spaceAt("/home"); err != nil {
		return t, err
	}
	if a.Plan != "" {
		if t.Plan, err = m.planLimits(a.Plan); err != nil {
			return t, err
		}
	}
	// user-transfer falls back to the source's path when this server keeps mail in the homes
	dir := t.MailStore
	if !strings.HasPrefix(dir, "/") {
		dir = srcStore
	}
	if !strings.HasPrefix(dir, "/") {
		dir = "/home"
	}
	if t.Mail, err = spaceAt(filepath.Clean(dir)); err != nil {
		return t, err
	}
	if _, err := os.Stat(mailComposePath); err == nil {
		t.MailInstalled = true
	}
	if err := m.MySQL.QueryRow(`SELECT COUNT(*) FROM domains`).Scan(&t.Domains); err != nil {
		return t, err
	}
	t.Load, t.RAMTotal, t.RAMFree = loadAndRAM()
	t.CPUs = runtime.NumCPU()
	ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
	defer cancel()
	out, err := exec.CommandContext(ctx, "podman", "ps", "-a", "--format", "{{.Names}} {{.State}}").Output()
	if err != nil {
		t.PodmanError = err.Error()
		return t, nil
	}
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Fields(line); len(f) >= 2 {
			t.Running[f[0]] = strings.EqualFold(f[1], "running")
		}
	}
	return t, nil
}

// averageUsage is the mean cores and RAM of an account's samples, the file is in its home so nothing in it is trusted
func averageUsage(path string) (float64, int64) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return 0, 0
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		return 0, 0
	}
	var cpu, ram float64
	n := 0
	sc := bufio.NewScanner(io.LimitReader(f, 4<<20))
	for sc.Scan() {
		var s struct {
			Memory struct {
				Used struct {
					Bytes float64 `json:"bytes"`
				} `json:"used"`
			} `json:"memory"`
			CPU struct {
				Usage struct {
					Human string `json:"human"`
				} `json:"usage"`
			} `json:"cpu"`
		}
		if json.Unmarshal(sc.Bytes(), &s) != nil {
			continue
		}
		// pct is a share of the account's own limit, human has the cores
		cores, err := strconv.ParseFloat(strings.TrimSuffix(s.CPU.Usage.Human, " cores"), 64)
		if err != nil || !(cores >= 0 && cores < 1e5) || !(s.Memory.Used.Bytes >= 0 && s.Memory.Used.Bytes < 1e15) {
			continue
		}
		cpu, ram, n = cpu+cores, ram+s.Memory.Used.Bytes, n+1
	}
	if n == 0 {
		return 0, 0
	}
	return cpu / float64(n), int64(ram / float64(n))
}

// loadAndRAM uses the 15 minute load, a short spike shouldn't decide about a move
func loadAndRAM() (load float64, total, free int64) {
	if raw, err := os.ReadFile("/proc/loadavg"); err == nil {
		if f := strings.Fields(string(raw)); len(f) > 2 {
			load, _ = strconv.ParseFloat(f[2], 64)
		}
	}
	raw, _ := os.ReadFile("/proc/meminfo")
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		kb, _ := strconv.ParseInt(f[1], 10, 64)
		switch f[0] {
		case "MemTotal:":
			total = kb * 1024
		case "MemAvailable:":
			free = kb * 1024
		}
	}
	return load, total, free
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func gib(n int64) string {
	if n < 1<<30 {
		return fmt.Sprintf("%.0f MB", float64(n)/(1<<20))
	}
	return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
}

// serviceIssues lists what the account uses and the destination doesn't have running
func serviceIssues(needs map[string]int, dst moveTarget, to string) []MoveIssue {
	var out []MoveIssue
	add := func(code, text string) { out = append(out, MoveIssue{code, text}) }
	if n := needs["web"]; n > 0 && !dst.Running["caddy"] {
		add("web_down", fmt.Sprintf("The web server (Caddy) isn't running on %s, %s won't open there.", to, plural(n, "domain", "domains")))
	}
	if n := needs["mail"]; n > 0 && !dst.Running["openadmin_mailserver"] {
		state := "isn't running"
		if !dst.MailInstalled {
			state = "isn't installed"
		}
		add("mail_down", fmt.Sprintf("The mail server %s on %s, %s won't work there.", state, to, plural(n, "email address", "email addresses")))
	}
	if n := needs["dns"]; n > 0 {
		if !dst.DNSOn {
			add("dns_down", fmt.Sprintf("The DNS module is off on %s, it won't answer for %s.", to, plural(n, "zone", "zones")))
		} else if !dst.Running["openpanel_dns"] && dst.Domains > 0 {
			// bind only starts with the first domain, so on an empty server that's normal
			add("dns_down", fmt.Sprintf("The DNS server isn't running on %s, it won't answer for %s.", to, plural(n, "zone", "zones")))
		}
	}
	// a server that never had ftp accounts gets the container with the move
	if up, there := dst.Running["openadmin_ftp"]; needs["ftp"] > 0 && there && !up {
		add("ftp_down", fmt.Sprintf("The FTP server isn't running on %s, %s won't work there.", to, plural(needs["ftp"], "FTP account", "FTP accounts")))
	}
	return out
}

// evalMove compares what the account needs with what the destination has, reserved is what moves already running there still take
func evalMove(src moveSource, dst moveTarget, reserved int64, to string) *MoveCheck {
	c := &MoveCheck{Blockers: []MoveIssue{}, Warnings: []MoveIssue{}, Needed: src.Home.Bytes + src.Mail.Bytes, Free: dst.Home.Free}
	block := func(code, text string) { c.Blockers = append(c.Blockers, MoveIssue{code, text}) }
	warn := func(code, text string) { c.Warnings = append(c.Warnings, MoveIssue{code, text}) }

	if dst.ContextTaken {
		block("home_taken", fmt.Sprintf("The system user or the folder /home/%s already exists on %s, the move would write over it. Remove it there first if it's a leftover.", src.Context, to))
	}
	if src.SSHError != "" {
		block("ssh_closed", fmt.Sprintf("The account's server can't reach SSH on port 22 of %s: %s.", to, src.SSHError))
	}
	space := func(what string, need duSize, fs fsSpace, suffix string) {
		free := fs.Free - reserved
		busy := ""
		if reserved > 0 {
			busy = fmt.Sprintf(" (%s more is kept for moves already running)", gib(reserved))
		}
		switch {
		case need.Bytes > free:
			block("disk_full"+suffix, fmt.Sprintf("Not enough disk space on %s for %s: it needs %s and %s is free%s.", to, what, gib(need.Bytes), gib(max(free, 0)), busy))
		case fs.Total > 0 && (fs.Total-free+need.Bytes)*100/fs.Total >= warnPct:
			warn("disk_tight"+suffix, fmt.Sprintf("After the move the disk for %s on %s will be %d%% full.", what, to, (fs.Total-free+need.Bytes)*100/fs.Total))
		}
		if fs.Inodes > 0 && need.Inodes > fs.InodesFree {
			block("inodes_full"+suffix, fmt.Sprintf("Not enough free inodes on %s for %s: it has %d files and %d inodes are free.", to, what, need.Inodes, fs.InodesFree))
		}
	}
	if src.SizeError != "" {
		warn("size_unknown", "The account's size is unknown, so free disk space on "+to+" wasn't checked: "+src.SizeError+".")
	} else if src.Mail.Bytes > 0 && dst.Mail.Dev != dst.Home.Dev {
		space("its files", src.Home, dst.Home, "")
		space("its email", src.Mail, dst.Mail, "_mail")
	} else {
		space("this account", duSize{src.Home.Bytes + src.Mail.Bytes, src.Home.Inodes + src.Mail.Inodes}, dst.Home, "")
	}

	if src.RAM > 0 && dst.RAMTotal > 0 {
		if pct := (dst.RAMTotal - dst.RAMFree + src.RAM) * 100 / dst.RAMTotal; pct >= warnPct {
			warn("ram_low", fmt.Sprintf("The account uses %s of RAM on average and %s has %s free, RAM there would be %d%% used.", gib(src.RAM), to, gib(dst.RAMFree), pct))
		}
	}
	if src.CPU > 0 && dst.CPUs > 0 && dst.Load+src.CPU > float64(dst.CPUs) {
		warn("cpu_low", fmt.Sprintf("The account uses %.1f CPU cores on average and %s has %s with a load of %.1f.", src.CPU, to, plural(dst.CPUs, "core", "cores"), dst.Load))
	}

	if src.Arch != dst.Arch {
		warn("arch", fmt.Sprintf("%s has a different processor (%s, here %s), programs and images copied with the account may not run there.", to, dst.Arch, src.Arch))
	}
	if versionNewer(src.Version, dst.Version) {
		warn("older_version", fmt.Sprintf("%s runs OpenPanel %s, older than %s on the account's server. Update it first.", to, dst.Version, src.Version))
	}
	if src.DedicatedIP {
		warn("dedicated_ip", "The account has a dedicated IP address here, on "+to+" it gets the shared one.")
	}
	if dst.Plan.Name != "" {
		var diff []string
		for _, k := range planColumns {
			if src.Plan.Limits[k] != dst.Plan.Limits[k] {
				diff = append(diff, fmt.Sprintf("%s %s instead of %s", k, dst.Plan.Limits[k], src.Plan.Limits[k]))
			}
		}
		if len(diff) > 0 {
			warn("plan_differs", fmt.Sprintf("The plan %q has other limits on %s, the account gets those: %s.", src.Plan.Name, to, strings.Join(diff, ", ")))
		}
	}

	if dst.PodmanError != "" {
		block("podman_down", "Podman doesn't answer on "+to+", the account's containers can't start there.")
		return c
	}
	needs := map[string]int{"web": src.Domains, "mail": src.Addresses, "dns": src.Zones, "ftp": src.FTP}
	for _, k := range []string{"web", "mail", "dns", "ftp"} {
		if needs[k] > 0 {
			c.needs = append(c.needs, k)
		}
	}
	c.Warnings = append(c.Warnings, serviceIssues(needs, dst, to)...)
	if src.Addresses > 0 && strings.HasPrefix(src.MailStore, "/") != strings.HasPrefix(dst.MailStore, "/") {
		warn("mail_path", fmt.Sprintf("Email is stored in a different place on %s (%s, here %s). The messages get copied, but the mail server there won't see them until you move them.", to, storeName(dst.MailStore), storeName(src.MailStore)))
	}
	return c
}

func storeName(s string) string {
	if strings.HasPrefix(s, "/") {
		return s
	}
	return "the users' home folders"
}

func oldServer(err error) bool { return err != nil && strings.Contains(err.Error(), "unknown action") }

// CheckMove says what stands in the way of a move, without touching anything
func (m *Manager) CheckMove(account, from, to, reseller string) (*MoveCheck, error) {
	if !m.IsMaster() {
		return nil, errors.New("multi-server requires a valid Enterprise license")
	}
	if _, err := m.preflight(account, from, to, reseller); err != nil {
		return nil, err
	}
	return m.checkMove(account, from, to)
}

func (m *Manager) checkMove(account, from, to string) (*MoveCheck, error) {
	unchecked := func(id string) *MoveCheck {
		return &MoveCheck{Blockers: []MoveIssue{}, Warnings: []MoveIssue{{"unchecked", "Disk space and services can't be checked, " + m.serverName(id) + " runs an older OpenPanel. Update it first."}}}
	}
	destIP, err := m.serverIP(to)
	if err != nil {
		return nil, err
	}
	var src moveSource
	if err := m.call(from, "move_source", accountArgs{Account: account, DestIP: destIP}, &src); err != nil {
		if oldServer(err) {
			return unchecked(from), nil
		}
		return nil, err
	}
	if !src.Ready {
		return &MoveCheck{Pending: true, Blockers: []MoveIssue{}, Warnings: []MoveIssue{}}, nil
	}
	var dst moveTarget
	if err := m.call(to, "move_target", targetArgs{MailStore: src.MailStore, Context: src.Context, Plan: src.Plan.Name}, &dst); err != nil {
		if oldServer(err) {
			return unchecked(to), nil
		}
		return nil, err
	}
	var reserved int64
	for _, j := range m.State().Jobs {
		if j.To == to && j.Status == JobRunning {
			reserved += j.NeedBytes
		}
	}
	return evalMove(src, dst, reserved, m.serverName(to)), nil
}

// waitCheck is for callers that didn't check first, a big account needs longer than one request
func (m *Manager) waitCheck(account, from, to string) (*MoveCheck, error) {
	deadline := time.Now().Add(sizeWait)
	for {
		c, err := m.checkMove(account, from, to)
		if err != nil || !c.Pending {
			return c, err
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("still counting the files of %s, try again in a minute", account)
		}
		time.Sleep(sizePoll)
	}
}

// servicesAfter checks that what the account needs really came up on the destination
func (m *Manager) servicesAfter(job Job) string {
	if len(job.Needs) == 0 {
		return ""
	}
	var dst moveTarget
	if err := m.retryCallOut(job.To, "move_target", targetArgs{}, &dst); err != nil {
		if oldServer(err) {
			return ""
		}
		return "could not check the services on " + job.ToName + ": " + err.Error()
	}
	if dst.PodmanError != "" {
		return "podman doesn't answer on " + job.ToName
	}
	var down []string
	for _, k := range job.Needs {
		name := map[string]string{"web": "caddy", "mail": "openadmin_mailserver", "dns": "openpanel_dns", "ftp": "openadmin_ftp"}[k]
		if !dst.Running[name] {
			down = append(down, name)
		}
	}
	if len(down) == 0 {
		return ""
	}
	return "not running on " + job.ToName + ": " + strings.Join(down, ", ")
}

// undoMove puts things back after a failed move and says what it did
func (m *Manager) undoMove(job Job) string {
	var notes []string
	if job.Live {
		var src accountInfo
		err := m.retryCallOut(job.From, "account_info", accountArgs{Account: job.Account}, &src)
		// suspend renames the account, so when its name is gone the move died with the source stopped
		if err == nil && (!src.Exists || src.Cutover) {
			if err = m.call(job.From, "account_restore", accountArgs{Account: job.Account}, nil); err == nil {
				notes = append(notes, "account started again on "+job.FromName)
			}
		}
		if err != nil {
			notes = append(notes, "could not start the account again on "+job.FromName+": "+err.Error())
		}
	}
	var there bool
	err := m.retryCallOut(job.To, "has_account", accountArgs{Account: job.Account}, &there)
	if err == nil && there {
		// the name wasn't on the destination when we started, so whatever is there now is ours
		if err = m.retryCall(job.To, "account_delete", accountArgs{Account: job.Account}); err == nil {
			notes = append(notes, "partial copy removed from "+job.ToName)
		}
	}
	if err != nil {
		notes = append(notes, "could not remove the partial copy: "+err.Error())
	}
	if len(notes) == 0 {
		return ""
	}
	return ", " + strings.Join(notes, ", ")
}

// switched is true when visitors were on the destination already, it has newer data than the source and can't be rolled back
func (m *Manager) switched(job Job) bool {
	var src accountInfo
	return job.Live && m.retryCallOut(job.From, "account_info", accountArgs{Account: job.Account}, &src) == nil && src.Switched
}

// unitGone is true when the transfer's unit isn't there anymore, a var for tests
var unitGone = func(job string) bool {
	out, _ := exec.Command("systemctl", "is-active", "openadmin-cluster-transfer-"+job).Output()
	s := strings.TrimSpace(string(out))
	return s == "inactive" || s == "failed"
}
