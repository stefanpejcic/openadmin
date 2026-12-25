package cluster

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DATA-DOG/go-sqlmock"
)

const gb = int64(1) << 30

func roomyTarget() moveTarget {
	fs := fsSpace{Dev: 1, Total: 100 * gb, Free: 80 * gb, Inodes: 1000, InodesFree: 900}
	return moveTarget{Home: fs, Mail: fs, MailStore: "/var/mail/", MailInstalled: true, DNSOn: true, Domains: 3, CPUs: 4, Load: 1, RAMTotal: 8 * gb, RAMFree: 6 * gb,
		Running: map[string]bool{"caddy": true, "openadmin_mailserver": true, "openpanel_dns": true, "openadmin_ftp": true}}
}

func busySource() moveSource {
	return moveSource{Ready: true, Home: duSize{10 * gb, 100}, Mail: duSize{5 * gb, 50}, MailStore: "/var/mail/", Addresses: 3, Domains: 2, Zones: 2, FTP: 1, CPU: 0.5, RAM: gb}
}

func codes(issues []MoveIssue) string {
	var out []string
	for _, i := range issues {
		out = append(out, i.Code)
	}
	return strings.Join(out, ",")
}

func TestEvalMove(t *testing.T) {
	for name, c := range map[string]struct {
		change             func(*moveSource, *moveTarget)
		reserved           int64
		blockers, warnings string
	}{
		"all good":                  {},
		"disk too small":            {change: func(_ *moveSource, d *moveTarget) { d.Home.Free = 14 * gb }, blockers: "disk_full"},
		"home and mail add up":      {change: func(_ *moveSource, d *moveTarget) { d.Home.Free, d.Home.Total = 12*gb, 1000*gb }, blockers: "disk_full"},
		"mail has its own disk":     {change: func(_ *moveSource, d *moveTarget) { d.Mail = fsSpace{Dev: 2, Total: 10 * gb, Free: 4 * gb} }, blockers: "disk_full_mail"},
		"disk nearly full after":    {change: func(_ *moveSource, d *moveTarget) { d.Home.Free = 20 * gb }, warnings: "disk_tight"},
		"other moves take the room": {reserved: 70 * gb, blockers: "disk_full"},
		"no inodes":                 {change: func(_ *moveSource, d *moveTarget) { d.Home.InodesFree = 120 }, blockers: "inodes_full"},
		"btrfs has no inode count":  {change: func(_ *moveSource, d *moveTarget) { d.Home.Inodes, d.Home.InodesFree = 0, 0 }},
		"size unknown":              {change: func(s *moveSource, _ *moveTarget) { s.SizeError = "x" }, warnings: "size_unknown"},
		"web only server":           {change: func(_ *moveSource, d *moveTarget) { d.MailInstalled = false; delete(d.Running, "openadmin_mailserver") }, warnings: "mail_down"},
		"web only, no addresses": {change: func(s *moveSource, d *moveTarget) {
			s.Addresses = 0
			delete(d.Running, "openadmin_mailserver")
		}},
		"mail only server":      {change: func(_ *moveSource, d *moveTarget) { d.Running["caddy"] = false }, warnings: "web_down"},
		"dns module off":        {change: func(_ *moveSource, d *moveTarget) { d.DNSOn = false }, warnings: "dns_down"},
		"bind waits for domain": {change: func(_ *moveSource, d *moveTarget) { d.Domains = 0; delete(d.Running, "openpanel_dns") }},
		"ftp stopped":           {change: func(_ *moveSource, d *moveTarget) { d.Running["openadmin_ftp"] = false }, warnings: "ftp_down"},
		"ftp never used there":  {change: func(_ *moveSource, d *moveTarget) { delete(d.Running, "openadmin_ftp") }},
		"podman hangs":          {change: func(_ *moveSource, d *moveTarget) { d.PodmanError = "x"; d.Running = nil }, blockers: "podman_down"},
		"mail kept in homes":    {change: func(_ *moveSource, d *moveTarget) { d.MailStore = "user_dir" }, warnings: "mail_path"},
		"little ram":            {change: func(_ *moveSource, d *moveTarget) { d.RAMFree = gb }, warnings: "ram_low"},
		"busy cpu":              {change: func(_ *moveSource, d *moveTarget) { d.Load = 3.8 }, warnings: "cpu_low"},
		"leftover home":         {change: func(_ *moveSource, d *moveTarget) { d.ContextTaken = true }, blockers: "home_taken"},
		"ssh blocked":           {change: func(s *moveSource, _ *moveTarget) { s.SSHError = "timeout" }, blockers: "ssh_closed"},
		"arm to x86":            {change: func(s *moveSource, _ *moveTarget) { s.Arch = "arm64" }, warnings: "arch"},
		"older panel":           {change: func(s *moveSource, d *moveTarget) { s.Version, d.Version = "2.1.1", "2.1.0" }, warnings: "older_version"},
		"dedicated ip":          {change: func(s *moveSource, _ *moveTarget) { s.DedicatedIP = true }, warnings: "dedicated_ip"},
		"smaller plan there": {change: func(s *moveSource, d *moveTarget) {
			s.Plan = movePlan{"basic", map[string]string{"disk_limit": "10 GB"}}
			d.Plan = movePlan{"basic", map[string]string{"disk_limit": "5 GB"}}
		}, warnings: "plan_differs"},
		"no usage samples": {change: func(s *moveSource, d *moveTarget) { s.CPU, s.RAM, d.Load, d.RAMFree = 0, 0, 9, 0 }},
	} {
		s, d := busySource(), roomyTarget()
		if c.change != nil {
			c.change(&s, &d)
		}
		got := evalMove(s, d, c.reserved, "srv2")
		if codes(got.Blockers) != c.blockers || codes(got.Warnings) != c.warnings {
			t.Errorf("%s: blockers %v, warnings %v", name, got.Blockers, got.Warnings)
		}
	}
}

func TestVerdictNeedsEveryWarningAccepted(t *testing.T) {
	c := &MoveCheck{Warnings: []MoveIssue{{"mail_down", "a"}, {"web_down", "b"}}}
	var ask *MoveConfirmError
	if err := c.verdict([]string{"mail_down"}); !errors.As(err, &ask) || codes(ask.Issues) != "web_down" {
		t.Fatalf("got %v", err)
	}
	if err := c.verdict([]string{"mail_down", "web_down"}); err != nil {
		t.Fatal(err)
	}
	c.Blockers = []MoveIssue{{"disk_full", "full"}}
	if err := c.verdict([]string{"mail_down", "web_down", "disk_full"}); err == nil {
		t.Fatal("a blocker can't be accepted")
	}
}

func TestMeasureCountsWhatTheTransferCopies(t *testing.T) {
	home := t.TempDir()
	os.MkdirAll(home+"/docker-data/volumes", 0755)
	os.MkdirAll(home+"/docker-data/image", 0755)
	os.WriteFile(home+"/docker-data/volumes/db", make([]byte, 1<<20), 0644)
	os.WriteFile(home+"/docker-data/image/layer", make([]byte, 8<<20), 0644)
	mail := t.TempDir()
	os.WriteFile(mail+"/msg", make([]byte, 2<<20), 0644)
	got := measure(home, []string{mail})
	if got.err != "" || got.home.Bytes < 1<<20 || got.home.Bytes > 2<<20 || got.mail.Bytes < 2<<20 || got.mail.Inodes != 2 {
		t.Fatalf("got %+v", got)
	}
}

func TestSizeIsCountedInTheBackground(t *testing.T) {
	m := &Manager{}
	home := t.TempDir()
	if m.sizeOf("bob", home, nil).done {
		t.Fatal("the first call shouldn't wait")
	}
	for i := 0; i < 100; i++ {
		if s := m.sizeOf("bob", home, nil); s.done {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("never finished")
}

func TestMailAddresses(t *testing.T) {
	dir := t.TempDir()
	oldA, oldF := mailAccountsPath, mailForwardsPath
	defer func() { mailAccountsPath, mailForwardsPath = oldA, oldF }()
	mailAccountsPath, mailForwardsPath = dir+"/a", dir+"/f"
	os.WriteFile(mailAccountsPath, []byte("a@example.com|{SHA}x\nb@blog.example.com|x\n\n"), 0644)
	os.WriteFile(mailForwardsPath, []byte("info@Example.com other@gmail.com\nx@else.com info@example.com\n"), 0644)
	if n := mailAddresses([]string{"example.com"}); n != 2 {
		t.Fatalf("got %d", n)
	}
}

func TestContextTaken(t *testing.T) {
	if !contextTaken("root") || contextTaken("nosuchuser_x1") || contextTaken("") {
		t.Fatal("wrong answer")
	}
}

func TestMoveCheckEndToEnd(t *testing.T) {
	Dir = t.TempDir()
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	m := &Manager{MySQL: db, loaded: true}
	limits := func() *sqlmock.Rows {
		return sqlmock.NewRows(planColumns).AddRow("10 GB", "1", "1", "1", "1", "1", "1", "1", "1g")
	}
	mock.ExpectQuery("SELECT id, owner").WillReturnRows(sqlmock.NewRows([]string{"id", "owner"}).AddRow(1, nil))
	mock.ExpectQuery("SELECT domain_url").WillReturnRows(sqlmock.NewRows([]string{"d"}).AddRow("example.com"))
	mock.ExpectQuery("SELECT u.server, p.name").WillReturnRows(sqlmock.NewRows([]string{"s", "p"}).AddRow("bobctx", "basic"))
	mock.ExpectQuery("FROM plans").WithArgs("basic").WillReturnRows(limits())
	var src moveSource
	if err := m.call(LocalNode, "move_source", accountArgs{Account: "bob"}, &src); err != nil {
		t.Fatal(err)
	}
	if src.Ready || src.Context != "bobctx" || src.Domains != 1 || src.Plan.Limits["disk_limit"] != "10 GB" {
		t.Fatalf("got %+v", src)
	}
	mock.ExpectQuery("FROM plans").WithArgs("basic").WillReturnRows(limits())
	mock.ExpectQuery("SELECT COUNT").WillReturnRows(sqlmock.NewRows([]string{"n"}).AddRow(0))
	var dst moveTarget
	if err := m.call(LocalNode, "move_target", targetArgs{MailStore: "/no/such/dir", Context: "root", Plan: "basic"}, &dst); err != nil {
		t.Fatal(err)
	}
	if !dst.ContextTaken || dst.Home.Total == 0 || dst.Mail.Total == 0 || dst.RAMTotal == 0 {
		t.Fatalf("got %+v", dst)
	}
}

func TestAverageUsage(t *testing.T) {
	path := filepath.Join(t.TempDir(), "resource_usage.txt")
	os.WriteFile(path, []byte(`{"memory":{"used":{"bytes":100}},"cpu":{"usage":{"pct":50,"human":"1.0 cores"}}}
broken
{"memory":{"used":{"bytes":-5}},"cpu":{"usage":{"human":"9.0 cores"}}}
{"memory":{"used":{"bytes":300}},"cpu":{"usage":{"pct":50,"human":"2.0 cores"}}}
`), 0644)
	if cpu, ram := averageUsage(path); cpu != 1.5 || ram != 200 {
		t.Fatalf("got %v %v", cpu, ram)
	}
	link := path + ".link"
	os.Symlink(path, link)
	if cpu, ram := averageUsage(link); cpu != 0 || ram != 0 {
		t.Fatal("followed a link from the account's home")
	}
}

func TestKilledTransferIsNoticed(t *testing.T) {
	Dir = t.TempDir()
	old := unitGone
	defer func() { unitGone = old }()
	unitGone = func(string) bool { return false }
	if readTransferState("abcdef12").Done {
		t.Fatal("still running")
	}
	unitGone = func(string) bool { return true }
	if st := readTransferState("abcdef12"); !st.Done || st.RC != transferDied {
		t.Fatalf("got %+v", st)
	}
	os.MkdirAll(filepath.Dir(transferRC("abcdef12")), 0700)
	os.WriteFile(transferRC("abcdef12"), []byte("0\n"), 0600)
	if st := readTransferState("abcdef12"); !st.Done || st.RC != 0 {
		t.Fatalf("got %+v", st)
	}
}

func TestFinalizeKeepsTheSourceWhenTheCopyIsGone(t *testing.T) {
	Dir = t.TempDir()
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	mock.ExpectQuery("SELECT COUNT").WillReturnRows(sqlmock.NewRows([]string{"n"}).AddRow(0))
	m := &Manager{MySQL: db, loaded: true, state: State{Jobs: []*Job{{ID: "j1", Account: "bob", From: "n1", To: LocalNode, Status: JobCopied}}}}
	if err := m.FinalizeMove("j1"); err == nil || !strings.Contains(err.Error(), "nothing was deleted") {
		t.Fatalf("got %v", err)
	}
	if m.State().Jobs[0].Status != JobCopied {
		t.Fatal("the job should still wait")
	}
}

func TestMailRunsOneAtATime(t *testing.T) {
	m := &Manager{}
	hold := make(chan struct{})
	first := m.startMail("k", func() error { <-hold; return errors.New("no route") })
	if again := m.startMail("k", func() error { t.Error("second one started"); return nil }); !again.Started.Equal(first.Started) {
		t.Fatal("should answer with the one that runs")
	}
	close(hold)
	for i := 0; i < 100 && m.mailRun("k").Running; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if r := m.mailRun("k"); r.Running || r.Error != "no route" {
		t.Fatalf("got %+v", r)
	}
}

func TestLastMailNeedsAFreshSync(t *testing.T) {
	Dir = t.TempDir()
	old := mailPoll
	defer func() { mailPoll = old }()
	mailPoll = 20 * time.Millisecond
	// the earlier sync was fine, the one after the click can't reach the server and that has to stop the delete
	job := Job{ID: "j1", Account: "bob", From: "gone", To: LocalNode, Status: JobCopied}
	m := &Manager{loaded: true, state: State{Jobs: []*Job{&job}}, mails: mailRuns{"move j1": {Started: time.Now().Add(-time.Minute)}}}
	if err := m.lastMail(job); err == nil || !strings.Contains(err.Error(), "unknown server") {
		t.Fatalf("got %v", err)
	}
	for i := 0; i < 100 && m.State().Jobs[0].MailError == ""; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if note := m.State().Jobs[0].MailNote(); !strings.Contains(note, "isn't copied") {
		t.Fatalf("got %q", note)
	}
}

func TestAccountInfoSeesTransferMarks(t *testing.T) {
	old := transferMarks
	defer func() { transferMarks = old }()
	transferMarks = t.TempDir()
	db, mock, err := sqlmock.New()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	os.WriteFile(transferMark("bob", "switched"), nil, 0600)
	mock.ExpectQuery("SELECT id, owner").WillReturnRows(sqlmock.NewRows([]string{"id", "owner"}))
	// a finished live transfer suspends the account here, so it's not found under its name
	if info, err := (&Manager{MySQL: db}).accountInfo("bob"); err != nil || info.Exists || !info.Switched || info.Cutover {
		t.Fatalf("got %+v %v", info, err)
	}
}
