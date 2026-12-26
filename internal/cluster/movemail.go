package cluster

import (
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

const (
	mailEvery  = 10 * time.Minute
	mailSoon   = 2 * time.Minute     // the first day of a live move, users already look at the new server
	mailForMax = 14 * 24 * time.Hour // a move nobody finishes doesn't sync forever
	mailMax    = 2 * time.Hour
	mailWait   = 45 * time.Second
)

// a var for tests
var mailPoll = 2 * time.Second

// mailRun is the last email sync of a move on the master, or of an account on its source server
type mailRun struct {
	Running bool      `json:"running"`
	Started time.Time `json:"started"`
	Error   string    `json:"error,omitempty"`
}

type mailRuns map[string]mailRun

func (m *Manager) mailRun(key string) mailRun {
	m.mailMu.Lock()
	defer m.mailMu.Unlock()
	return m.mails[key]
}

// startMail runs fn in the background unless one runs already
func (m *Manager) startMail(key string, fn func() error) mailRun {
	m.mailMu.Lock()
	defer m.mailMu.Unlock()
	if m.mails == nil {
		m.mails = mailRuns{}
	}
	if m.mails[key].Running {
		return m.mails[key]
	}
	run := mailRun{Running: true, Started: time.Now()}
	m.mails[key] = run
	go func() {
		err := fn()
		over := mailRun{Started: run.Started}
		if err != nil {
			over.Error = err.Error()
		}
		m.mailMu.Lock()
		m.mails[key] = over
		m.mailMu.Unlock()
	}()
	return run
}

// sourceMail is the source server's side, opencli knows which messages are new
func (m *Manager) sourceMail(a accountArgs) error {
	known, err := writeKnownHosts(a.DestIP, a.HostKey)
	if err != nil {
		return err
	}
	out, err := exec.Command("opencli", "user-transfer", "--mail-only", "--account", a.Account, "--host", a.DestIP, "--username", "root",
		"--identity", sshKeyPath(), "--known-hosts", known).CombinedOutput()
	if err == nil {
		return nil
	}
	if strings.Contains(string(out), "Unknown option: --mail-only") {
		return m.mailSync(a)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	return errors.New("email sync failed: " + lines[len(lines)-1])
}

// syncMoveMail brings new email over once and waits for it, the ssh key is only authorized meanwhile
func (m *Manager) syncMoveMail(job Job) error {
	fromIP, err := m.serverIP(job.From)
	if err != nil {
		return err
	}
	destIP, err := m.serverIP(job.To)
	if err != nil {
		return err
	}
	var hostKey, pub string
	if err := m.call(job.To, "ssh_hostkey", nil, &hostKey); err != nil {
		return err
	}
	if err := m.call(job.From, "ssh_key", nil, &pub); err != nil {
		return err
	}
	var dst moveTarget
	if err := m.call(job.To, "move_target", targetArgs{}, &dst); err != nil && !oldServer(err) {
		return err
	}
	// the move's own tag, so a key left by a restart is removed with the next one
	if err := m.call(job.To, "ssh_authorize", sshAuthorizeArgs{Pub: pub, From: fromIP, Tag: job.ID}, nil); err != nil {
		return err
	}
	defer m.revokeWithRetry(job)
	args := accountArgs{Account: job.Account, DestIP: destIP, HostKey: hostKey, MailStore: dst.MailStore}
	var run mailRun
	if err := m.call(job.From, "mail_start", args, &run); err != nil {
		if oldServer(err) {
			return m.call(job.From, "mail_sync", args, nil)
		}
		return err
	}
	for deadline := time.Now().Add(mailMax); time.Now().Before(deadline); time.Sleep(mailPoll) {
		if err := m.call(job.From, "mail_state", accountArgs{Account: job.Account}, &run); err != nil {
			continue
		}
		if run.Running {
			continue
		}
		if run.Started.IsZero() {
			return errors.New("the email sync was interrupted on " + job.FromName)
		}
		if run.Error != "" {
			return errors.New(run.Error)
		}
		return nil
	}
	return errors.New("the email sync took too long")
}

func (m *Manager) startMoveMail(job Job) mailRun {
	return m.startMail("move "+job.ID, func() error {
		err := m.syncMoveMail(job)
		m.saveJob(job.ID, func(j *Job) {
			if err != nil {
				j.MailError = err.Error()
				return
			}
			j.MailAt, j.MailError = time.Now(), ""
		})
		return err
	})
}

// lastMail runs before the source is deleted, only a sync that started after the click counts
func (m *Manager) lastMail(job Job) error {
	asked := time.Now()
	for time.Since(asked) < mailWait {
		run := m.mailRun("move " + job.ID)
		if !run.Running {
			if run.Started.After(asked) {
				if run.Error != "" {
					return errors.New(run.Error)
				}
				return nil
			}
			m.startMoveMail(job)
		}
		time.Sleep(mailPoll / 4)
	}
	return errors.New("new email is still being copied, try again in a few minutes")
}

func (j *Job) mailInterval() time.Duration {
	if j.Live && time.Since(j.FinishedAt) < 24*time.Hour {
		return mailSoon
	}
	return mailEvery
}

// syncWaitingMoves keeps bringing over email that reaches the old server until the move is finished
func (m *Manager) syncWaitingMoves() {
	for _, j := range m.State().Jobs {
		if j.Status != JobCopied || time.Since(j.FinishedAt) > mailForMax || len(j.Needs) > 0 && !hasString(j.Needs, "mail") {
			continue
		}
		if run := m.mailRun("move " + j.ID); !run.Running && time.Since(run.Started) >= j.mailInterval() {
			m.startMoveMail(*j)
		}
	}
}

// MailNote is shown next to a move that waits to be finished
func (j *Job) MailNote() string {
	switch {
	case j.Status != JobCopied:
		return ""
	case j.MailError != "":
		return "New email isn't copied: " + j.MailError
	case !j.MailAt.IsZero():
		return fmt.Sprintf("New email copied at %s, repeats every %d minutes", j.MailAt.Format("2006-01-02 15:04"), int(j.mailInterval()/time.Minute))
	}
	return ""
}
