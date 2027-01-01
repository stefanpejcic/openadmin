package cluster

// The backups of an account follow it to its new server. Each step is saved before it is made, so at any moment at most one of the two servers backs the account up

import (
	"encoding/json"
	"errors"
	"sync"
)

const (
	BackupsMoving    = "moving"    // off on both until the new server has the key
	BackupsMoved     = "moved"     // the new server makes them
	BackupsReturning = "returning" // on the way back to the old server
	BackupsStayed    = "stayed"    // one of the servers has no account backups
)

// BackupsText is the line under a move about its backups
func (j *Job) BackupsText() string {
	switch {
	case j.BackupsNote != "":
		return j.BackupsNote
	case j.Status != JobCopied:
		return ""
	case j.Backups == BackupsMoved:
		return "Backups continue on " + j.ToName + "."
	case j.Backups == BackupsMoving:
		return "Backups are being handed over."
	}
	return ""
}

func (m *Manager) jobByID(id string) (Job, bool) {
	for _, j := range m.State().Jobs {
		if j.ID == id {
			return *j, true
		}
	}
	return Job{}, false
}

func (m *Manager) backupsLock(id string) func() {
	l, _ := m.backupsJobs.LoadOrStore(id, &sync.Mutex{})
	l.(*sync.Mutex).Lock()
	return l.(*sync.Mutex).Unlock
}

func (m *Manager) setBackups(id, state, note string) error {
	found := false
	err := m.update(func(s *State) error {
		jobs := make([]*Job, len(s.Jobs))
		for i, j := range s.Jobs {
			jobs[i] = j
			if j.ID == id {
				changed := *j
				changed.Backups, changed.BackupsNote = state, note
				jobs[i], found = &changed, true
			}
		}
		s.Jobs = jobs
		return nil
	})
	if err == nil && !found {
		err = errors.New("unknown move")
	}
	return err
}

// moveBackups hands the account's backups to the new server, it can be repeated until it works
func (m *Manager) moveBackups(id string) error {
	defer m.backupsLock(id)()
	job, ok := m.jobByID(id)
	if !ok {
		return errors.New("unknown move")
	}
	if job.Backups == BackupsMoved || job.Backups == BackupsStayed {
		return nil
	}
	fail := func(state string, err error) error {
		note := "Backups could not be handed over to " + job.ToName + " yet: " + err.Error()
		if state == BackupsMoving {
			note = "Backups wait, " + job.ToName + " could not take them over yet: " + err.Error()
		}
		_ = m.setBackups(id, state, note)
		return err
	}
	// the new server first, so it can't start while the old one still runs
	var res backupsStopped
	switch err := m.callLong(job.To, "backups_stop", backupsArgs{Account: job.Account}, &res); {
	case oldServer(err):
		return m.setBackups(id, BackupsStayed, job.ToName+" runs an older version without account backups, they stay on "+job.FromName+".")
	case err != nil:
		return fail(job.Backups, err)
	case res.Gone:
		return fail(job.Backups, errors.New("the account is not there"))
	}
	if err := m.setBackups(id, BackupsMoving, ""); err != nil {
		return err
	}
	var kit json.RawMessage
	err := m.callLong(job.From, "backups_handoff", backupsArgs{Account: job.Account}, &kit)
	if oldServer(err) {
		// nothing to hand over, the new server goes its own way
		if err := m.callLong(job.To, "backups_stop", backupsArgs{Account: job.Account, Undo: true}, nil); err != nil {
			return fail(BackupsMoving, err)
		}
		return m.setBackups(id, BackupsStayed, "")
	}
	if err != nil {
		return fail(BackupsMoving, err)
	}
	if err := m.callLong(job.To, "backups_takeover", backupsArgs{Account: job.Account, Kit: kit}, nil); err != nil {
		return fail(BackupsMoving, err)
	}
	m.dueNow("kits " + job.To)
	m.dueNow("kits " + job.From)
	return m.setBackups(id, BackupsMoved, "")
}

// returnBackups gives them back to the old server, only after the new one is surely off
func (m *Manager) returnBackups(id string) error {
	defer m.backupsLock(id)()
	job, ok := m.jobByID(id)
	if !ok {
		return errors.New("unknown move")
	}
	if job.Backups != BackupsMoving && job.Backups != BackupsMoved && job.Backups != BackupsReturning {
		return nil
	}
	if err := m.setBackups(id, BackupsReturning, ""); err != nil {
		return err
	}
	err := m.callLong(job.To, "backups_stop", backupsArgs{Account: job.Account}, nil)
	if err != nil {
		err = errors.New("the backups on " + job.ToName + " could not be stopped: " + err.Error())
	} else if err = m.callLong(job.From, "backups_stop", backupsArgs{Account: job.Account, Undo: true}, nil); err != nil {
		err = errors.New("the backups on " + job.FromName + " could not be turned on again: " + err.Error())
	}
	if err != nil {
		_ = m.setBackups(id, BackupsReturning, "Backups wait: "+err.Error())
		return err
	}
	m.dueNow("kits " + job.To)
	return m.setBackups(id, "", "")
}

// settleMoves tries again what didn't work, one of the servers may have been restarting
func (m *Manager) settleMoves() {
	for _, j := range m.State().Jobs {
		again := m.returnBackups
		switch {
		case j.Backups == BackupsReturning:
		case j.Backups == BackupsMoving && j.Status == JobCopied:
			again = m.moveBackups
		default:
			continue
		}
		if m.due("move "+j.ID, backupsRetry) {
			go func() { _ = again(j.ID) }()
		}
	}
}
