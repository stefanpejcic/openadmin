package handlers

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// no test may touch a real openpanel container
func init() {
	panelReloadPodman = func(...string) (string, error) { return "", errors.New("no podman in tests") }
}

func TestApplyPanelSettings(t *testing.T) {
	origRun, origPoll := panelReloadPodman, panelReloadPoll
	t.Cleanup(func() { panelReloadPodman, panelReloadPoll = origRun, origPoll })
	panelReloadPoll = 5 * time.Millisecond

	for name, c := range map[string]struct {
		before, after string
		applied, flag bool
	}{
		"reloaded":      {"ready 3", "ready 4", true, false},
		"old openpanel": {"", "", false, true},
		"doesn't start": {"ready 0", "failed 0 the new version didn't start", true, true},
	} {
		t.Run(name, func(t *testing.T) {
			var mu sync.Mutex
			status, checked := c.before, 0
			panelReloadPodman = func(args ...string) (string, error) {
				mu.Lock()
				defer mu.Unlock()
				if strings.HasSuffix(args[len(args)-1], "kill -HUP 1") {
					status = c.after
					return "", nil
				}
				checked++
				if status == "" {
					return "", errors.New("no file")
				}
				return status, nil
			}
			flag := filepath.Join(t.TempDir(), "openpanel_restart_needed")
			if got := applyPanelSettings(flag); got != c.applied {
				t.Fatalf("applied = %v", got)
			}
			time.Sleep(60 * time.Millisecond)
			if _, err := os.Stat(flag); (err == nil) != c.flag {
				t.Fatalf("flag written = %v, want %v", err == nil, c.flag)
			}
		})
	}
}

// podman blocked by an image build isn't a reason to ask for a restart
func TestApplyPanelSettingsPodmanBusy(t *testing.T) {
	origRun, origPoll, origWait := panelReloadPodman, panelReloadPoll, panelReloadWait
	t.Cleanup(func() { panelReloadPodman, panelReloadPoll, panelReloadWait = origRun, origPoll, origWait })
	panelReloadPoll = time.Millisecond

	for name, c := range map[string]struct {
		busy int
		wait time.Duration
		flag bool
	}{
		"free again": {4, time.Minute, false},
		"stays busy": {1 << 30, 20 * time.Millisecond, true},
	} {
		t.Run(name, func(t *testing.T) {
			panelReloadWait = c.wait
			var mu sync.Mutex
			calls, switches := 0, 0
			panelReloadPodman = func(args ...string) (string, error) {
				mu.Lock()
				defer mu.Unlock()
				if calls++; calls <= c.busy {
					return "", context.DeadlineExceeded
				}
				if strings.HasSuffix(args[len(args)-1], "kill -HUP 1") {
					switches++
				}
				return "ready " + strconv.Itoa(switches), nil
			}
			flag := filepath.Join(t.TempDir(), "openpanel_restart_needed")
			if !applyPanelSettings(flag) {
				t.Fatal("a busy podman counted as an old openpanel")
			}
			time.Sleep(100 * time.Millisecond)
			if _, err := os.Stat(flag); (err == nil) != c.flag {
				t.Fatalf("flag written = %v, want %v", err == nil, c.flag)
			}
			mu.Lock()
			defer mu.Unlock()
			if !c.flag && switches != 1 {
				t.Fatalf("asked for %d switches", switches)
			}
		})
	}
}
