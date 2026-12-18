package handlers

import (
	"errors"
	"os"
	"path/filepath"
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
