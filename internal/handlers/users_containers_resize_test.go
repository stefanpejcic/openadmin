package handlers

import (
	"os"
	"path/filepath"
	"testing"
)

// a RAM change restarts only services that size their cache when they start, CPU changes never do
func TestRAMChangeRestartsSelfSizedServices(t *testing.T) {
	base := t.TempDir()
	os.MkdirAll(filepath.Join(base, "acc"), 0o755)
	os.WriteFile(filepath.Join(base, "acc", ".env"), []byte("REDIS_RAM=\"1.0G\"\nREDIS_CPU=\"0.5\"\n"), 0o644)

	origHome, origRunning, origUpdate, origSized, origRestart := containerHomeBase, containerRunningRun, containerPodmanUpdateRun, containerSizedAtStart, containerRestartRun
	t.Cleanup(func() {
		containerHomeBase, containerRunningRun, containerPodmanUpdateRun, containerSizedAtStart, containerRestartRun = origHome, origRunning, origUpdate, origSized, origRestart
	})
	containerHomeBase = base
	running := true
	containerRunningRun = func(string, string) bool { return running }
	containerPodmanUpdateRun = func(string, string, []string) error { return nil }
	var restarted string
	containerRestartRun = func(_, name string) error {
		restarted = name
		return nil
	}

	for _, c := range []struct {
		action, value string
		sized         bool
		running       bool
		want          string
	}{
		{"ram", "2G", true, true, "redis"},
		{"ram", "1G", false, true, ""},
		{"cpu", "1", true, true, ""},
		{"ram", "3G", true, false, ""},
	} {
		restarted, running = "", c.running
		containerSizedAtStart = func(string, string) bool { return c.sized }
		res, err := updateContainerRAMOrCPU("acc", "redis", c.action, c.value)
		if err != nil || res.IsDict {
			t.Fatalf("%+v: %v %+v", c, err, res)
		}
		if restarted != c.want {
			t.Errorf("%s=%s sized=%v running=%v: restarted %q, want %q", c.action, c.value, c.sized, c.running, restarted, c.want)
		}
	}
}

func TestNeedsNoHealthcheck(t *testing.T) {
	if !needsNoHealthcheck("Error: healthcheck-timeout must be at least 1 second\n") || needsNoHealthcheck("Error: no such container") {
		t.Error("only podman's healthcheck-timeout error should be retried with --no-healthcheck")
	}
}
