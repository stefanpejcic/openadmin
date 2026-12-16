package handlers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// a RAM change restarts only services that size their cache when they start, CPU changes never do
func TestRAMChangeRestartsSelfSizedServices(t *testing.T) {
	base := t.TempDir()
	os.MkdirAll(filepath.Join(base, "acc"), 0o755)
	os.WriteFile(filepath.Join(base, "acc", ".env"), []byte("REDIS_RAM=\"1.0G\"\nREDIS_CPU=\"0.5\"\n"), 0o644)

	origHome, origExists, origUpdate, origSized, origCompose := containerHomeBase, containerExistsRun, containerPodmanUpdateRun, containerSizedAtStart, containerComposeCaptureRun
	t.Cleanup(func() {
		containerHomeBase, containerExistsRun, containerPodmanUpdateRun, containerSizedAtStart, containerComposeCaptureRun = origHome, origExists, origUpdate, origSized, origCompose
	})
	containerHomeBase = base
	containerExistsRun = func(string, string) bool { return true }
	containerPodmanUpdateRun = func(string, string, []string) error { return nil }
	var composed []string
	containerComposeCaptureRun = func(_, _ string, args ...string) (string, string, error) {
		composed = append(composed, strings.Join(args, " "))
		return "", "", nil
	}

	for _, c := range []struct {
		action, value string
		sized         bool
		want          string
	}{
		{"ram", "2G", true, "down redis|up -d redis"},
		{"ram", "1G", false, ""},
		{"cpu", "1", true, ""},
	} {
		composed = nil
		containerSizedAtStart = func(string, string) bool { return c.sized }
		res, err := updateContainerRAMOrCPU("acc", "redis", c.action, c.value)
		if err != nil || res.IsDict {
			t.Fatalf("%+v: %v %+v", c, err, res)
		}
		if got := strings.Join(composed, "|"); got != c.want {
			t.Errorf("%s=%s sized=%v: compose calls %q, want %q", c.action, c.value, c.sized, got, c.want)
		}
	}
}
