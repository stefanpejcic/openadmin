package handlers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSyncClamav(t *testing.T) {
	dir := t.TempDir()
	oldCompose, oldEnv, oldRun := ModulesDockerComposePath, GlobalEnvPath, clamavPrepareRun
	t.Cleanup(func() { ModulesDockerComposePath, GlobalEnvPath, clamavPrepareRun = oldCompose, oldEnv, oldRun })
	ModulesDockerComposePath, GlobalEnvPath = filepath.Join(dir, "docker-compose.yml"), filepath.Join(dir, ".env")
	prepared := 0
	clamavPrepareRun = func() { prepared++ }
	compose := func() string { b, _ := os.ReadFile(ModulesDockerComposePath); return string(b) }

	os.WriteFile(ModulesDockerComposePath, []byte("      - openpanel_redis\n      - clamav\n"), 0o644)
	os.WriteFile(GlobalEnvPath, []byte("CLAMAV_RAM=\"2g\"\nCLAMAV_IDLE_STOP=\"10\"\n"), 0o644)
	syncClamav([]string{"dns"}, true)
	if strings.Contains(compose(), "      - clamav") {
		t.Errorf("the panel would start ClamAV every time: %s", compose())
	}
	if prepared != 1 {
		t.Errorf("prepared %d times when turned on", prepared)
	}
	syncClamav([]string{"malware_scan"}, true)
	if prepared != 1 {
		t.Error("prepared again on every save")
	}

	os.WriteFile(GlobalEnvPath, []byte("CLAMAV_IDLE_STOP=\"0\"\n"), 0o644)
	syncClamav([]string{"malware_scan"}, true)
	if !strings.Contains(compose(), "      - clamav") {
		t.Errorf("always on, the panel should start it: %s", compose())
	}
	syncClamav([]string{"malware_scan"}, false)
	if strings.Contains(compose(), "      - clamav") {
		t.Errorf("module off: %s", compose())
	}
}

func TestClamavOnDemandRow(t *testing.T) {
	rep := &secReport{Layers: []secLayer{
		{ID: "imunify_scan", State: "missing"},
		{ID: "clamav", State: "on", Facts: map[string]any{"container": "stopped", "on_demand": true}},
	}}
	r := findRow(securityRows(rep, 0, 0, -1), "malware_scan")
	if r == nil || r.State != "on" || r.MemoryMB != 0 || !strings.Contains(r.Now, "starts when a scan needs it") {
		t.Fatalf("%+v", r)
	}
}
