package handlers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// gavranRunning is what podman inspect says about the container
var gavranRunning string

func withGavran(t *testing.T, modules, compose string) *[]string {
	t.Helper()
	dir := t.TempDir()
	oldConf, oldCompose, oldEnv, oldRun, oldBg := ModulesConfigFilePath, ModulesDockerComposePath, GavranEnvPath, gavranRun, gavranBackground
	t.Cleanup(func() {
		ModulesConfigFilePath, ModulesDockerComposePath, GavranEnvPath, gavranRun, gavranBackground = oldConf, oldCompose, oldEnv, oldRun, oldBg
	})
	ModulesConfigFilePath = filepath.Join(dir, "openpanel.config")
	ModulesDockerComposePath = filepath.Join(dir, "docker-compose.yml")
	GavranEnvPath = filepath.Join(dir, "gavran", "gavran.env")
	os.WriteFile(ModulesConfigFilePath, []byte("enabled_modules=\""+modules+"\"\n"), 0o600)
	os.WriteFile(ModulesDockerComposePath, []byte(compose), 0o600)
	calls := &[]string{}
	gavranRun = func(name string, args ...string) (string, error) {
		if args[0] == "inspect" {
			return gavranRunning, nil
		}
		*calls = append(*calls, name+" "+strings.Join(args, " "))
		return "", nil
	}
	gavranBackground = func(f func()) { f() }
	return calls
}

const composeWithGavran = "services:\n  openpanel:\n    depends_on:\n      - clamav\n  gavran:\n    container_name: gavran\n"

func TestSyncGavranStarts(t *testing.T) {
	calls := withGavran(t, "mysql,gavran", composeWithGavran)
	syncGavran()
	if len(*calls) != 1 || (*calls)[0] != "podman-compose up -d --no-deps gavran" {
		t.Fatalf("calls %v", *calls)
	}
	first, _ := os.ReadFile(GavranEnvPath)
	if !strings.Contains(string(first), "GAVRAN_SECRET_KEY=") || !strings.Contains(string(first), "GAVRAN_EMBED_SECRET=") {
		t.Errorf("%s", first)
	}
	if info, err := os.Stat(GavranEnvPath); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v %v", info, err)
	}
	syncGavran()
	if again, _ := os.ReadFile(GavranEnvPath); string(again) != string(first) {
		t.Error("secrets replaced")
	}
	gavranRunning = "true\n"
	t.Cleanup(func() { gavranRunning = "" })
	n := len(*calls)
	syncGavran()
	if len(*calls) != n {
		t.Errorf("running container touched: %v", *calls)
	}
}

func TestSyncGavranStops(t *testing.T) {
	calls := withGavran(t, "mysql", composeWithGavran)
	syncGavran()
	if len(*calls) != 1 || (*calls)[0] != "podman rm -f --ignore gavran" {
		t.Fatalf("calls %v", *calls)
	}
	if _, err := os.Stat(GavranEnvPath); err == nil {
		t.Error("secrets written while off")
	}
}

func TestSyncGavranWithoutService(t *testing.T) {
	calls := withGavran(t, "gavran", "services:\n  openpanel:\n    image: x\n")
	if err := applyGavran(true); err == nil || !strings.Contains(err.Error(), "opencli update") {
		t.Errorf("%v", err)
	}
	if len(*calls) != 0 {
		t.Errorf("calls %v", *calls)
	}
}

func TestStartGavranOnlyWhenOn(t *testing.T) {
	calls := withGavran(t, "mysql", composeWithGavran)
	StartGavran()
	if len(*calls) != 0 {
		t.Errorf("off: %v", *calls)
	}
	calls = withGavran(t, "mysql,gavran", composeWithGavran)
	StartGavran()
	if len(*calls) != 1 {
		t.Errorf("on: %v", *calls)
	}
}

func TestEnsureGavranEnvKeepsAddress(t *testing.T) {
	withGavran(t, "gavran", composeWithGavran)
	os.MkdirAll(filepath.Dir(GavranEnvPath), 0o700)
	os.WriteFile(GavranEnvPath, []byte("GAVRAN_ADDRESS=172.20.0.11\n"), 0o600)
	if err := ensureGavranEnv(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(GavranEnvPath)
	if !strings.Contains(string(raw), "GAVRAN_EMBED_SECRET=") || !strings.Contains(string(raw), "GAVRAN_ADDRESS=172.20.0.11\n") {
		t.Errorf("%s", raw)
	}
}

func TestGavranDatabasePath(t *testing.T) {
	on := []string{"mysql", "gavran"}
	for engine, want := range map[string]string{"mysql": "/gavran/mysql/db/", "postgresql": "/gavran/postgresql/db/", "mongodb": ""} {
		if got := gavranDatabasePath(engine, on); got != want {
			t.Errorf("%s: %q", engine, got)
		}
	}
	if got := gavranDatabasePath("mysql", []string{"phpmyadmin"}); got != "" {
		t.Errorf("Gavran is off: %q", got)
	}
}
