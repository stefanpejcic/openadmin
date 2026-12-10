package handlers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const composeWithBoth = `services:
  openpanel:
    image: openpanel/openpanel:${VERSION}
    depends_on:
      - openpanel_mysql
      - clamav
      - phpmyadmin
  phpmyadmin:
    container_name: phpmyadmin
    volumes:
      - /etc/openpanel/mysql/phpmyadmin/pma.php:/var/www/html/pma.php
  gavran:
    container_name: gavran
`

func withCompose(t *testing.T, content string) string {
	t.Helper()
	old := ModulesDockerComposePath
	ModulesDockerComposePath = filepath.Join(t.TempDir(), "docker-compose.yml")
	t.Cleanup(func() { ModulesDockerComposePath = old })
	if err := os.WriteFile(ModulesDockerComposePath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return ModulesDockerComposePath
}

func TestDBClientFollowsDependsOn(t *testing.T) {
	path := withCompose(t, composeWithBoth)
	if c := currentDBClient(); c != "phpmyadmin" {
		t.Fatalf("client %q", c)
	}
	if err := setDBClientInCompose("gavran"); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if !strings.Contains(string(raw), "      - gavran\n") || strings.Contains(string(raw), "      - phpmyadmin\n") || currentDBClient() != "gavran" {
		t.Errorf("after switch:\n%s", raw)
	}
	// the pma.php volume and the service blocks are left alone
	if !strings.Contains(string(raw), "pma.php:/var/www/html/pma.php") || !strings.Contains(string(raw), "  phpmyadmin:\n") {
		t.Errorf("touched more than depends_on:\n%s", raw)
	}
}

func TestDBClientKeepsModuleOffComment(t *testing.T) {
	withCompose(t, strings.Replace(composeWithBoth, "      - phpmyadmin\n", "      # - phpmyadmin\n", 1))
	if err := setDBClientInCompose("gavran"); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(ModulesDockerComposePath)
	if !strings.Contains(string(raw), "      # - gavran\n") || currentDBClient() != "gavran" {
		t.Errorf("comment lost:\n%s", raw)
	}
}

func TestDBClientNeedsTheService(t *testing.T) {
	withCompose(t, strings.Replace(composeWithBoth, "  gavran:\n    container_name: gavran\n", "", 1))
	if err := setDBClientInCompose("gavran"); err == nil || !strings.Contains(err.Error(), "opencli update") {
		t.Errorf("err %v", err)
	}
	if currentDBClient() != "phpmyadmin" {
		t.Error("compose changed anyway")
	}
}

func TestEnsureGavranEnv(t *testing.T) {
	old := GavranEnvPath
	t.Cleanup(func() { GavranEnvPath = old })
	GavranEnvPath = filepath.Join(t.TempDir(), "gavran", "gavran.env")
	if err := ensureGavranEnv(); err != nil {
		t.Fatal(err)
	}
	first, _ := os.ReadFile(GavranEnvPath)
	if !strings.Contains(string(first), "GAVRAN_SECRET_KEY=") || !strings.Contains(string(first), "GAVRAN_SSO_SECRET=") {
		t.Errorf("%s", first)
	}
	if info, _ := os.Stat(GavranEnvPath); info.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", info.Mode())
	}
	_ = ensureGavranEnv()
	if again, _ := os.ReadFile(GavranEnvPath); string(again) != string(first) {
		t.Error("secrets replaced")
	}
}

func TestSwitchDBClientRollsBack(t *testing.T) {
	withCompose(t, composeWithBoth)
	oldEnv := GavranEnvPath
	t.Cleanup(func() { GavranEnvPath = oldEnv })
	GavranEnvPath = filepath.Join(t.TempDir(), "gavran.env")
	old := dbClientSwapRun
	t.Cleanup(func() { dbClientSwapRun = old })
	var calls []string
	dbClientSwapRun = func(from, to string, start bool) (string, error) {
		calls = append(calls, from+">"+to)
		if to == "gavran" {
			return "Error: image not known", os.ErrNotExist
		}
		return "", nil
	}
	if err := switchDBClient("gavran"); err == nil {
		t.Fatal("no error")
	}
	if currentDBClient() != "phpmyadmin" || strings.Join(calls, ",") != "phpmyadmin>gavran,gavran>phpmyadmin" {
		t.Errorf("client %q calls %v", currentDBClient(), calls)
	}
}
