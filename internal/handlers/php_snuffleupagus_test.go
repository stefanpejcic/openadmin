package handlers

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSaveSnuffleupagusRules(t *testing.T) {
	dir := t.TempDir()
	oldDir, oldCheck, oldReload := spDir, spCheckRun, spReloadStart
	t.Cleanup(func() { spDir, spCheckRun, spReloadStart = oldDir, oldCheck, oldReload })
	spDir = dir
	reloads := 0
	spReloadStart = func() error { reloads++; return nil }
	spCheckRun = func(file string) (string, error) {
		b, _ := os.ReadFile(file)
		if strings.Contains(string(b), "oops") {
			return "ERROR: Unexpected keyword 'oops'", errors.New("exit status 1")
		}
		return "Rules are valid", nil
	}
	live := filepath.Join(dir, spServerRules)

	if msg, err := saveSnuffleupagusRules("sp.disable_function.function(\"phpinfo\").drop();\r\n"); err != nil || msg != "" {
		t.Fatalf("valid rules refused: %q %v", msg, err)
	}
	if b, _ := os.ReadFile(live); string(b) != "sp.disable_function.function(\"phpinfo\").drop();\n" {
		t.Errorf("saved %q", b)
	}

	msg, err := saveSnuffleupagusRules("sp.oops();")
	if err != nil || !strings.Contains(msg, "oops") {
		t.Fatalf("broken rules: %q %v", msg, err)
	}
	if b, _ := os.ReadFile(live); !strings.Contains(string(b), "phpinfo") {
		t.Error("broken rules replaced the live file")
	}
	if _, err := os.Stat(filepath.Join(dir, ".server.rules.draft")); !os.IsNotExist(err) {
		t.Error("draft left behind")
	}

	if _, err := saveSnuffleupagusRules("  \n"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(live); !os.IsNotExist(err) {
		t.Error("empty rules should remove the file")
	}
	if reloads != 2 {
		t.Errorf("reloads = %d, want 2 (save and remove, not the refused one)", reloads)
	}
}
