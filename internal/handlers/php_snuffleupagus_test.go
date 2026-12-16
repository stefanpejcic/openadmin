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
		if strings.Contains(string(b), "wp_mail") {
			return "Rules are valid (checked with PHP 8.6, 8.5).\nWARNING: because of these rules Snuffleupagus checks every PHP function call, which made WordPress about 2x slower in our tests:\n  function_r(): a regex on the function name, use one .function() rule per function\n  wp_mail: not a built-in PHP function\n", nil
		}
		return "Rules are valid", nil
	}
	live := filepath.Join(dir, spServerRules)

	if msg, slow, err := saveSnuffleupagusRules("sp.disable_function.function(\"phpinfo\").drop();\r\n"); err != nil || msg != "" || slow != "" {
		t.Fatalf("valid rules refused: %q %q %v", msg, slow, err)
	}
	if b, _ := os.ReadFile(live); string(b) != "sp.disable_function.function(\"phpinfo\").drop();\n" {
		t.Errorf("saved %q", b)
	}

	msg, _, err := saveSnuffleupagusRules("sp.oops();")
	if err != nil || !strings.Contains(msg, "oops") {
		t.Fatalf("broken rules: %q %v", msg, err)
	}
	if b, _ := os.ReadFile(live); !strings.Contains(string(b), "phpinfo") {
		t.Error("broken rules replaced the live file")
	}
	if _, err := os.Stat(filepath.Join(dir, ".server.rules.draft")); !os.IsNotExist(err) {
		t.Error("draft left behind")
	}

	if _, _, err := saveSnuffleupagusRules("  \n"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(live); !os.IsNotExist(err) {
		t.Error("empty rules should remove the file")
	}
	if reloads != 2 {
		t.Errorf("reloads = %d, want 2 (save and remove, not the refused one)", reloads)
	}
}

func TestSaveSnuffleupagusRulesSlow(t *testing.T) {
	oldDir, oldCheck, oldReload := spDir, spCheckRun, spReloadStart
	t.Cleanup(func() { spDir, spCheckRun, spReloadStart = oldDir, oldCheck, oldReload })
	spDir = t.TempDir()
	spReloadStart = func() error { return nil }
	spCheckRun = func(string) (string, error) {
		return "Rules are valid (checked with PHP 8.6, 8.5).\nWARNING: because of these rules Snuffleupagus checks every PHP function call, which made WordPress about 2x slower in our tests:\n  function_r(): a regex on the function name, use one .function() rule per function\n  wp_mail: not a built-in PHP function\n", nil
	}
	msg, slow, err := saveSnuffleupagusRules(`sp.disable_function.function("wp_mail").drop();`)
	if err != nil || msg != "" {
		t.Fatalf("slow rules are valid and must be saved: %q %v", msg, err)
	}
	if want := "function_r() (a regex on the function name, use one .function() rule per function), wp_mail (not a built-in PHP function)"; slow != want {
		t.Errorf("slow = %q, want %q", slow, want)
	}
	if _, err := os.Stat(filepath.Join(spDir, spServerRules)); err != nil {
		t.Error("slow rules not saved")
	}
}
