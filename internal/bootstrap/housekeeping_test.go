package bootstrap

import (
	"io"
	"log"
	"os"
	"path/filepath"
	"testing"
)

func TestRunStartupHousekeeping(t *testing.T) {
	dir := t.TempDir()

	origExec := executablePaths
	scriptPath := filepath.Join(dir, "script.sh")
	if err := os.WriteFile(scriptPath, []byte("#!/bin/sh\n"), 0644); err != nil {
		t.Fatal(err)
	}
	executablePaths = []string{scriptPath, filepath.Join(dir, "missing.sh")}
	defer func() { executablePaths = origExec }()

	origCache := cacheDir
	cache := filepath.Join(dir, "cache")
	cacheDir = cache
	defer func() { cacheDir = origCache }()

	logger := log.New(io.Discard, "", 0)
	RunStartupHousekeeping(logger)

	info, err := os.Stat(scriptPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode()&0111 != 0111 {
		t.Fatal("expected script to become executable")
	}

	if info, err := os.Stat(cache); err != nil || !info.IsDir() {
		t.Fatalf("expected cache dir to exist: %v", err)
	}
}

func TestMoveComposeTemplateDir(t *testing.T) {
	base := t.TempDir()
	legacy, dir := filepath.Join(base, "1.0"), filepath.Join(base, "2.0")
	if err := os.MkdirAll(legacy, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacy, ".env"), []byte("A=1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	logger := log.New(io.Discard, "", 0)
	moveComposeTemplateDir(logger, dir, legacy)

	if b, err := os.ReadFile(filepath.Join(dir, ".env")); err != nil || string(b) != "A=1\n" {
		t.Fatalf("2.0/.env = %q, %v", b, err)
	}
	if target, err := os.Readlink(legacy); err != nil || target != "2.0" {
		t.Fatalf("1.0 should be a symlink to 2.0, got %q, %v", target, err)
	}
	if b, err := os.ReadFile(filepath.Join(legacy, ".env")); err != nil || string(b) != "A=1\n" {
		t.Fatalf("old path doesn't resolve: %q, %v", b, err)
	}

	// second start: already moved, nothing changes
	moveComposeTemplateDir(logger, dir, legacy)
	if st, err := os.Lstat(dir); err != nil || !st.IsDir() {
		t.Fatalf("2.0 should stay a real dir: %v", err)
	}
}

func TestMoveComposeTemplateDirFreshInstall(t *testing.T) {
	base := t.TempDir()
	legacy, dir := filepath.Join(base, "1.0"), filepath.Join(base, "2.0")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	moveComposeTemplateDir(log.New(io.Discard, "", 0), dir, legacy)
	if _, err := os.Lstat(legacy); !os.IsNotExist(err) {
		t.Fatalf("1.0 shouldn't be created on a fresh install: %v", err)
	}
}

// old installer with a config download that already has both folders, the real 1.0 is the one in use
func TestMoveComposeTemplateDirKeepsRealLegacyOverDownloaded(t *testing.T) {
	base := t.TempDir()
	legacy, dir := filepath.Join(base, "1.0"), filepath.Join(base, "2.0")
	for d, body := range map[string]string{legacy: "edited", dir: "upstream"} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(d, ".env"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	moveComposeTemplateDir(log.New(io.Discard, "", 0), dir, legacy)

	if b, _ := os.ReadFile(filepath.Join(dir, ".env")); string(b) != "edited" {
		t.Fatalf("2.0 should hold the edited 1.0, got %q", b)
	}
	if target, err := os.Readlink(legacy); err != nil || target != "2.0" {
		t.Fatalf("1.0 should link to 2.0, got %q, %v", target, err)
	}
	ms, _ := filepath.Glob(dir + ".unused-*")
	if len(ms) != 1 {
		t.Fatalf("downloaded 2.0 should be kept aside once, got %v", ms)
	}
	if b, _ := os.ReadFile(filepath.Join(ms[0], ".env")); string(b) != "upstream" {
		t.Fatalf("aside copy = %q", b)
	}
}
