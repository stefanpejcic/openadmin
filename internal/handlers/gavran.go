package handlers

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log"
	"openadmin/internal/safefile"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// GavranEnvPath holds Gavran's secrets, the compose env_file, the panel reads the embed secret from it too
var GavranEnvPath = "/etc/openpanel/gavran/gavran.env"

var gavranMu sync.Mutex

// gavranRun runs one command in /root, the first start pulls the image so it gets a few minutes
var gavranRun = func(name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = "/root"
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// gavranBackground is swapped in tests
var gavranBackground = func(f func()) { go f() }

// composeHasService finds a top-level service block
func composeHasService(raw []byte, name string) bool {
	return regexp.MustCompile(`(?m)^\s+` + regexp.QuoteMeta(name) + `:\s*$`).Match(raw)
}

// ensureGavranEnv adds random secrets the first time, kept afterwards, the update may have left only GAVRAN_ADDRESS in the file
func ensureGavranEnv() error {
	old, err := os.ReadFile(GavranEnvPath)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	if strings.Contains(string(old), "GAVRAN_EMBED_SECRET=") {
		return nil
	}
	key := make([]byte, 32)
	embed := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	if _, err := rand.Read(embed); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(GavranEnvPath), 0o700); err != nil {
		return err
	}
	content := "# made by OpenAdmin, the panel sends GAVRAN_EMBED_SECRET with every request\n" +
		"GAVRAN_SECRET_KEY=" + base64.StdEncoding.EncodeToString(key) + "\n" +
		"GAVRAN_EMBED_SECRET=" + hex.EncodeToString(embed) + "\n"
	return safefile.Write(GavranEnvPath, []byte(content+string(old)), 0o600)
}

// syncGavran starts or removes the gavran container after the modules were saved, so it only runs and gets pulled while its module is on
func syncGavran() {
	gavranBackground(func() {
		gavranMu.Lock()
		defer gavranMu.Unlock()
		// read here and not at the save, so two quick saves end with the last one
		if err := applyGavran(hasModule(modulesEnabledList(ModulesConfigFilePath), "gavran")); err != nil {
			log.Printf("GAVRAN - %v", err)
		}
	})
}

// StartGavran brings gavran back after a server reboot, openpanel doesn't depend on it so nothing else would
func StartGavran() {
	if hasModule(modulesEnabledList(ModulesConfigFilePath), "gavran") {
		syncGavran()
	}
}

func applyGavran(enabled bool) error {
	raw, err := os.ReadFile(ModulesDockerComposePath)
	if err != nil {
		return err
	}
	if !composeHasService(raw, "gavran") {
		if enabled {
			return fmt.Errorf("no gavran service in %s, run opencli update first", ModulesDockerComposePath)
		}
		return nil
	}
	if !enabled {
		if out, err := gavranRun("podman", "rm", "-f", "--ignore", "gavran"); err != nil {
			return fmt.Errorf("stopping failed: %s", strings.TrimSpace(out))
		}
		return nil
	}
	if err := ensureGavranEnv(); err != nil {
		return fmt.Errorf("writing %s: %w", GavranEnvPath, err)
	}
	rebrand, err := brandGavranEnv(raw)
	if err != nil {
		return fmt.Errorf("writing %s: %w", GavranEnvPath, err)
	}
	// podman-compose up recreates a running container, that would cut off someone's import
	if out, err := gavranRun("podman", "inspect", "--type", "container", "--format", "{{.State.Running}}", "gavran"); err == nil && strings.TrimSpace(out) == "true" {
		if !rebrand {
			return nil
		}
		if out, err := gavranRun("podman", "rm", "-f", "--ignore", "gavran"); err != nil {
			return fmt.Errorf("stopping failed: %s", strings.TrimSpace(out))
		}
	}
	if out, err := gavranRun("podman-compose", "up", "-d", "--no-deps", "gavran"); err != nil {
		return fmt.Errorf("starting failed: %s", strings.TrimSpace(out))
	}
	return nil
}

// gavranDatabasePath is the panel address under which Gavran opens one database, it has no MongoDB
func gavranDatabasePath(engine string, modules []string) string {
	if (engine != "mysql" && engine != "postgresql") || !hasModule(modules, "gavran") {
		return ""
	}
	return "/gavran/" + engine + "/db/"
}
