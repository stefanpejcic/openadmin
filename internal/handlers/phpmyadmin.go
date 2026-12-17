package handlers

import (
	"fmt"
	"log"
	"os"
	"strings"
)

// syncPhpMyAdmin starts or stops the phpmyadmin container after the modules were saved, openpanel no longer depends_on it
func syncPhpMyAdmin() {
	// an old uncommented depends_on would start it again with openpanel even when the module is off
	updateServiceInDockerCompose("phpmyadmin", false)
	gavranBackground(func() {
		gavranMu.Lock()
		defer gavranMu.Unlock()
		if err := applyPhpMyAdmin(hasModule(modulesEnabledList(ModulesConfigFilePath), "phpmyadmin")); err != nil {
			log.Printf("PHPMYADMIN - %v", err)
		}
	})
}

// StartPhpMyAdmin brings phpmyadmin back after a server reboot, openpanel's depends_on used to do that
func StartPhpMyAdmin() {
	if hasModule(modulesEnabledList(ModulesConfigFilePath), "phpmyadmin") {
		syncPhpMyAdmin()
	}
}

func applyPhpMyAdmin(enabled bool) error {
	raw, err := os.ReadFile(ModulesDockerComposePath)
	if err != nil {
		return err
	}
	if !composeHasService(raw, "phpmyadmin") {
		return nil
	}
	state, inspectErr := gavranRun("podman", "inspect", "--type", "container", "--format", "{{.State.Running}}", "phpmyadmin")
	exists := inspectErr == nil
	running := exists && strings.TrimSpace(state) == "true"
	if !enabled {
		// stop and not rm, openpanel may have been created with a --requires on it
		if !running {
			return nil
		}
		if out, err := gavranRun("podman", "stop", "phpmyadmin"); err != nil {
			return fmt.Errorf("stopping failed: %s", strings.TrimSpace(out))
		}
		return nil
	}
	if running {
		return nil
	}
	if exists {
		out, err := gavranRun("podman", "start", "phpmyadmin")
		if err == nil {
			return nil
		}
		log.Printf("PHPMYADMIN - start failed, recreating: %s", strings.TrimSpace(out))
	}
	if out, err := gavranRun("podman-compose", "up", "-d", "--no-deps", "phpmyadmin"); err != nil {
		return fmt.Errorf("starting failed: %s", strings.TrimSpace(out))
	}
	return nil
}
