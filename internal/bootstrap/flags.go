package bootstrap

import (
	"log"
	"os"
)

// vars so tests can point them at fixtures
var (
	RestartFlagPath  = "/root/openadmin_restart_needed"
	DisabledFlagPath = "/root/openadmin_is_disabled"
)

// RemoveRestartFlag deletes the restart-needed flag if there, failure is only logged
func RemoveRestartFlag(logger *log.Logger) {
	if _, err := os.Stat(RestartFlagPath); err != nil {
		return
	}
	if err := os.Remove(RestartFlagPath); err != nil {
		logger.Printf("Error removing %s: %v", RestartFlagPath, err)
		return
	}
	logger.Println("Removed the restart-needed flag for OpenAdmin panel.")
}

// ExitIfDisabled exits before anything binds a socket when the disabled flag exists
func ExitIfDisabled(logger *log.Logger) {
	if _, err := os.Stat(DisabledFlagPath); err != nil {
		return
	}
	logger.Printf("OpenAdmin is disabled! enable it from terminal with 'opencli admin on' or by removing the flag file: %s", DisabledFlagPath)
	os.Exit(1)
}
