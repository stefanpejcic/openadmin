package bootstrap

import (
	"io"
	"log"
	"os"
	"path/filepath"
)

// vars so tests can point them at fixtures
var (
	ErrorLogPath  = "/var/log/openpanel/admin/error.log"
	AccessLogPath = "/var/log/openpanel/admin/access.log"
)

// SetupLogging appends timestamped app logs to ErrorLogPath in dev mode and drops them otherwise, the access log doesn't depend on dev mode
func SetupLogging(devMode bool) (*log.Logger, error) {
	if err := EnsureLogDirs(); err != nil {
		return nil, err
	}

	if !devMode {
		return log.New(io.Discard, "", 0), nil
	}

	f, err := os.OpenFile(ErrorLogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return nil, err
	}
	return log.New(f, "", log.Ldate|log.Ltime), nil
}

// EnsureLogDirs creates the parent dirs of both log files
func EnsureLogDirs() error {
	for _, p := range []string{ErrorLogPath, AccessLogPath} {
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			return err
		}
	}
	return nil
}
