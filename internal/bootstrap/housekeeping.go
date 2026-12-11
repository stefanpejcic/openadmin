package bootstrap

import (
	"log"
	"os"
	"path/filepath"
	"time"
)

// executablePaths lists files that must be made executable at startup.
var executablePaths = []string{
	"/etc/openpanel/wordpress/wp-cli.phar",     // wpcli for php containers
	"/usr/local/admin/modules/security/csf.pl", // csf gui
	"/etc/openpanel/services/watcher.sh",       // reload dns zones
	"/etc/openpanel/mysql/scripts/dump.sh",     // mysql export script for backups
	"/etc/openpanel/openlitespeed/start.sh",    // overwrites ols entrypoint
	"/etc/openpanel/litespeed/start.sh",        // overwrites lsws entrypoint
}

// cacheDir is a var (not a const) so tests can point it at a scratch
// fixture.
var cacheDir = "/tmp/openadmin_cache"

// RunStartupHousekeeping performs a set of fixed startup tasks: ensuring
// known scripts are executable and clearing the on-disk cache directory.
func RunStartupHousekeeping(logger *log.Logger) {
	for _, p := range executablePaths {
		makeExecutableIfExists(logger, p)
	}
	clearCache(logger, cacheDir)
	moveComposeTemplateDir(logger, composeTemplateDir, legacyComposeTemplateDir)
	// a scan killed by a restart can't clean up after itself, it'd keep gigabytes of unpacked images
	if err := os.RemoveAll(trivyTmpDir); err != nil {
		logger.Printf("Failed to clear %s: %v", trivyTmpDir, err)
	}
}

// same dir handlers.PodmanTrivyTmpDir scans in
var trivyTmpDir = "/var/tmp/openadmin-trivy"

func makeExecutableIfExists(logger *log.Logger, path string) {
	info, err := os.Stat(path)
	if err != nil {
		return
	}
	mode := info.Mode()
	if mode&0111 == 0111 {
		return
	}
	if err := os.Chmod(path, mode|0111); err != nil {
		logger.Printf("Failed to set +x on %s: %v", path, err)
		return
	}
	logger.Printf("Made %s executable (+x)", path)
}

func clearCache(logger *log.Logger, dir string) {
	if err := os.RemoveAll(dir); err != nil {
		logger.Printf("Failed to clear cache in %s: %v", dir, err)
		return
	}
	if err := os.MkdirAll(dir, 0755); err != nil {
		logger.Printf("Failed to clear cache in %s: %v", dir, err)
		return
	}
	logger.Printf("Recreated empty cache directory %s", dir)
}

// templates for new accounts moved from compose/1.0 to compose/2.0 in 2.0.35, vars so tests can use a scratch dir
var (
	composeTemplateDir       = "/etc/openpanel/docker/compose/2.0"
	legacyComposeTemplateDir = "/etc/openpanel/docker/compose/1.0"
)

// moveComposeTemplateDir renames an older 1.0 folder to 2.0 and leaves 1.0 as a symlink so old scripts still find it
func moveComposeTemplateDir(logger *log.Logger, dir, legacy string) {
	st, err := os.Lstat(legacy)
	if err != nil || !st.IsDir() {
		return
	}
	// a real 1.0 is what everything used until now, a 2.0 next to it only came with the config download
	if _, err := os.Lstat(dir); err == nil {
		aside := dir + ".unused-" + time.Now().Format("20060102150405")
		if err := os.Rename(dir, aside); err != nil {
			logger.Printf("Failed to move %s aside: %v", dir, err)
			return
		}
		logger.Printf("Moved the downloaded %s to %s, %s has the templates in use", dir, aside, legacy)
	}
	if err := os.Rename(legacy, dir); err != nil {
		logger.Printf("Failed to move %s to %s: %v", legacy, dir, err)
		return
	}
	if err := os.Symlink(filepath.Base(dir), legacy); err != nil {
		logger.Printf("Moved %s to %s but couldn't link the old path: %v", legacy, dir, err)
		return
	}
	logger.Printf("Moved %s to %s, %s is now a symlink", legacy, dir, legacy)
}
