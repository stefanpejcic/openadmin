package bootstrap

import (
	"bufio"
	"os"
	"strings"

	"openadmin/internal/config"
)

// own var instead of reading config's cached loader since this runs before it, tests point it at a fixture
var OpenpanelConfigPath = config.OpenpanelConfigPath

// IsDevMode is true only for an exact dev_mode=on line, any read error counts as off
func IsDevMode() bool {
	f, err := os.Open(OpenpanelConfigPath)
	if err != nil {
		return false
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		if strings.EqualFold(strings.TrimSpace(scanner.Text()), "dev_mode=on") {
			return true
		}
	}
	return false
}
