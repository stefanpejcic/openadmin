package handlers

import (
	"log"
	"os/exec"
	"strings"
)

// clamavAlwaysOn is true without CLAMAV_IDLE_STOP in /root/.env or with 0, otherwise opencli starts ClamAV for a scan and stops it when idle
func clamavAlwaysOn() bool {
	v := strings.Trim(strings.TrimSpace(readEnvGroups()["CLAMAV"]["IDLE_STOP"]), `"'`)
	return v == "" || v == "0"
}

// swapped in tests
var clamavPolicyRun = func() string {
	out, err := podmanRunRunStdout("inspect", "--type", "container", "--format", "{{.HostConfig.RestartPolicy.Name}}", "clamav")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// clamavStartsOnDemand tells if a stopped ClamAV is just waiting for the next scan, restart policy no means the admin turned it off
func clamavStartsOnDemand() bool {
	return hasModule(modulesEnabledList(ModulesConfigFilePath), "malware_scan") && !clamavAlwaysOn() && clamavPolicyRun() != "no"
}

// downloads the image and the signatures after the module is turned on so the first scan doesn't wait for them, swapped in tests
var clamavPrepareRun = func() {
	go func() {
		name, args := lowPrio(true, "opencli", "clamav", "start")
		if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
			log.Printf("CLAMAV - not ready for scans: %s", strings.TrimSpace(string(out)))
		}
	}()
}

// syncClamav runs after the modules are saved. The panel only depends on ClamAV when it runs all the time, or every panel start would start it
func syncClamav(before []string, enabled bool) {
	updateServiceInDockerCompose("clamav", enabled && clamavAlwaysOn())
	if enabled && !hasModule(before, "malware_scan") {
		clamavPrepareRun()
	}
}
