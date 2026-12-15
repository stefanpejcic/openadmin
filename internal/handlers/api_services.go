// This file implements the JSON REST API's service-management surface:
// reading/writing the monitored-services config file directly, reporting
// each monitored service's live status, and starting/stopping/restarting
// one by name.
package handlers

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"strings"

	"openadmin/internal/podman"
)

// APIServices holds the /api/services and /api/service/{action}/{name} handlers
type APIServices struct{}

// plain passthrough to ServicesConfigPath, GET returns the raw JSON as is and PUT replaces it with the body
func (s *APIServices) ServeServicesFile(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		raw, err := os.ReadFile(ServicesConfigPath)
		if err != nil {
			writeJSONError(w, http.StatusNotFound, "File not found")
			return
		}
		var content interface{}
		if err := json.Unmarshal(raw, &content); err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, content)
		return
	}

	if !strings.Contains(r.Header.Get("Content-Type"), "application/json") {
		writeJSONError(w, http.StatusBadRequest, "Request must be JSON")
		return
	}
	var data interface{}
	if err := json.NewDecoder(r.Body).Decode(&data); err != nil {
		writeJSONError(w, http.StatusBadRequest, "Request must be JSON")
		return
	}
	pretty, err := json.MarshalIndent(data, "", "    ")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := os.WriteFile(ServicesConfigPath, pretty, 0644); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, map[string]string{"message": ServicesConfigPath + " updated successfully"})
}

// names of running containers only, no -a, swapped in tests
var apiServicesDockerPSNamesRun = func() ([]string, error) {
	cmd, err := podman.Command("default", "ps", "--format", "{{.Names}}")
	if err != nil {
		return nil, err
	}
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var names []string
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		if line != "" {
			names = append(names, line)
		}
	}
	return names, nil
}

// a nonzero exit just means inactive, only a failed systemctl run is an error
var apiSystemctlIsActiveRun = func(name string) (bool, error) {
	unit := name
	if !strings.Contains(unit, ".") {
		unit += ".service"
	}
	cmd := exec.Command("systemctl", "is-active", unit)
	err := cmd.Run()
	if err == nil {
		return true, nil
	}
	if _, ok := err.(*exec.ExitError); ok {
		return false, nil
	}
	return false, err
}

// every on_dashboard service with a status field, podman ps runs once and is shared by all docker entries instead of once per service
func (s *APIServices) ServeServicesStatus(w http.ResponseWriter, r *http.Request) {
	raw, err := os.ReadFile(ServicesConfigPath)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Unable to read services.json file: "+err.Error())
		return
	}
	var services []map[string]interface{}
	if err := json.Unmarshal(raw, &services); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Unable to read services.json file: "+err.Error())
		return
	}

	dockerNames, dockerErr := apiServicesDockerPSNamesRun()

	statusData := []map[string]interface{}{}
	for _, svc := range services {
		onDashboard, _ := svc["on_dashboard"].(bool)
		if !onDashboard {
			continue
		}
		realName, _ := svc["real_name"].(string)
		svcType, _ := svc["type"].(string)

		var status string
		if svcType == "docker" {
			switch {
			case dockerErr != nil:
				status = "Error: " + dockerErr.Error()
			default:
				status = "Inactive"
				for _, n := range dockerNames {
					if n == realName {
						status = "Active"
						break
					}
				}
			}
		} else {
			active, err := apiSystemctlIsActiveRun(systemdUnitFor(realName))
			switch {
			case err != nil:
				status = "Error: " + err.Error()
			case active:
				status = "Active"
			default:
				status = "Inactive"
			}
		}

		entry := make(map[string]interface{}, len(svc)+1)
		for k, v := range svc {
			entry[k] = v
		}
		entry["status"] = status
		statusData = append(statusData, entry)
	}

	writeJSON(w, statusData)
}

// only on_dashboard services, unlike loadAllowedServiceNames for the HTML route which allows all of them
func apiLoadAllowedServiceNames() map[string]bool {
	allowed := map[string]bool{}
	for _, svc := range loadMonitoredServices() {
		onDashboard, _ := svc["on_dashboard"].(bool)
		if !onDashboard {
			continue
		}
		if name, ok := svc["real_name"].(string); ok {
			allowed[name] = true
		}
	}
	return allowed
}

// runs service <name> <action> for anything not docker backed, swapped in tests
var apiManageServiceGenericRun = func(name, action string) (stdout, stderr string, err error) {
	cmd := exec.Command("service", resolveUnitAlias(name, systemdUnitExists), action)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	runErr := cmd.Run()
	return outBuf.String(), errBuf.String(), runErr
}

// maps a caller's service_name to its compose service, kept separate from services.go's list, anything missing goes through service <name> <action> even if services.json says docker
var apiManageServiceDockerNames = map[string]string{
	"openpanel_mysql": "openpanel_mysql",
	"caddy":           "caddy",
	"openpanel":       "openpanel",
	"openpanel_dns":   "openpanel_dns",
	"mailserver":      "openadmin_mailserver",
	"roundcube":       "openadmin_roundcube",
	"golub":           "openadmin_golub",
}

// HandleManageService handles POST /api/service/{action}/{service_name}.
func (s *APIServices) HandleManageService(w http.ResponseWriter, r *http.Request) {
	action := r.PathValue("action")
	serviceName := r.PathValue("service_name")

	validActions := map[string]bool{"start": true, "restart": true, "stop": true}
	if !validActions[action] {
		writeJSONError(w, http.StatusBadRequest, "Invalid action: "+action)
		return
	}
	if !apiLoadAllowedServiceNames()[serviceName] {
		writeJSONError(w, http.StatusBadRequest, "Invalid service: "+serviceName)
		return
	}

	const cwd = "/root"
	var stdout, stderr string
	var runErr error

	if svc, ok := apiManageServiceDockerNames[serviceName]; ok {
		switch action {
		case "start":
			stdout, stderr, runErr = containerComposeCaptureRun("default", cwd, "up", "-d", svc)
		case "stop":
			stdout, stderr, runErr = containerComposeCaptureRun("default", cwd, "down", svc)
		case "restart":
			// a failed down, even a plain nonzero exit, stops here instead of the usual 400 below
			if _, _, downErr := containerComposeCaptureRun("default", cwd, "down", svc); downErr != nil {
				writeJSONError(w, http.StatusInternalServerError, "Exception: "+downErr.Error())
				return
			}
			stdout, stderr, runErr = containerComposeCaptureRun("default", cwd, "up", "-d", svc)
		}
	} else {
		stdout, stderr, runErr = apiManageServiceGenericRun(serviceName, action)
	}
	_ = stdout

	if runErr != nil {
		if _, ok := runErr.(*exec.ExitError); !ok {
			writeJSONError(w, http.StatusInternalServerError, "Exception: "+runErr.Error())
			return
		}
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("Error %sing %s: %s", action, serviceName, strings.TrimSpace(stderr)))
		return
	}

	writeJSON(w, map[string]string{"success": capitalize(serviceName) + " " + action + "ed successfully"})
}
