package handlers

import (
	"net/http"
	"os"
	"strconv"
	"strings"
)

var (
	// live output of the last FTP install started from the gui
	FTPInstallLogPath = "/tmp/openpanel_ftp_install.log"
	FTPInstallPIDFile = "/tmp/openpanel_ftp_install.pid"
)

// the container mounts these, podman would make a folder in place of a missing file
const ftpInstallScript = `mkdir -p "$1" && touch "$2" && cd /root && podman-compose up -d openadmin_ftp`

var ftpInstallRun = func() error {
	pid, err := startDetached("openpanel-ftp-install", FTPInstallLogPath, []string{"timeout", "1800s", "bash", "-c", ftpInstallScript, "_", FTPUsersDir, FTPUsersFilePath})
	if err != nil {
		return err
	}
	return os.WriteFile(FTPInstallPIDFile, []byte(strconv.Itoa(pid)), 0644)
}

func ftpInstallRunning() bool {
	raw, err := os.ReadFile(FTPInstallPIDFile)
	if err != nil {
		return false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	return err == nil && processAlive(pid)
}

// ServeInstall handles POST /services/ftp/install, same flow as the mailserver installer
func (f *FTP) ServeInstall(w http.ResponseWriter, r *http.Request) {
	if ftpInstallRunning() {
		writeJSONStatus(w, http.StatusConflict, map[string]interface{}{"success": false, "error": "The FTP server is already being installed."})
		return
	}
	if checkFTPServerStatus() != "not_installed" {
		writeJSONStatus(w, http.StatusConflict, map[string]interface{}{"success": false, "error": "The FTP server is already installed."})
		return
	}
	if err := ftpInstallRun(); err != nil {
		writeJSONStatus(w, http.StatusInternalServerError, map[string]interface{}{"success": false, "error": "Failed to start the installation. Details: " + err.Error()})
		return
	}
	writeJSON(w, map[string]interface{}{"success": true})
}

// ServeInstallStatus handles GET /services/ftp/install/status
func (f *FTP) ServeInstallStatus(w http.ResponseWriter, r *http.Request) {
	output := ""
	if raw, err := os.ReadFile(FTPInstallLogPath); err == nil {
		output = string(raw)
	}
	status := "idle"
	if ftpInstallRunning() {
		status = "running"
	} else if _, err := os.Stat(FTPInstallPIDFile); err == nil {
		status = "finished"
	}
	writeJSON(w, map[string]interface{}{"status": status, "output": output, "installed": checkFTPServerStatus() == "running"})
}
