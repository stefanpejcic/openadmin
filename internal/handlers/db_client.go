package handlers

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"openadmin/internal/auth"
	"openadmin/internal/config"
)

// database web clients users open from OpenPanel > Databases, only one runs since both listen on port 8888
var (
	dbClients     = map[string]bool{"phpmyadmin": true, "gavran": true}
	dbClientNames = map[string]string{"phpmyadmin": "phpMyAdmin", "gavran": "Gavran"}
)

// the client is whichever of the two openpanel depends on in the compose file, commented out while the phpmyadmin module is off, so there is no setting of its own to drift
var dbClientDependsRe = regexp.MustCompile(`(?m)^(\s*)(#\s*)?-\s*(phpmyadmin|gavran)\s*$`)

// currentDBClient reads the client from the compose file, phpmyadmin when it can't tell
func currentDBClient() string {
	raw, err := os.ReadFile(ModulesDockerComposePath)
	if err != nil {
		return "phpmyadmin"
	}
	if m := dbClientDependsRe.FindStringSubmatch(string(raw)); m != nil {
		return m[3]
	}
	return "phpmyadmin"
}

// dbClientServiceRe finds a top-level service block, so switching never points depends_on at a service that isn't there
func composeHasService(raw []byte, name string) bool {
	return regexp.MustCompile(`(?m)^  ` + regexp.QuoteMeta(name) + `:\s*$`).Match(raw)
}

// setDBClientInCompose points openpanel's depends_on at client, keeping the line commented if it was
func setDBClientInCompose(client string) error {
	raw, err := os.ReadFile(ModulesDockerComposePath)
	if err != nil {
		return err
	}
	if !composeHasService(raw, client) {
		return fmt.Errorf("%s is not in %s yet, run opencli update first", dbClientNames[client], ModulesDockerComposePath)
	}
	if !dbClientDependsRe.Match(raw) {
		return fmt.Errorf("openpanel has no phpmyadmin or gavran in depends_on in %s", ModulesDockerComposePath)
	}
	out := dbClientDependsRe.ReplaceAll(raw, []byte("${1}${2}- "+client))
	info, err := os.Stat(ModulesDockerComposePath)
	if err != nil {
		return err
	}
	return os.WriteFile(ModulesDockerComposePath, out, info.Mode().Perm())
}

// dbClientSwapRun stops the old client and starts the new one, the first start of gavran pulls its image
var dbClientSwapRun = func(from, to string, start bool) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	out, _ := exec.CommandContext(ctx, "podman", "rm", "-f", from).CombinedOutput()
	if !start {
		return string(out), nil
	}
	cmd := exec.CommandContext(ctx, "podman-compose", "up", "-d", "--no-deps", to)
	cmd.Dir = "/root"
	up, err := cmd.CombinedOutput()
	return string(out) + string(up), err
}

// GavranEnvPath holds Gavran's secrets, the compose env_file, the panel reads the SSO secret from it too
var GavranEnvPath = "/etc/openpanel/mysql/gavran/gavran.env"

// ensureGavranEnv writes random secrets the first time, kept afterwards so sessions survive restarts
func ensureGavranEnv() error {
	if _, err := os.Stat(GavranEnvPath); err == nil {
		return nil
	}
	key := make([]byte, 32)
	sso := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	if _, err := rand.Read(sso); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(GavranEnvPath), 0o700); err != nil {
		return err
	}
	content := "# made by OpenAdmin, the panel signs users in with GAVRAN_SSO_SECRET\n" +
		"GAVRAN_SECRET_KEY=" + base64.StdEncoding.EncodeToString(key) + "\n" +
		"GAVRAN_SSO_SECRET=" + hex.EncodeToString(sso) + "\n"
	return os.WriteFile(GavranEnvPath, []byte(content), 0o600)
}

// switchDBClient makes client the one users get: compose depends_on, the running container and the sentinel watch move together
func switchDBClient(client string) error {
	from := currentDBClient()
	if from == client {
		return nil
	}
	if client == "gavran" {
		if err := ensureGavranEnv(); err != nil {
			return fmt.Errorf("writing %s: %w", GavranEnvPath, err)
		}
	}
	if err := setDBClientInCompose(client); err != nil {
		return err
	}
	// sentinel watches whichever runs, if it watched the old one
	if notificationServiceMonitored(from) {
		setNotificationServiceMonitored(from, false)
		setNotificationServiceMonitored(client, true)
	}
	start := hasModule(modulesEnabledList(ModulesConfigFilePath), "phpmyadmin")
	if out, err := dbClientSwapRun(from, client, start); err != nil {
		// put the compose file back so it says what actually runs
		_ = setDBClientInCompose(from)
		_, _ = dbClientSwapRun(client, from, start)
		return fmt.Errorf("starting %s failed: %s", dbClientNames[client], lastLine(out))
	}
	return nil
}

// notificationServiceMonitored says whether sentinel watches the service
func notificationServiceMonitored(name string) bool {
	for _, s := range strings.Split(config.Load(NotificationsConfigPath).Get("DEFAULT", "services", ""), ",") {
		if strings.TrimSpace(s) == name {
			return true
		}
	}
	return false
}

// ServeDBClient handles POST /settings/open-panel/db-client
func (o *OpenpanelSettings) ServeDBClient(w http.ResponseWriter, r *http.Request) {
	client := r.PostFormValue("db_client")
	switch {
	case !dbClients[client]:
		_ = auth.AddFlash(w, r, o.Sessions, "Invalid database client selected.", "error")
	default:
		// pulling gavran the first time can outlast the 30s write timeout
		longStream(w, 5*time.Minute)
		if err := switchDBClient(client); err != nil {
			_ = auth.AddFlash(w, r, o.Sessions, "Failed to switch the database client: "+err.Error(), "error")
		} else {
			_ = auth.AddFlash(w, r, o.Sessions, "Users now open their databases with "+dbClientNames[client]+".", "success")
		}
	}
	http.Redirect(w, r, "/settings/open-panel#databases", http.StatusSeeOther)
}
