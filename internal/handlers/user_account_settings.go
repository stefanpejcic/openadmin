// This file implements the inline-edit account settings on the Users >
// <username> Overview tab: Locale, Web server, Database type, Varnish
// caching, and 2FA (disable only). Webserver/database-type switching
// mirrors the native Go logic OpenPanel's own app uses (internal/modules/
// docker/switch.go) -- stop old container, drop its data volume, start the
// new one, persist the choice to the user's .env -- rather than an opencli
// wrapper, since OpenPanel itself has no opencli command for either.
// Varnish and 2FA-disable DO have opencli commands (user-varnish,
// user-2fa) and just shell out to those.
package handlers

import (
	"database/sql"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"openadmin/internal/auth"
	"openadmin/internal/paneldb"
	"openadmin/internal/podman"
)

// userWebserverOptions is what the user's own compose file defines as webservers, with the current one kept in so the select still shows it
func userWebserverOptions(context string) []string {
	options := availableWebservers("/home/" + context + "/docker-compose.yml")
	if current := getUserEnvValue(context, "WEB_SERVER"); current != "" && !containsWebserver(options, current) {
		options = append([]string{current}, options...)
	}
	return options
}

func userEnvPath(context string) string {
	return "/home/" + context + "/.env"
}

// getUserEnvValue is one KEY="value" from the user's .env, "" if missing
func getUserEnvValue(context, key string) string {
	return quickStartParseEnv(userEnvPath(context))[key]
}

// setUserEnvValue replaces an existing key only, WEB_SERVER and MYSQL_TYPE are always set at account creation
func setUserEnvValue(context, key, value string) error {
	path := userEnvPath(context)
	raw, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	lines := splitFileLinesPreserving(string(raw))
	for i, line := range lines {
		if strings.HasPrefix(line, key+"=") {
			lines[i] = key + `="` + value + "\"\n"
		}
	}
	return os.WriteFile(path, []byte(strings.Join(lines, "")), 0644)
}

// userDomainCount is how many domains username has, ownership already checked
func userDomainCount(mysqlDB *sql.DB, username string) (int, error) {
	var count int
	err := mysqlDB.QueryRow(`
		SELECT COUNT(*) FROM domains d
		JOIN users u ON d.user_id = u.id
		WHERE u.username = ?
	`, username).Scan(&count)
	return count, err
}

// checks the container is running not just exists, a stopped one shouldn't block a database switch, swapped in tests
var containerIsRunningRun = func(context, containerName string) bool {
	cmd, err := podman.Command(context, "inspect", "--format", "{{.State.Running}}", containerName)
	if err != nil {
		return false
	}
	out, runErr := cmd.Output()
	return runErr == nil && strings.TrimSpace(string(out)) == "true"
}

// callers ignore errors, a volume that's gone or never existed is fine like OpenPanel's deleteDockerVolume, swapped in tests
var deletePodmanVolumeRun = func(context, volumeName string) error {
	cmd, err := podman.Command(context, "volume", "rm", "-f", volumeName)
	if err != nil {
		return err
	}
	return cmd.Run()
}

// locale, webserver, database_type, varnish or twofa, form post and redirect like the CPU/RAM editors since a switch can wait on a compose pull
func (u *Users) ServeUserAccountSetting(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	field := r.PathValue("field")
	currentUser := auth.CurrentUser(r)

	if !paneldb.CheckIfOwnerForUser(u.MySQL, username, currentUser.Username, currentUser.Role) {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	r.ParseForm()
	value := r.PostFormValue("value")

	context, err := queryContextByUsername(u.MySQL, username)
	if err != nil || context == "" {
		auth.AddFlash(w, r, u.Sessions, "Error: User "+username+" not found", "error")
		http.Redirect(w, r, "/users/"+username+"#overview", http.StatusSeeOther)
		return
	}

	var message string
	switch field {
	case "locale":
		message, err = u.setUserLocale(context, value)
	case "webserver":
		message, err = u.setUserWebserver(username, context, value)
	case "database_type":
		message, err = u.setUserDatabaseType(context, value)
	case "varnish":
		message, err = u.setUserVarnish(username, value)
	case "twofa":
		message, err = u.disableUserTwoFA(username)
	case "passkeys":
		message, err = u.deleteUserPasskeys(username)
	default:
		auth.AddFlash(w, r, u.Sessions, "Error: Unknown field: "+field, "error")
		http.Redirect(w, r, "/users/"+username+"#overview", http.StatusSeeOther)
		return
	}

	if err != nil {
		auth.AddFlash(w, r, u.Sessions, "Error: "+err.Error(), "error")
		http.Redirect(w, r, "/users/"+username+"#overview", http.StatusSeeOther)
		return
	}

	logUserAction(username, clientIP(r), "Administrator "+currentUser.Username+" "+message)
	auth.AddFlash(w, r, u.Sessions, strings.ToUpper(message[:1])+message[1:], "success")
	http.Redirect(w, r, "/users/"+username+"#overview", http.StatusSeeOther)
}

// 2-letter locale codes with a translation dir here, same set userLocale accepts so the choice reads back right
func installedLocaleCodes() []string {
	entries, err := os.ReadDir(TranslationsDir)
	if err != nil {
		return []string{"en"}
	}
	codes := []string{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := strings.ToLower(e.Name())
		if len(name) == 2 {
			codes = append(codes, name)
		}
	}
	if len(codes) == 0 {
		return []string{"en"}
	}
	return codes
}

func (u *Users) setUserLocale(context, locale string) (string, error) {
	locale = strings.ToLower(strings.TrimSpace(locale))
	valid := false
	for _, c := range installedLocaleCodes() {
		if c == locale {
			valid = true
			break
		}
	}
	if !valid {
		return "", fmt.Errorf("unknown or not-installed locale: %s", locale)
	}
	path := "/home/" + context + "/locale"
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(locale), 0644); err != nil {
		return "", err
	}
	return "changed locale to " + locale + " for user in context " + context, nil
}

func (u *Users) setUserWebserver(username, context, newWebserver string) (string, error) {
	if !containsWebserver(availableWebservers("/home/"+context+"/docker-compose.yml"), newWebserver) {
		return "", fmt.Errorf("invalid webserver: %s", newWebserver)
	}

	current := getUserEnvValue(context, "WEB_SERVER")
	if current == newWebserver {
		return "", fmt.Errorf("%s is already the active webserver", newWebserver)
	}

	count, err := userDomainCount(u.MySQL, username)
	if err != nil {
		return "", fmt.Errorf("failed to check existing domains: %w", err)
	}
	if count > 0 {
		return "", fmt.Errorf("existing domains (%d) must first be removed in order to change webserver", count)
	}

	if current != "" {
		if res := startOrStopContainer(context, current, "deactivate", false); !res.Success {
			return "", fmt.Errorf("failed to stop %s: %s", current, res.Message)
		}
	}
	_ = deletePodmanVolumeRun(context, context+"_webserver_data")

	if res := startOrStopContainer(context, newWebserver, "activate", true); !res.Success {
		return "", fmt.Errorf("failed to start %s: %s", newWebserver, res.Message)
	}
	if err := setUserEnvValue(context, "WEB_SERVER", newWebserver); err != nil {
		return "", fmt.Errorf("webserver started, but failed to persist the change to .env: %w", err)
	}

	return fmt.Sprintf("changed webserver from %s to %s for user %s", current, newWebserver, username), nil
}

func (u *Users) setUserDatabaseType(context, newType string) (string, error) {
	if newType != "mysql" && newType != "mariadb" {
		return "", fmt.Errorf("invalid database type: %s", newType)
	}

	current := getUserEnvValue(context, "MYSQL_TYPE")
	if current == newType {
		return "", fmt.Errorf("%s is already the active database type", newType)
	}
	if current != "" && containerIsRunningRun(context, current) {
		return "", fmt.Errorf("existing %s container must first be stopped (delete its databases first) in order to change database type", current)
	}

	_ = deletePodmanVolumeRun(context, context+"_mysql_data")
	_ = startOrStopContainer(context, "phpmyadmin", "deactivate", false)

	if res := startOrStopContainer(context, newType, "activate", true); !res.Success {
		return "", fmt.Errorf("failed to start %s: %s", newType, res.Message)
	}
	if err := setUserEnvValue(context, "MYSQL_TYPE", newType); err != nil {
		return "", fmt.Errorf("%s started, but failed to persist the change to .env: %w", newType, err)
	}

	return fmt.Sprintf("changed database type from %s to %s", current, newType), nil
}

func (u *Users) setUserVarnish(username, value string) (string, error) {
	action := strings.ToLower(strings.TrimSpace(value))
	if action != "enable" && action != "disable" {
		return "", fmt.Errorf("value must be 'enable' or 'disable'")
	}
	ok, out := runOpenCLI("Error occurred running opencli user-varnish command", "opencli", "user-varnish", username, action)
	if !ok {
		return "", fmt.Errorf("%s", opencliResultMessage(ok, out))
	}
	return action + "d Varnish caching for user " + username, nil
}

func (u *Users) deleteUserPasskeys(username string) (string, error) {
	n, err := paneldb.DeleteUserPasskeys(u.MySQL, username)
	if err != nil {
		return "", fmt.Errorf("could not delete passkeys for user %s", username)
	}
	return fmt.Sprintf("deleted %d passkey(s) for user %s", n, username), nil
}

func (u *Users) disableUserTwoFA(username string) (string, error) {
	ok, out := runOpenCLI("Error occurred running opencli user-2fa command", "opencli", "user-2fa", username, "disable")
	if !ok {
		return "", fmt.Errorf("%s", opencliResultMessage(ok, out))
	}
	return "disabled 2FA for user " + username, nil
}
