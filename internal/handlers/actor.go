// Who did something in OpenAdmin, passed on to opencli so the notification about it says who and from where.

package handlers

import (
	"net/http"
	"os"
	"os/exec"
	"strings"

	"openadmin/internal/auth"
)

// actorEnv is read by opencli when it writes a notification, "via|name|ip"
const actorEnv = "OPENCLI_ACTOR"

// requestActor is via, name and ip of a request, empty without a signed in account
func requestActor(r *http.Request) string {
	if r == nil {
		return ""
	}
	via, name := "openadmin", ""
	if u := auth.CurrentUser(r); u != nil {
		name = u.Username
	}
	if api := APIUsernameFromContext(r); api != "" {
		via, name = "api", api
		// the billing modules say who they are in the user agent
		if strings.Contains(strings.ToLower(r.UserAgent()), "whmcs") {
			via = "whmcs"
		}
	}
	if name == "" {
		return ""
	}
	return via + "|" + name + "|" + clientIP(r)
}

// by puts who asked for it in front of an opencli command, openCLICommand turns it into an environment variable
func by(r *http.Request, args ...string) []string {
	if a := requestActor(r); a != "" {
		return append([]string{actorEnv + "=" + a}, args...)
	}
	return args
}

// openCLICommand is exec.Command for a command that by may have put an account in front of
func openCLICommand(args ...string) *exec.Cmd {
	if len(args) > 1 && strings.HasPrefix(args[0], actorEnv+"=") {
		cmd := exec.Command(args[1], args[2:]...)
		cmd.Env = append(os.Environ(), args[0])
		return cmd
	}
	return exec.Command(args[0], args[1:]...)
}

// afterActor puts the command in front of args, but behind the account that by added
func afterActor(args []string, command ...string) []string {
	if len(args) > 0 && strings.HasPrefix(args[0], actorEnv+"=") {
		return append(append([]string{args[0]}, command...), args[1:]...)
	}
	return append(command, args...)
}
