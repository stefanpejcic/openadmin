// Package podman builds argv/env for podman commands against a "context"
// (a value from the users table's `server` column -- either a username for
// that user's rootless podman instance, or one of localContexts for root's
// own local stack).
package podman

import (
	"os"
	"os/exec"
	"os/user"
)

var localContexts = map[string]bool{"": true, "default": true, "root": true}

// IsLocal is true for root's own stack, "" counts as local
func IsLocal(context string) bool { return localContexts[context] }

// Socket is the CONTAINER_HOST URL for a user's rootless podman
func Socket(username string) (string, error) {
	u, err := user.Lookup(username)
	if err != nil {
		return "", err
	}
	return "unix:///run/user/" + u.Uid + "/podman/podman.sock", nil
}

// Env is our env plus CONTAINER_HOST for a user context, extra goes last so it wins
func Env(context string, extra map[string]string) ([]string, error) {
	env := os.Environ()
	if !IsLocal(context) {
		sock, err := Socket(context)
		if err != nil {
			return nil, err
		}
		env = append(env, "CONTAINER_HOST="+sock)
	}
	for k, v := range extra {
		env = append(env, k+"="+v)
	}
	return env, nil
}

// Argv builds "podman" for a local context, "podman --remote" otherwise.
func Argv(context string, args ...string) []string {
	prefix := []string{"podman"}
	if !IsLocal(context) {
		prefix = []string{"podman", "--remote"}
	}
	return append(prefix, args...)
}

// Command is a podman exec.Cmd for context with env set, the caller sets Dir and output
func Command(context string, args ...string) (*exec.Cmd, error) {
	argv := Argv(context, args...)
	env, err := Env(context, nil)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = env
	return cmd, nil
}

// no --remote since podman-compose puts podman args after the subcommand where it's invalid, CONTAINER_HOST is enough
func ComposeCommand(context string, args ...string) (*exec.Cmd, error) {
	env, err := Env(context, nil)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("podman-compose", args...)
	cmd.Env = env
	return cmd, nil
}
