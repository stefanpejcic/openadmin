// Applies a saved webserver config (main conf or a domain's vhost) the way
// opencli's ReloadWebserver does: test the config inside the running
// container, then reload it gracefully, so open connections and the other
// sites keep working. A config that fails the test is not loaded, the
// caller puts the previous file back.
package handlers

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"openadmin/internal/podman"
)

// webserverConfigError is a config the webserver rejected, Out is what its test printed
type webserverConfigError struct{ Out string }

func (e *webserverConfigError) Error() string {
	return "configuration test failed: " + e.Out
}

// swapped in tests so nothing runs real podman
var webserverApplyRun = webserverApply

// webserverPodmanRun runs one podman command for the context with a deadline, combined output
var webserverPodmanRun = func(userContext string, timeout time.Duration, args ...string) (string, error) {
	argv := podman.Argv(userContext, args...)
	env, err := podman.Env(userContext, nil)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// aardvark-dns briefly fails lookups of other containers, an nginx -t that can't resolve php-fpm is retried
var webserverTestRetryDelay = time.Second

// webserverApply loads the saved config, returns "reloaded" or "restarted", or a *webserverConfigError when the test fails
func webserverApply(userContext, ws string) (string, error) {
	restart := func() (string, error) {
		if _, err := webserverPodmanRun(userContext, 90*time.Second, "restart", "-t", "10", ws); err != nil {
			return "", err
		}
		return "restarted", nil
	}

	running, _ := webserverPodmanRun(userContext, 30*time.Second, "inspect", "-f", "{{.State.Running}}", ws)
	if running != "true" {
		// nothing to test against, a start shows the error in its logs as before
		return restart()
	}

	var check []string
	var signal string
	switch {
	case ws == "nginx" || ws == "openresty":
		check, signal = []string{"nginx", "-t"}, "HUP"
	case ws == "apache":
		// USR1 is apache's graceful restart, running requests finish on the old config
		check, signal = []string{"apachectl", "configtest"}, "USR1"
	case strings.HasSuffix(ws, "litespeed"):
		// lswsctrl restart is graceful in LiteSpeed, it has no config test to run first
		if _, err := webserverPodmanRun(userContext, 90*time.Second, "exec", ws, "/usr/local/lsws/bin/lswsctrl", "restart"); err == nil {
			return "reloaded", nil
		}
		return restart()
	default:
		return restart()
	}

	var out string
	var err error
	for tries := 0; tries < 5; tries++ {
		if tries > 0 {
			time.Sleep(webserverTestRetryDelay)
		}
		out, err = webserverPodmanRun(userContext, 60*time.Second, append([]string{"exec", ws}, check...)...)
		if err == nil {
			break
		}
		if _, isExit := err.(*exec.ExitError); !isExit {
			// podman itself failed, not the config
			return restart()
		}
	}
	if err != nil {
		return "", &webserverConfigError{Out: out}
	}
	if _, err := webserverPodmanRun(userContext, 30*time.Second, "kill", "--signal", signal, ws); err != nil {
		return restart()
	}
	return "reloaded", nil
}

// saveWebserverFile writes content to path and applies it, saved says whether the new file stayed on disk; a config the webserver rejects is reverted to the previous file
func saveWebserverFile(path, content, userContext, ws string) (action string, saved bool, err error) {
	old, readErr := os.ReadFile(path)
	existed := readErr == nil
	// in place: the main conf is a single-file bind mount, a new inode would never reach the container
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		return "", false, err
	}
	action, err = webserverApplyRun(userContext, ws)
	var rejected *webserverConfigError
	if !errors.As(err, &rejected) {
		return action, true, err
	}
	if !existed {
		os.Remove(path)
		return "", false, err
	}
	if werr := os.WriteFile(path, old, 0644); werr != nil {
		return "", true, fmt.Errorf("%v, and the previous file could not be put back: %v", err, werr)
	}
	return "", false, err
}
