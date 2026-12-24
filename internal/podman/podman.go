// Package podman builds podman commands for a context, a user's rootless podman or root's own.
package podman

import (
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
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
	cmd := exec.Command("podman-compose", args...)
	if IsLocal(context) {
		cmd.Env = os.Environ()
		return cmd, nil
	}
	// a compose file can name any file to read (env_file, build, extends), so it runs as the account's user and without our env
	u, err := user.Lookup(context)
	if err != nil {
		return nil, err
	}
	uid, err1 := strconv.ParseUint(u.Uid, 10, 32)
	gid, err2 := strconv.ParseUint(u.Gid, 10, 32)
	if err1 != nil || err2 != nil || uid == 0 {
		return nil, fmt.Errorf("%s is not an account", context)
	}
	shareBackupEnv(u.HomeDir, int(gid))
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	cmd.Env = []string{"HOME=" + u.HomeDir, "XDG_RUNTIME_DIR=/run/user/" + u.Uid, "CONTAINER_HOST=unix:///run/user/" + u.Uid + "/podman/podman.sock"}
	for _, k := range []string{"PATH", "LANG", "LC_ALL", "TZ"} {
		if v, ok := os.LookupEnv(k); ok {
			cmd.Env = append(cmd.Env, k+"="+v)
		}
	}
	return cmd, nil
}

// shareBackupEnv lets the account's own group read its backup.env, the file stays root's
// a symlink is the admin's shared backup config and is left alone, so is anything the account could have put there
func shareBackupEnv(home string, gid int) {
	f, err := os.OpenFile(filepath.Join(home, "backup.env"), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return
	}
	if o := st.Sys().(*syscall.Stat_t); o.Uid != 0 || o.Nlink != 1 || (int(o.Gid) == gid && st.Mode().Perm() == 0o640) {
		return
	}
	if f.Chown(0, gid) == nil {
		_ = f.Chmod(0o640)
	}
}
