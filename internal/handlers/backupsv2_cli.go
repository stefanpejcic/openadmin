// The only place that runs the opencli backups-* commands, tests put a fake in its place.

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// BackupsCLI runs "opencli <args>", settings go in over stdin and never as an argument
type BackupsCLI interface {
	Output(ctx context.Context, actor string, stdin []byte, args ...string) ([]byte, error)
	Stream(ctx context.Context, actor string, w io.Writer, args ...string) error
	// Start leaves the command running after the answer, commands given together run one after another
	Start(actor string, commands ...[]string) error
}

type opencliBackups struct{}

// withActor puts the account in front the way openCLICommand and startDetached take it
func withActor(actor string, args ...string) []string {
	if actor == "" {
		return args
	}
	return append([]string{actorEnv + "=" + actor}, args...)
}

func (opencliBackups) command(ctx context.Context, actor string, args []string) *exec.Cmd {
	plain := openCLICommand(withActor(actor, append([]string{"opencli"}, args...)...)...)
	cmd := exec.CommandContext(ctx, plain.Args[0], plain.Args[1:]...)
	cmd.Env = plain.Env
	// opencli removes its container on SIGTERM
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 20 * time.Second
	return cmd
}

func (c opencliBackups) Output(ctx context.Context, actor string, stdin []byte, args ...string) ([]byte, error) {
	cmd := c.command(ctx, actor, args)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	return out.Bytes(), backupsCLIError(ctx, out.Bytes(), errOut.Bytes(), err)
}

func (c opencliBackups) Stream(ctx context.Context, actor string, w io.Writer, args ...string) error {
	cmd := c.command(ctx, actor, args)
	var errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = w, &errOut
	return backupsCLIError(ctx, nil, errOut.Bytes(), cmd.Run())
}

func (opencliBackups) Start(actor string, commands ...[]string) error {
	if len(commands) == 1 {
		_, err := startDetached("openpanel-backups", "", withActor(actor, append([]string{"opencli"}, commands[0]...)...))
		return err
	}
	// every command is one line of arguments, a lone -- ends it, so nothing is ever parsed by the shell
	args := []string{"bash", "-c", `c=(); for a; do if [ "$a" = -- ]; then opencli "${c[@]}"; c=(); else c+=("$a"); fi; done`, "_"}
	for _, c := range commands {
		args = append(append(args, c...), "--")
	}
	_, err := startDetached("openpanel-backups", "", withActor(actor, args...))
	return err
}

// backupsError has a message that may be shown on the page
type backupsError string

func (e backupsError) Error() string { return string(e) }

// backupsCLIError finds opencli's own reason, it prints {"error":"..."}
func backupsCLIError(ctx context.Context, stdout, stderr []byte, err error) error {
	for _, raw := range [][]byte{stdout, stderr} {
		var e struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(bytes.TrimSpace(raw), &e) == nil && e.Error != "" {
			return backupsError(e.Error)
		}
	}
	switch {
	case err == nil:
		return nil
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return backupsError("This took too long and was stopped, try again.")
	case errors.Is(err, exec.ErrNotFound):
		return backupsError("opencli is not installed on this server.")
	}
	if line := cleanBulkMessage(strings.TrimPrefix(strings.TrimSpace(string(stderr)), "Error: ")); line != "" {
		return backupsError(line)
	}
	return backupsError("The backup command failed, see the history of the account.")
}
