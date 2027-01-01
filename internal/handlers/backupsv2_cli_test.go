package handlers

import (
	"context"
	"errors"
	"testing"
)

func TestBackupsCLIErrorFindsTheReason(t *testing.T) {
	failed := errors.New("exit status 1")
	for _, c := range []struct{ stdout, stderr, want string }{
		{`{"error":"the destination is not set"}`, "", "the destination is not set"},
		{"", `{"error":"not in this backup"}`, "not in this backup"},
		{"", "Error: account bob does not exist\n", "account bob does not exist"},
		{"", "", "The backup command failed, see the history of the account."},
	} {
		err := backupsCLIError(context.Background(), []byte(c.stdout), []byte(c.stderr), failed)
		var shown backupsError
		if !errors.As(err, &shown) || string(shown) != c.want {
			t.Errorf("%q %q: got %v", c.stdout, c.stderr, err)
		}
	}
}
