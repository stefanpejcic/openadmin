package handlers

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakeGraceful(t *testing.T, answer func(cmd string) (string, error)) *[]string {
	t.Helper()
	var calls []string
	orig := gracefulRestartCmd
	gracefulRestartCmd = func(name string, args ...string) (string, error) {
		c := name + " " + strings.Join(args, " ")
		calls = append(calls, c)
		return answer(c)
	}
	t.Cleanup(func() { gracefulRestartCmd = orig })
	return &calls
}

func TestGracefulCaddyReloads(t *testing.T) {
	calls := fakeGraceful(t, func(c string) (string, error) {
		if strings.Contains(c, "inspect") {
			return "true", nil
		}
		return "", nil
	})
	ok, msg, handled := gracefulRestart("caddy")
	if !ok || !handled || !strings.Contains(msg, "reloaded") {
		t.Fatalf("%v %v %q", ok, handled, msg)
	}
	if got := (*calls)[len(*calls)-1]; got != "podman exec caddy caddy reload --config /etc/caddy/Caddyfile" {
		t.Fatalf("calls %v", *calls)
	}
}

func TestGracefulCaddyInvalidConfigKeepsRunning(t *testing.T) {
	calls := fakeGraceful(t, func(c string) (string, error) {
		switch {
		case strings.Contains(c, "inspect"):
			return "true", nil
		case strings.Contains(c, "validate"):
			return "Error: adapting config: unknown directive", errors.New("exit 1")
		}
		t.Fatalf("unexpected %s", c)
		return "", nil
	})
	ok, msg, handled := gracefulRestart("caddy")
	// handled: no recreate into a broken config
	if ok || !handled || !strings.Contains(msg, "unknown directive") || len(*calls) != 2 {
		t.Fatalf("%v %v %q %v", ok, handled, msg, *calls)
	}
}

func TestGracefulStoppedFallsBack(t *testing.T) {
	fakeGraceful(t, func(c string) (string, error) { return "false", nil })
	for _, s := range []string{"caddy", "openpanel_dns"} {
		if _, _, handled := gracefulRestart(s); handled {
			t.Fatalf("%s handled while stopped", s)
		}
	}
}

func TestGracefulDNSFallsBackWhenRndcFails(t *testing.T) {
	fakeGraceful(t, func(c string) (string, error) {
		if strings.Contains(c, "inspect") {
			return "true", nil
		}
		return "rndc: connect failed", errors.New("exit 1")
	})
	if _, _, handled := gracefulRestart("openpanel_dns"); handled {
		t.Fatal("a failed rndc should recreate")
	}
}

func TestGracefulOpenpanelNeedsRestartForPort(t *testing.T) {
	orig := OpenpanelRestartFlagPath
	OpenpanelRestartFlagPath = filepath.Join(t.TempDir(), "flag")
	t.Cleanup(func() { OpenpanelRestartFlagPath = orig })
	os.WriteFile(OpenpanelRestartFlagPath, []byte("Restart needed for OpenPanel service."), 0o644)
	if _, _, handled := gracefulRestart("openpanel"); handled {
		t.Fatal("a pending port or startup script change needs the recreate")
	}
}

func TestGracefulOthersNotHandled(t *testing.T) {
	calls := fakeGraceful(t, func(c string) (string, error) { return "", nil })
	for _, s := range []string{"openpanel_mysql", "clamav", "openadmin_mailserver", "cron", "csf"} {
		if _, _, handled := gracefulRestart(s); handled {
			t.Fatalf("%s handled", s)
		}
	}
	if len(*calls) != 0 {
		t.Fatalf("calls %v", *calls)
	}
}
