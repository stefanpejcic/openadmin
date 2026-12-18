package handlers

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakePodman records podman calls, answer decides output and error per call
func fakePodman(t *testing.T, answer func(args []string) (string, error)) *[]string {
	t.Helper()
	var calls []string
	orig, origDelay := webserverPodmanRun, webserverTestRetryDelay
	webserverPodmanRun = func(_ string, _ time.Duration, args ...string) (string, error) {
		calls = append(calls, strings.Join(args, " "))
		return answer(args)
	}
	webserverTestRetryDelay = 0
	t.Cleanup(func() { webserverPodmanRun, webserverTestRetryDelay = orig, origDelay })
	return &calls
}

// exitErr is a real *exec.ExitError, what a failed podman exec returns
func exitErr(t *testing.T) error {
	err := exec.Command("false").Run()
	if err == nil {
		t.Fatal("false succeeded")
	}
	return err
}

func TestWebserverApplyReloadsAfterTest(t *testing.T) {
	for ws, want := range map[string]string{
		"nginx":     "exec nginx nginx -t|kill --signal HUP nginx",
		"openresty": "exec openresty nginx -t|kill --signal HUP openresty",
		"apache":    "exec apache apachectl configtest|kill --signal USR1 apache",
	} {
		calls := fakePodman(t, func(args []string) (string, error) {
			if args[0] == "inspect" {
				return "true", nil
			}
			return "", nil
		})
		action, err := webserverApply("ctx", ws)
		if err != nil || action != "reloaded" {
			t.Fatalf("%s: got %q %v", ws, action, err)
		}
		if got := strings.Join((*calls)[1:], "|"); got != want {
			t.Fatalf("%s: calls %s", ws, got)
		}
	}
}

func TestWebserverApplyRejectedConfigIsNotLoaded(t *testing.T) {
	ee := exitErr(t)
	calls := fakePodman(t, func(args []string) (string, error) {
		switch args[0] {
		case "inspect":
			return "true", nil
		case "exec":
			return "nginx: [emerg] unexpected end of file", ee
		}
		t.Fatalf("unexpected podman %v", args)
		return "", nil
	})
	_, err := webserverApply("ctx", "nginx")
	var rejected *webserverConfigError
	if !errors.As(err, &rejected) || !strings.Contains(rejected.Out, "unexpected end of file") {
		t.Fatalf("got %v", err)
	}
	// retried for aardvark-dns, never signalled or restarted
	if len(*calls) != 6 {
		t.Fatalf("calls %v", *calls)
	}
}

func TestWebserverApplyRestartsStoppedOrUnknown(t *testing.T) {
	for _, c := range []struct{ ws, running string }{{"nginx", "false"}, {"caddy", "true"}} {
		calls := fakePodman(t, func(args []string) (string, error) {
			if args[0] == "inspect" {
				return c.running, nil
			}
			return "", nil
		})
		action, err := webserverApply("ctx", c.ws)
		if err != nil || action != "restarted" || (*calls)[len(*calls)-1] != "restart -t 10 "+c.ws {
			t.Fatalf("%v: %q %v %v", c, action, err, *calls)
		}
	}
}

func TestWebserverApplyLiteSpeedGraceful(t *testing.T) {
	calls := fakePodman(t, func(args []string) (string, error) {
		if args[0] == "inspect" {
			return "true", nil
		}
		return "", nil
	})
	action, err := webserverApply("ctx", "openlitespeed")
	if err != nil || action != "reloaded" || (*calls)[1] != "exec openlitespeed /usr/local/lsws/bin/lswsctrl restart" || len(*calls) != 2 {
		t.Fatalf("%q %v %v", action, err, *calls)
	}
}

func TestSaveWebserverFileRevertsRejected(t *testing.T) {
	orig := webserverApplyRun
	t.Cleanup(func() { webserverApplyRun = orig })
	dir := t.TempDir()
	path := filepath.Join(dir, "example.com.conf")
	os.WriteFile(path, []byte("old"), 0644)

	webserverApplyRun = func(_, _ string) (string, error) { return "", &webserverConfigError{Out: "bad"} }
	if _, saved, err := saveWebserverFile(path, "new", "ctx", "nginx"); saved || err == nil {
		t.Fatalf("saved=%v err=%v", saved, err)
	}
	if b, _ := os.ReadFile(path); string(b) != "old" {
		t.Fatalf("not reverted: %q", b)
	}

	// a file that wasn't there before is removed again
	fresh := filepath.Join(dir, "new.conf")
	saveWebserverFile(fresh, "new", "ctx", "nginx")
	if fileExists(fresh) {
		t.Fatal("rejected new file kept")
	}

	webserverApplyRun = func(_, _ string) (string, error) { return "reloaded", nil }
	if action, saved, err := saveWebserverFile(path, "new", "ctx", "nginx"); !saved || err != nil || action != "reloaded" {
		t.Fatalf("%q %v %v", action, saved, err)
	}
	if b, _ := os.ReadFile(path); string(b) != "new" {
		t.Fatalf("got %q", b)
	}
}
