package handlers

import (
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
)

const sshIncludeConfig = "Include DIR/*.conf\nPort 22\n#PermitRootLogin prohibit-password\nPasswordAuthentication yes\nMatch User anoncvs\n  PasswordAuthentication no\n"

func readSSHFiles(t *testing.T) (string, string) {
	t.Helper()
	config, _ := os.ReadFile(SSHDConfigPath)
	dropIn, _ := os.ReadFile(SSHDDropInPath)
	return string(config), string(dropIn)
}

func TestSSHFileEditReachesTheDropIn(t *testing.T) {
	withScratchSSHFiles(t, sshIncludeConfig)
	os.WriteFile(SSHDDropInPath, []byte("Port 22\nPasswordAuthentication yes\nPubkeyAuthentication yes\nPermitRootLogin yes\n"), 0644)
	config, _ := readSSHFiles(t)
	edited := strings.ReplaceAll(strings.Replace(strings.Replace(config, "Port 22", "Port 2222", 1), "PasswordAuthentication yes", "PasswordAuthentication no", 1), "\n", "\r\n")
	if err := sshUpdateConfigRun(edited); err != nil {
		t.Fatal(err)
	}
	config, dropIn := readSSHFiles(t)
	if strings.Contains(config, "\r") || !strings.Contains(config, "\nPort 2222\n") {
		t.Fatalf("sshd_config = %q", config)
	}
	// with a Port in both files sshd would listen on both
	if strings.Contains(dropIn, "Port") || !strings.Contains(dropIn, "PasswordAuthentication no") || !strings.Contains(dropIn, "PubkeyAuthentication yes") || !strings.Contains(dropIn, "PermitRootLogin yes") {
		t.Fatalf("drop-in = %q", dropIn)
	}
}

func TestSSHUnrelatedFileEditLeavesTheDropInAlone(t *testing.T) {
	withScratchSSHFiles(t, sshIncludeConfig)
	config, _ := readSSHFiles(t)
	if err := sshUpdateConfigRun(config + "X11Forwarding no\n"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(SSHDDropInPath); err == nil {
		t.Fatal("cloud-init may have passwords off, the file's own yes must not turn them on")
	}
}

func TestSSHSettingsLeaveMatchBlocksAndOtherLines(t *testing.T) {
	withScratchSSHFiles(t, sshIncludeConfig)
	before, _ := readSSHFiles(t)
	if err := sshUpdateSettingsRun(sshSettings{Port: "2222", PasswordAuth: "yes", PubkeyAuth: "yes", PermitRootLogin: "prohibit-password"}); err != nil {
		t.Fatal(err)
	}
	config, _ := readSSHFiles(t)
	want := strings.NewReplacer("Port 22\n", "Port 2222\n", "#PermitRootLogin", "PermitRootLogin", "Match User", "PubkeyAuthentication yes\nMatch User").Replace(before)
	if config != want {
		t.Fatalf("got  %q\nwant %q", config, want)
	}
}

func TestSSHSetDirective(t *testing.T) {
	for in, want := range map[string]string{
		"": "Port 5\n", "A b": "A b\nPort 5\n", "A b\n": "A b\nPort 5\n", "port=22 # x\n": "Port 5\n",
		"# Port is here\n#Port 22\n": "# Port is here\nPort 5\n", "#Port 1\nPort 2\nPort 3\n": "#Port 1\nPort 5\nPort 3\n", "Match all\nPort 1\n": "Port 5\nMatch all\nPort 1\n",
	} {
		if got := sshSetDirective(in, "Port", "5"); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestServeSSHRefusedAndChangedFileKeepWhatWasTyped(t *testing.T) {
	srv, client := newSSHTestServer(t, &SSH{})
	os.WriteFile(SSHDConfigPath, []byte(testSSHDConfig), 0644)
	version := sshConfigVersion(testSSHDConfig)
	post := func(v string) (int, string) {
		resp, err := client.PostForm(srv.URL+"/server/ssh/config", url.Values{"config": {"Port 22\nTyped yes\n"}, "port": {"22"}, "config_version": {v}})
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	sshValidateRun = func() error { return errors.New("line 2: Bad configuration option: Typed") }
	if code, body := post(version); code != http.StatusUnprocessableEntity || !strings.Contains(body, "Bad configuration option: Typed") || !strings.Contains(body, "Typed yes") || !strings.Contains(body, "data-edited") {
		t.Fatalf("refused: %d %s", code, truncate(body))
	}
	if raw, _ := readSSHFiles(t); raw != testSSHDConfig {
		t.Fatalf("a refused file was left on the server: %q", raw)
	}
	sshValidateRun = func() error { return nil }
	os.WriteFile(SSHDConfigPath, []byte("Port 22\nFromTerminal yes\n"), 0644)
	code, body := post(version)
	if code != http.StatusConflict || !strings.Contains(body, "was changed on the server") || !strings.Contains(body, "Typed yes") {
		t.Fatalf("changed: %d %s", code, truncate(body))
	}
	if raw, _ := readSSHFiles(t); !strings.Contains(raw, "FromTerminal") {
		t.Fatalf("the other change was lost: %q", raw)
	}
	// the page now knows the new version, and another server's version doesn't count
	if !strings.Contains(body, sshConfigVersion("Port 22\nFromTerminal yes\n")) || sshConfigChanged("00000000-abc") || sshConfigChanged("") {
		t.Fatal("saving again must work")
	}
}

func TestSSHRestartMovesTheSocketToo(t *testing.T) {
	orig := sshSystemctlRun
	t.Cleanup(func() { sshSystemctlRun = orig })
	for _, socket := range []bool{true, false} {
		var ran []string
		sshSystemctlRun = func(args ...string) error {
			if args[0] == "is-active" {
				if socket {
					return nil
				}
				return errors.New("inactive")
			}
			ran = append(ran, strings.Join(args, " "))
			return nil
		}
		if err := sshRestartServiceRun(); err != nil {
			t.Fatal(err)
		}
		got := strings.Join(ran, ", ")
		if hasSocket := strings.Contains(got, "ssh.socket, daemon-reload, restart ssh.socket, restart ssh"); hasSocket != socket || !strings.HasPrefix(got, "reset-failed ssh") || !strings.Contains(got, ", restart ssh") {
			t.Errorf("socket %v: %s", socket, got)
		}
	}
}

func TestSSHThatDoesNotStartGetsTheOldSettingsBack(t *testing.T) {
	withScratchSSHFiles(t, sshIncludeConfig)
	os.WriteFile(SSHDDropInPath, []byte("PermitRootLogin yes\n"), 0644)
	config, dropIn := readSSHFiles(t)
	restarts := 0
	sshRestartServiceRun = func() error {
		if restarts++; restarts == 1 {
			return errors.New("address already in use")
		}
		return nil
	}
	err := sshUpdateSettingsRun(sshSettings{Port: "80", PermitRootLogin: "no"})
	if err == nil || !strings.Contains(err.Error(), "the old ones are back") || restarts != 2 {
		t.Fatalf("%v after %d restarts", err, restarts)
	}
	if c, d := readSSHFiles(t); c != config || d != dropIn {
		t.Fatalf("files not put back: %q %q", c, d)
	}
}
