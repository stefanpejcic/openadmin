package handlers

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
)

// startTestSFTP is a server that only knows user and secret, noSFTP turns the file part off
func startTestSFTP(t *testing.T, noSFTP bool) (host, port string) {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{PasswordCallback: func(c ssh.ConnMetadata, p []byte) (*ssh.Permissions, error) {
		if c.User() == "user" && string(p) == "secret" {
			return nil, nil
		}
		return nil, errors.New("no")
	}}
	cfg.AddHostKey(signer)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, chReqs, err := nc.Accept()
					if err != nil {
						return
					}
					go func() {
						for r := range chReqs {
							ok := !noSFTP && r.Type == "subsystem" && strings.HasSuffix(string(r.Payload), "sftp")
							_ = r.Reply(ok, nil)
							if !ok {
								_ = ch.Close()
								return
							}
							if srv, err := sftp.NewServer(ch); err == nil {
								_ = srv.Serve()
							}
							_ = ch.Close()
						}
					}()
				}
			}()
		}
	}()
	host, port, _ = net.SplitHostPort(l.Addr().String())
	return host, port
}

func TestSetupBackupOverSFTP(t *testing.T) {
	dir := t.TempDir()
	host, port := startTestSFTP(t, false)
	try := func(k, v string) (string, error) {
		env := map[string]string{"SSH_HOST_NAME": host, "SSH_PORT": port, "SSH_USER": "user", "SSH_PASSWORD": "secret", "SSH_REMOTE_PATH": filepath.Join(dir, "new", "folder")}
		env[k] = v
		return testBackupSSH(t.Context(), env)
	}
	if msg, err := try("", ""); err != nil || msg != setupBackupWrote {
		t.Fatalf("%q %v", msg, err)
	}
	if left, _ := os.ReadDir(filepath.Join(dir, "new", "folder")); len(left) != 0 {
		t.Fatalf("the test file stayed: %v", left)
	}
	file := filepath.Join(dir, "file")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	_, off := startTestSFTP(t, true)
	for _, c := range [][3]string{
		{"SSH_PASSWORD", "wrong", "the username or the password is not right"},
		{"SSH_REMOTE_PATH", filepath.Join(file, "x"), "the login is right, but"},
		{"SSH_PORT", "1", "no answer from"},
		{"SSH_PORT", off, "SFTP is turned off"},
	} {
		if msg, err := try(c[0], c[1]); err == nil || !strings.Contains(err.Error(), c[2]) {
			t.Errorf("%s=%s: %q %v", c[0], c[1], msg, err)
		}
	}
}
