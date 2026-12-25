package handlers

import (
	"net"
	"path/filepath"
	"testing"
)

func TestSocketAnswers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.sock")
	if socketAnswers(path) {
		t.Fatal("no socket file, the service isn't running")
	}
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if !socketAnswers(path) {
		t.Fatal("a listening socket should count as running")
	}
	l.SetUnlinkOnClose(false)
	_ = l.Close()
	if socketAnswers(path) {
		t.Fatal("a socket file nobody listens on should count as stopped")
	}
}
