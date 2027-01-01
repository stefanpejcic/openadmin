package handlers

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUpdateSteps(t *testing.T) {
	got := updateSteps(`
---- Updating OpenPanel container image ----
Trying to pull docker.io/openpanel/openpanel:2.1.3...

---- [✔] image openpanel/openpanel:2.1.3 downloaded successfully ----

---- Restarting OpenPanel service ----
Error: no container with name or ID "openpanel" found: no such container

---- Updating OpenCLI ----
Error: download failed

---- Checking for custom post-update scripts ----
---- [✘] Error: script exited with 1 ----
---- Update completed successfully! ----
done`)
	want := []updateStep{
		{"Updating OpenPanel container image", "Image openpanel/openpanel:2.1.3 downloaded successfully", "ok", "Trying to pull docker.io/openpanel/openpanel:2.1.3..."},
		{"Restarting OpenPanel service", "", "", `Error: no container with name or ID "openpanel" found: no such container`},
		{"Updating OpenCLI", "", "warning", "Error: download failed"},
		{"Checking for custom post-update scripts", "Error: script exited with 1", "error", ""},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d steps: %+v", len(got), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("step %d = %+v, want %+v", i, got[i], want[i])
		}
	}
	if s := updateSteps("plain text\nwithout steps"); len(s) != 0 {
		t.Errorf("a log without steps gave %+v", s)
	}
}

func TestUpdateLogPage(t *testing.T) {
	withScratchLogPaths(t)
	srv, client := newLogsTestServer(t, &Logs{})
	page := func(q string) string {
		resp, err := client.Get(srv.URL + "/settings/updates/log/" + q)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	if out := page(""); !strings.Contains(out, "No update has run on this server yet") || !strings.Contains(out, "</html>") {
		t.Fatal("without logs the page doesn't say so")
	}
	os.MkdirAll(UpdateLogsDir, 0755)
	os.WriteFile(filepath.Join(UpdateLogsDir, "2.1.2.log"), []byte("---- Updating <b>OpenCLI</b> ----\nold output\n"), 0644)
	if out := page("?log_name=2.1.2.log"); !strings.Contains(out, "Updating &lt;b&gt;OpenCLI") || !strings.Contains(out, "old output") {
		t.Fatal("the steps of the log are missing")
	}
	if out := page("?log_name=../../etc/passwd"); !strings.Contains(out, "old output") {
		t.Fatal("an unknown log should show the newest one")
	}
}
