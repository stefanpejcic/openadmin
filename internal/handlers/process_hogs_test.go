package handlers

import (
	"html"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"openadmin/internal/webtemplates"
)

func TestFindProcessHogs(t *testing.T) {
	dir := t.TempDir()
	users := filepath.Join(dir, "users")
	os.MkdirAll(filepath.Join(users, "bob"), 0755)
	os.MkdirAll(filepath.Join(users, "ana"), 0755)
	subuid := filepath.Join(dir, "subuid")
	os.WriteFile(subuid, []byte("ubuntu:100000:65536\nbob:165536:65536\n"), 0644)

	procs := []processInfo{
		{PID: 1, Name: "mariadbd", Owner: "170000", CPUPercent: 95, cpuSeconds: 300},
		{PID: 2, Name: "php-fpm", Owner: "ana", MemoryPercent: 25},
		{PID: 3, Name: "caddy", Owner: "root", CPUPercent: 120, cpuSeconds: 300},
		{PID: 4, Name: "node", Owner: "120000", CPUPercent: 99, cpuSeconds: 300},
		{PID: 5, Name: "sshd", Owner: "root", CPUPercent: 5},
		{PID: 6, Name: "check-detached.", Owner: "root", CPUPercent: 98, cpuSeconds: 2},
	}
	got := findProcessHogs(procs, users, subuid)
	if len(got) != 4 {
		t.Fatalf("expected 4 hogs, got %+v", got)
	}
	want := map[int]string{1: "bob", 2: "ana", 3: "", 4: ""}
	for _, h := range got {
		if h.PanelUser != want[h.PID] {
			t.Fatalf("PID %d PanelUser = %q, want %q", h.PID, h.PanelUser, want[h.PID])
		}
	}
}

func TestHogsShareOneMessage(t *testing.T) {
	hog := func(pid int, name, user string) processHog {
		return processHog{processInfo: processInfo{PID: pid, Name: name, CPUPercent: 97, MemoryPercent: 4.4}, PanelUser: user}
	}
	render := func(hogs ...processHog) string {
		w := httptest.NewRecorder()
		webtemplates.Render(w, "system_processes.html", mergeChrome(map[string]interface{}{"Hogs": groupHogs(hogs), "SortBy": "cpu"}, httptest.NewRequest("GET", "/server/processes", nil), "Process manager"))
		text := regexp.MustCompile(`<[^>]*>`).ReplaceAllString(w.Body.String(), "")
		return html.UnescapeString(strings.Join(strings.Fields(text), " "))
	}
	out := render(hog(1, "crowdsec", ""), hog(5, "php-fpm", "amy"), hog(2, "clamd", ""), hog(6, "mysqld", "amy"), hog(7, "node", "bob"))
	for _, want := range []string{
		"2 system processes are using a lot of resources: crowdsec (PID 1) at 97% CPU and 4.4% RAM, clamd (PID 2) at 97% CPU and 4.4% RAM. Click a PID to trace",
		"2 processes of OpenPanel user amy are using a lot of resources: php-fpm (PID 5) at 97% CPU and 4.4% RAM, mysqld (PID 6)",
		"node (PID 7) is using 97% CPU and 4.4% RAM. It runs in the container of OpenPanel user bob, check their container limits",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	if one := render(hog(1, "clamd", "")); !strings.Contains(one, "clamd (PID 1) is using 97% CPU and 4.4% RAM. It's a system process, trace it") {
		t.Error("a single process keeps its own sentence")
	}
}
