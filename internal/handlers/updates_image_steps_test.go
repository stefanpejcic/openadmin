package handlers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const imageUpdateLog = `Updating docker.io/library/phpmyadmin:latest...
phpmyadmin:latest
  root store: newer image available, will be pulled

1 pull(s), 1 container(s) to recreate, 0 php-fpm service(s) to move to openpanel/php-fpm.
2026-12-17 16:31:19 : === Update run started ===
2026-12-17 16:31:31 : recreating phpmyadmin for root
2026-12-17 16:31:35 : === Update run finished ===
PHP update finished.
Updating docker.io/library/phpmyadmin:latest...
2026-12-18 17:21:35 : === Update run started ===
2026-12-18 17:21:35 : FAILED to pull phpmyadmin:latest into the root store
2026-12-18 17:21:40 : === Update run finished ===
2026-12-18 17:21:40 : FAILED: 1 problem(s) during the update - see /var/log/x.log
Updating litespeedtech/openlitespeed:latest-lsphp85...
  not running, left alone: user: demo: openlitespeed

Nothing to do, every running container already uses the current image.
demo: openlitespeed is not running
Updating docker.io/roundcube/roundcubemail:latest...
  already current: root: roundcube

Nothing to do, every running container already uses the current image.
Updating openpanel/nginx:latest...
No stack uses openpanel/nginx:latest.
PHP update finished.
`

func TestImageSteps(t *testing.T) {
	want := [][3]string{
		{"phpmyadmin:latest", "Updated, 2026-12-17 16:31", "ok"},
		{"phpmyadmin:latest", "FAILED to pull phpmyadmin:latest into the root store", "warning"},
		{"litespeedtech/openlitespeed:latest-lsphp85", "Not running, left alone", "ok"},
		{"roundcube/roundcubemail:latest", "Already up to date", "ok"},
		{"openpanel/nginx:latest", "Not used on this server", "ok"},
	}
	got := updateSteps(imageUpdateLog)
	if len(got) != len(want) {
		t.Fatalf("got %d steps: %+v", len(got), got)
	}
	for i, w := range want {
		if g := got[i]; [3]string{g.Title, g.Result, g.State} != w || strings.Contains(g.Output, "PHP update finished") || g.Output == "" {
			t.Errorf("step %d = %+v, want %v", i, g, w)
		}
	}
}

// a later run without problems makes the log fine again
func TestImageUpdateState(t *testing.T) {
	dir, now := t.TempDir(), time.Now()
	failed := "2026-12-18 17:21:35 : === Update run started ===\n2026-12-18 17:21:40 : FAILED: 1 problem(s) during the update - see x\nPHP update finished.\n"
	fine := "2026-12-19 17:21:35 : === Update run started ===\n2026-12-19 17:21:40 : === Update run finished ===\nPHP update finished.\n"
	for content, want := range map[string]string{failed: "warning", failed + fine: "ok", fine: "ok"} {
		if err := os.WriteFile(filepath.Join(dir, "2.0.38-php.log"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := updateHistory([]updateLogEntry{{File: "2.0.38-php.log", LogDir: dir, Timestamp: now.Add(-time.Hour).Unix()}}, now)[0].State; got != want {
			t.Errorf("state = %s, want %s", got, want)
		}
	}
}
