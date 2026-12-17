package handlers

import (
	"os"
	"testing"
)

const composeWithPhpMyAdmin = "services:\n  openpanel:\n    depends_on:\n      - phpmyadmin\n  phpmyadmin:\n    container_name: phpmyadmin\n"

func TestSyncPhpMyAdminStartsStopped(t *testing.T) {
	calls := withGavran(t, "phpmyadmin", composeWithPhpMyAdmin)
	gavranRunning = "false\n"
	t.Cleanup(func() { gavranRunning = "" })
	syncPhpMyAdmin()
	if len(*calls) != 1 || (*calls)[0] != "podman start phpmyadmin" {
		t.Fatalf("calls %v", *calls)
	}
}

func TestSyncPhpMyAdminLeavesRunning(t *testing.T) {
	calls := withGavran(t, "phpmyadmin", composeWithPhpMyAdmin)
	gavranRunning = "true\n"
	t.Cleanup(func() { gavranRunning = "" })
	syncPhpMyAdmin()
	if len(*calls) != 0 {
		t.Fatalf("calls %v", *calls)
	}
}

func TestSyncPhpMyAdminStops(t *testing.T) {
	calls := withGavran(t, "mysql", composeWithPhpMyAdmin)
	gavranRunning = "true\n"
	t.Cleanup(func() { gavranRunning = "" })
	syncPhpMyAdmin()
	if len(*calls) != 1 || (*calls)[0] != "podman stop phpmyadmin" {
		t.Fatalf("calls %v", *calls)
	}
}

func TestSyncPhpMyAdminCommentsDependsOn(t *testing.T) {
	withGavran(t, "phpmyadmin", composeWithPhpMyAdmin)
	gavranRunning = "true\n"
	t.Cleanup(func() { gavranRunning = "" })
	syncPhpMyAdmin()
	b, _ := os.ReadFile(ModulesDockerComposePath)
	if raw := string(b); raw != "services:\n  openpanel:\n    depends_on:\n      # - phpmyadmin\n  phpmyadmin:\n    container_name: phpmyadmin\n" {
		t.Fatalf("%q", b)
	}
}
