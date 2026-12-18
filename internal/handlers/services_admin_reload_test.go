package handlers

import (
	"strings"
	"testing"
)

func TestRestartAdminHandsOverWhenItCan(t *testing.T) {
	orig := adminSelfReloadRun
	t.Cleanup(func() { adminSelfReloadRun = orig })
	called := 0
	adminSelfReloadRun = func() bool { called++; return true }
	ok, msg := realControlService("admin", "systemd", "restart")
	if !ok || called != 1 || !strings.Contains(msg, "without a restart") {
		t.Fatalf("ok=%v called=%d msg=%q", ok, called, msg)
	}
	ok, msg = realManageService("admin", "restart")
	if !ok || called != 2 || !strings.Contains(msg, "without a restart") {
		t.Fatalf("manage: ok=%v called=%d msg=%q", ok, called, msg)
	}
}

func TestAdminSelfReloadNeedsOwnPid(t *testing.T) {
	// the handover file names another pid (or is missing) in tests, so nothing is signalled
	if adminSelfReloadRun() {
		t.Fatal("handover file of this test process is not expected")
	}
}
