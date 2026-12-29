package handlers

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"openadmin/internal/admindb"
	"openadmin/internal/auth"
)

func withPrefDB(t *testing.T) (admin *admindb.User) {
	t.Helper()
	db := newAPITestDB(t)
	orig := UIPrefDB
	UIPrefDB = db
	t.Cleanup(func() { UIPrefDB = orig })
	return &admindb.User{ID: 7, Username: "admin", Role: "admin"}
}

func as(u *admindb.User) *http.Request {
	return auth.WithCurrentUser(httptest.NewRequest("GET", "/", nil), u)
}

func TestShowIntroOnce(t *testing.T) {
	admin := withPrefDB(t)
	other := &admindb.User{ID: 8, Role: "admin"}
	if !showIntro(as(admin), "waf", true, false) || !showIntro(as(admin), "waf", true, false) {
		t.Fatal("it stays until it's closed or used")
	}
	if showIntro(as(admin), "waf", false, false) {
		t.Fatal("an unknown state shows nothing")
	}
	if showIntro(as(admin), "waf", false, true) || showIntro(as(admin), "waf", true, false) {
		t.Fatal("seen in use, it must not come back when it's turned off again")
	}
	if !showIntro(as(other), "waf", true, false) || !showIntro(as(admin), "csf", true, false) {
		t.Fatal("other admins and other pages keep theirs")
	}
	if showIntro(as(&admindb.User{ID: 9, Role: "reseller"}), "csf", true, false) || showIntro(httptest.NewRequest("GET", "/", nil), "csf", true, false) {
		t.Fatal("resellers and visitors never see it")
	}
}

func TestHandleUIPref(t *testing.T) {
	admin := withPrefDB(t)
	post := func(body string) int {
		rec := httptest.NewRecorder()
		HandleUIPref(rec, auth.WithCurrentUser(httptest.NewRequest("POST", "/ui/pref", strings.NewReader(body)), admin))
		return rec.Code
	}
	if code := post(`{"key":"disk_style","value":"hdd"}`); code != http.StatusNoContent || uiPref(as(admin), "disk_style") != "hdd" {
		t.Fatalf("not saved: %d %q", code, uiPref(as(admin), "disk_style"))
	}
	if code := post(`{"key":"disk_style","value":""}`); code != http.StatusNoContent || uiPref(as(admin), "disk_style") != "" {
		t.Fatalf("not put back: %d", code)
	}
	for _, bad := range []string{`{"key":"dashboard_layout","value":"1"}`, `{"key":"io_style","value":"\"><script>"}`, `nope`} {
		if code := post(bad); code != http.StatusBadRequest {
			t.Errorf("%s got %d", bad, code)
		}
	}
	if code := post(`{"key":"intro_csf","value":"1"}`); code != http.StatusNoContent || showIntro(as(admin), "csf", true, false) {
		t.Fatalf("closing didn't stick: %d", code)
	}
}

// every page with a section renders it, hides the rest and has the button the section presses
func TestIntroPages(t *testing.T) {
	admin := withPrefDB(t)
	rec := httptest.NewRecorder()
	(&Firewall{}).ServeFirewallSettings(rec, as(admin))
	if body := rec.Body.String(); firewallCommandAvailableRun("csf") == false && (!strings.Contains(body, `data-pref="intro_csf:"`) || !strings.Contains(body, `data-intro-off id="csf-not-installed"`)) {
		t.Fatalf("no section on the firewall page: %s", truncate(body))
	}
	src, err := os.ReadFile("../webtemplates/_intros.html")
	if err != nil {
		t.Fatal(err)
	}
	for key := range uiPrefValues {
		if strings.HasPrefix(key, "intro_") && !strings.Contains(string(src), `data-pref="`+key+`:"`) {
			t.Errorf("%s has no section", key)
		}
	}
	if n := strings.Count(string(src), `data-pref="intro_`); n != 12 {
		t.Errorf("%d sections, their keys have to be in uiPrefValues", n)
	}
}

func TestFTPStatusWithoutAccounts(t *testing.T) {
	withScratchFTPPaths(t)
	if got := checkFTPServerStatus(); got != "not_installed" {
		t.Fatalf("got %q", got)
	}
	ftpPsRun = func() (string, error) { return "openadmin_ftp\n", nil }
	if got := checkFTPServerStatus(); got != "running" {
		t.Fatalf("just installed, no accounts yet, got %q", got)
	}
}

func TestServeFTPInstall(t *testing.T) {
	withScratchFTPPaths(t)
	origRun, origPID, origLog := ftpInstallRun, FTPInstallPIDFile, FTPInstallLogPath
	t.Cleanup(func() { ftpInstallRun, FTPInstallPIDFile, FTPInstallLogPath = origRun, origPID, origLog })
	dir := t.TempDir()
	FTPInstallPIDFile, FTPInstallLogPath = filepath.Join(dir, "pid"), filepath.Join(dir, "log")
	started := 0
	ftpInstallRun = func() error { started++; return nil }
	install := func() int {
		rec := httptest.NewRecorder()
		(&FTP{}).ServeInstall(rec, httptest.NewRequest("POST", "/services/ftp/install", nil))
		return rec.Code
	}
	if code := install(); code != 200 || started != 1 {
		t.Fatalf("got %d, started %d", code, started)
	}
	os.WriteFile(FTPInstallPIDFile, []byte("1"), 0o644)
	os.WriteFile(FTPInstallLogPath, []byte("Pulling image"), 0o644)
	if code := install(); code != http.StatusConflict || started != 1 {
		t.Fatalf("second install while one runs: %d, started %d", code, started)
	}
	rec := httptest.NewRecorder()
	(&FTP{}).ServeInstallStatus(rec, httptest.NewRequest("GET", "/services/ftp/install/status", nil))
	if !strings.Contains(rec.Body.String(), `"status":"running"`) || !strings.Contains(rec.Body.String(), "Pulling image") {
		t.Fatalf("got %s", rec.Body.String())
	}
	os.Remove(FTPInstallPIDFile)
	ftpPsRun = func() (string, error) { return "openadmin_ftp\n", nil }
	if code := install(); code != http.StatusConflict || started != 1 {
		t.Fatalf("already installed: %d, started %d", code, started)
	}
}

func TestDiskFolders(t *testing.T) {
	origPath, origList, origRun := DiskFoldersPath, diskFolderList, diskFolderSizeRun
	t.Cleanup(func() { DiskFoldersPath, diskFolderList, diskFolderSizeRun = origPath, origList, origRun })
	DiskFoldersPath = filepath.Join(t.TempDir(), "sub", "folders.json")
	diskFolderList = []string{"/usr", "/etc", "/proc", "/missing"}
	calls := 0
	diskFolderSizeRun = func(_ context.Context, path string) (int64, error) {
		calls++
		if path == "/usr" {
			return 100, nil
		}
		return 300, nil
	}
	get := func() (d struct {
		Folders    []diskFolder
		MeasuredAt string `json:"measured_at"`
		Measuring  bool
	}) {
		rec := httptest.NewRecorder()
		(&Dashboard{}).ServeDiskFolders(rec, httptest.NewRequest("GET", "/", nil))
		if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	if d := get(); d.Folders == nil || d.MeasuredAt != "" {
		t.Fatalf("nothing is measured yet, got %+v", d)
	}
	for i := 0; i < 200 && diskFoldersRunning.Load(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	d := get()
	if len(d.Folders) != 2 || d.Folders[0].Path != "/etc" || d.Folders[1].Bytes != 100 || d.MeasuredAt == "" || d.Measuring || calls != 2 {
		t.Fatalf("want the biggest first, no /proc and no second scan, got %+v after %d calls", d, calls)
	}
	diskFolderSizeRun = func(context.Context, string) (int64, error) { return 0, errors.New("boom") }
	measureDiskFolders()
	if d := readDiskFolders(); len(d.Folders) != 0 {
		t.Fatalf("got %+v", d)
	}
}

func TestSwapSquares(t *testing.T) {
	st := swapStatus{RAMTotalMB: 16000, AvailRAMMB: 1000, TotalMB: 4096, UsedMB: 164, UsedPercent: 4}
	if st.RAMUsedPercent() != 93 || st.SwapText() != "0.2 of 4 GB" {
		t.Fatalf("got %d %q", st.RAMUsedPercent(), st.SwapText())
	}
	if r := st.RAMSquares(); r[92] != "bad" || r[93] != "" {
		t.Fatalf("got %v", r)
	}
	if s := st.SwapSquares(); s[3] != "on" || s[4] != "" {
		t.Fatalf("got %v", s)
	}
	if (swapStatus{}).RAMUsedPercent() != 0 {
		t.Fatal("no RAM info must not divide by zero")
	}
}

func TestErrorPageHasNoJokeLinks(t *testing.T) {
	srv := httptest.NewServer(loggedIn(NotFoundHandler(http.NewServeMux())))
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/domans")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var b strings.Builder
	if err := resp.Write(&b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `<a href="/dashboard" class=`) || strings.Contains(b.String(), "http.cat") {
		t.Fatal("the error page leads back to the dashboard and has no joke links")
	}
}
