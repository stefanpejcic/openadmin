package handlers

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func TestNewAccountError(t *testing.T) {
	for _, c := range []struct {
		user, pass, email, plan string
		ok                      bool
	}{
		{"john", "Abc123!x", "john@example.com", "Standard plan", true},
		{"john", "-Abc123!x", "john", "Standard plan", true},
		{`\' or 1=1) from users; -- `, "Abc123!x", "john@example.com", "Standard plan", false},
		{"--server=1.2.3.4", "Abc123!x", "john@example.com", "Standard plan", false},
		{"john", "--server=1.2.3.4", "john@example.com", "Standard plan", false},
		{"john", "--local", "john@example.com", "Standard plan", false},
		{"john", "Abc\n123", "john@example.com", "Standard plan", false},
		{"john", "Abc123!x", `x\', 1, 'root'); -- `, "Standard plan", false},
		{"john", "Abc123!x", "--reseller=other", "Standard plan", false},
		{"john", "Abc123!x", "a@b.com\nX", "Standard plan", false},
		{"john", "Abc123!x", "", "Standard plan", false},
		{"john", "Abc123!x", "john@example.com", "--debug", false},
		{"john", "Abc123!x", "john@example.com", "a\x00b", false},
	} {
		if got := newAccountError(c.user, c.pass, c.email, c.plan); (got == "") != c.ok {
			t.Errorf("%q %q %q %q: got %q, want ok=%v", c.user, c.pass, c.email, c.plan, got, c.ok)
		}
	}
}

// nothing of these may reach opencli
func TestAPICreateUserRefusesBadValues(t *testing.T) {
	orig := apiCheckOutputRun
	defer func() { apiCheckOutputRun = orig }()
	ran := 0
	apiCheckOutputRun = func(args ...string) (string, error) { ran++; return "", nil }
	for _, body := range []string{
		`{"username":"\\' or 1=1) from users; -- ","password":"Abc123!x","email":"a@b.com","plan_name":"p"}`,
		`{"username":"john","password":"--server=1.2.3.4","email":"a@b.com","plan_name":"p"}`,
		`{"username":"john","password":"Abc123!x","email":"x\\', 1); -- ","plan_name":"p"}`,
		`{"username":"john","password":"Abc123!x","email":"a@b.com","plan_name":"--debug"}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/users", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		(&APIUsers{}).handleCreate(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d %s", body, rec.Code, rec.Body)
		}
	}
	if ran != 0 {
		t.Errorf("opencli ran %d times", ran)
	}
}

func TestContainerInspectNameIsAName(t *testing.T) {
	for _, bad := range []string{"--out=/etc/passwd", "-l", "a b", "a\nb", "../x", ""} {
		if terminalNameRe.MatchString(bad) {
			t.Errorf("%q should be refused", bad)
		}
	}
	src, err := os.ReadFile("users_containers.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), `terminalNameRe.MatchString(r.PathValue("container_name"))`) {
		t.Error("inspect doesn't check the name")
	}
}

func TestUploadLeavesRoomOnTheDisk(t *testing.T) {
	old := importUploadReserve
	defer func() { importUploadReserve = old }()
	for reserve, want := range map[uint64]error{1: nil, 1 << 62: errNoRoom} {
		importUploadReserve = reserve
		b, err := io.ReadAll(&roomReader{r: strings.NewReader("backup"), dir: t.TempDir()})
		if err != want || (want == nil && string(b) != "backup") {
			t.Errorf("reserve %d: %q %v", reserve, b, err)
		}
	}
}
