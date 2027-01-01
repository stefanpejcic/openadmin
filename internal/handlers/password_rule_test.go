package handlers

import (
	"path/filepath"
	"testing"

	"openadmin/internal/admindb"
)

// the API takes new_password, a request that sent it as password used to set an empty one
func TestPasswordChangeNeedsAPassword(t *testing.T) {
	orig := admindb.Path
	admindb.Path = filepath.Join(t.TempDir(), "users.db")
	t.Cleanup(func() { admindb.Path = orig })
	db, err := admindb.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err := db.CreateUser("root1", "old", "admin"); err != nil {
		t.Fatal(err)
	}
	u, _ := db.UserByUsername("root1")
	a := &Administrators{DB: db}
	for _, bad := range []string{"", "short", "with a space", "0123456789012345678901234567890"} {
		if a.updatePasswordForUser(nil, "root1", bad, u) {
			t.Errorf("%q was taken", bad)
		}
	}
	if now, _ := db.UserByUsername("root1"); now.PasswordHash != "old" {
		t.Fatal("the password changed")
	}
	if !a.updatePasswordForUser(nil, "root1", "G00d-passw0rd", u) {
		t.Fatal("a good password was refused")
	}
}
