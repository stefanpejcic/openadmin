package auth

import (
	"encoding/json"
	"os"
	"path/filepath"
	"time"

	"openadmin/internal/admindb"
)

// OldLoginsPath keeps the password stamps from the first start of the version that ties logins to them, so logins from before it stay
var OldLoginsPath = "/etc/openpanel/openadmin/old_logins.json"

type oldLoginStamps struct {
	Until  time.Time        `json:"until"`
	Logins map[int64]string `json:"logins"`
}

// set once at startup, only read after that
var oldLogins oldLoginStamps

// LoadOldLogins writes the file once and never again, or a restart after a password change would let the old logins back in
func LoadOldLogins(db *admindb.DB) error {
	oldLogins = oldLoginStamps{}
	raw, err := os.ReadFile(OldLoginsPath)
	if err == nil {
		return json.Unmarshal(raw, &oldLogins)
	}
	if !os.IsNotExist(err) {
		return err
	}
	users, err := db.AllUsers()
	if err != nil {
		return err
	}
	// a login lasts 31 days, by then every older one is gone
	o := oldLoginStamps{Until: time.Now().Add(31 * 24 * time.Hour), Logins: map[int64]string{}}
	for i := range users {
		o.Logins[users[i].ID] = loginStamp(&users[i])
	}
	if raw, err = json.Marshal(o); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(OldLoginsPath), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(OldLoginsPath, raw, 0o600); err != nil {
		return err
	}
	oldLogins = o
	return nil
}

// oldLoginOK is for a login without a stamp: the account must be the one it was at the update, with the same password
func oldLoginOK(u *admindb.User) bool {
	return time.Now().Before(oldLogins.Until) && oldLogins.Logins[u.ID] == loginStamp(u)
}
