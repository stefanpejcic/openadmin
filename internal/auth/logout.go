package auth

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/gorilla/sessions"

	"openadmin/internal/admindb"
)

// LoggedOutPath has the ids of sessions that were logged out, the cookie alone would stay valid until it expires
var LoggedOutPath = "/etc/openpanel/openadmin/logged_out.json"

// a cookie is refused after 30 days on its own
const loggedOutFor = 32 * 24 * time.Hour

var loggedOut = struct {
	sync.RWMutex
	until map[string]int64
}{until: map[string]int64{}}

// LoadLoggedOut reads the list at startup, a restart must not bring old sessions back
func LoadLoggedOut() error {
	loggedOut.Lock()
	defer loggedOut.Unlock()
	loggedOut.until = map[string]int64{}
	raw, err := os.ReadFile(LoggedOutPath)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, &loggedOut.until)
}

func newSessionID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func isLoggedOut(id string) bool {
	loggedOut.RLock()
	defer loggedOut.RUnlock()
	_, out := loggedOut.until[id]
	return out
}

func logOutID(id string) error {
	loggedOut.Lock()
	defer loggedOut.Unlock()
	now := time.Now()
	for k, until := range loggedOut.until {
		if until < now.Unix() {
			delete(loggedOut.until, k)
		}
	}
	loggedOut.until[id] = now.Add(loggedOutFor).Unix()
	return writeJSON(LoggedOutPath, loggedOut.until)
}

// EndLogin makes the session's cookie useless, also a copy of it somewhere else
func EndLogin(sess *sessions.Session, u *admindb.User) {
	if u == nil {
		return
	}
	if id, _ := sess.Values["sid"].(string); id != "" {
		if err := logOutID(id); err != nil {
			log.Printf("the logout of %s is lost at the next restart: %v", u.Username, err)
		}
	}
	if old, _ := sess.Values["old"].(bool); old {
		if err := dropOldLogin(u.ID); err != nil {
			log.Printf("the logout of %s is lost at the next restart: %v", u.Username, err)
		}
	}
}

func writeJSON(path string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(path+".tmp", raw, 0o600); err != nil {
		return err
	}
	return os.Rename(path+".tmp", path)
}
