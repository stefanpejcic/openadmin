package auth

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/gob"
	"encoding/hex"
	"net/http"
	"time"
	"unicode/utf8"

	"github.com/gorilla/sessions"

	"openadmin/internal/admindb"
)

const SessionCookieName = "OPENADMIN"

func init() {
	// gob needs every concrete type stored in session Values registered, Flash included
	gob.Register(Flash{})
	gob.Register(int64(0))
}

// Manager is the cookie session store, HttpOnly and SameSite=Lax
type Manager struct {
	store *sessions.CookieStore
}

// NewManager derives the signing key from the on-disk secret, useTLS sets the cookie's Secure flag
func NewManager(secret string, useTLS bool) *Manager {
	store := sessions.NewCookieStore(deriveKey(secret, "session"))
	store.Options = &sessions.Options{
		Path:     "/",
		MaxAge:   int((31 * 24 * time.Hour).Seconds()), // 31-day session lifetime
		HttpOnly: true,
		Secure:   useTLS,
		SameSite: http.SameSiteLaxMode,
	}
	return &Manager{store: store}
}

// ShortLogin is how long a login lasts without "Keep me signed in", closing the browser ends it sooner
const ShortLogin = 12 * time.Hour

func (m *Manager) Get(r *http.Request) (*sessions.Session, error) {
	sess, err := m.store.Get(r, SessionCookieName)
	if sess != nil && sess.Values["until"] != nil && sess.Options.MaxAge > 0 {
		sess.Options.MaxAge = 0 // every later save would turn it into a 31-day cookie
	}
	return sess, err
}

type contextKey int

const (
	userContextKey contextKey = iota
	flashContextKey
)

// WithUserLoader puts the logged-in user from the session on the request context
func WithUserLoader(mgr *Manager, db *admindb.DB) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if sess, err := mgr.Get(r); err == nil {
				if uid, ok := sessionInt64(sess.Values["user_id"]); ok {
					// a suspended account's open sessions stop working too
					if u, err := db.UserByID(uid); err == nil && u.IsActive && SameLogin(sess, u) {
						if adopted, _ := sess.Values["adopted"].(bool); adopted {
							// a login from before the update gets a cookie of its own that a logout can end
							delete(sess.Values, "adopted")
							_ = sess.Save(r, w)
						}
						r = r.WithContext(context.WithValue(r.Context(), userContextKey, u))
					} else if err == nil {
						// a later save would give a refused cookie a new date
						for _, k := range []string{"user_id", "login", "sid", "old", "until"} {
							delete(sess.Values, k)
						}
					}
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

// sessionInt64 takes int64 or float64 since gob can hand back a plain int as float64 after a restart
func sessionInt64(v interface{}) (int64, bool) {
	switch n := v.(type) {
	case int64:
		return n, true
	case int:
		return int64(n), true
	case float64:
		return int64(n), true
	default:
		return 0, false
	}
}

// CurrentUser is the logged-in user, nil for anonymous requests
func CurrentUser(r *http.Request) *admindb.User {
	u, _ := r.Context().Value(userContextKey).(*admindb.User)
	return u
}

// WithCurrentUser sets the user like WithUserLoader does, so a JWT API handler can reuse a page handler that calls CurrentUser
func WithCurrentUser(r *http.Request, u *admindb.User) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), userContextKey, u))
}

func IsAuthenticated(r *http.Request) bool {
	return CurrentUser(r) != nil
}

// LoginUser saves the user id and login IP, Get's error is ignored on purpose since a stale or tampered cookie still gives a fresh session that Save overwrites
func LoginUser(w http.ResponseWriter, r *http.Request, mgr *Manager, u *admindb.User, clientIP string) error {
	return LoginUserFor(w, r, mgr, u, clientIP, true)
}

// LoginUserFor is LoginUser with the choice from the login page, keep is the full 31 days
func LoginUserFor(w http.ResponseWriter, r *http.Request, mgr *Manager, u *admindb.User, clientIP string, keep bool) error {
	sess, _ := mgr.Get(r)
	if keep {
		delete(sess.Values, "until")
		sess.Options.MaxAge = mgr.store.Options.MaxAge
	} else {
		sess.Values["until"] = time.Now().Add(ShortLogin).Unix()
		sess.Options.MaxAge = 0
	}
	sess.Values["user_id"] = u.ID
	sess.Values["login"] = loginStamp(u)
	sess.Values["sid"] = newSessionID()
	delete(sess.Values, "old")
	sess.Values["user_ip"] = clientIP
	return sess.Save(r, w)
}

// loginStamp ties a session to the account's password: sqlite gives the id of a deleted account to the next one, and a new password has to end old sessions
func loginStamp(u *admindb.User) string {
	sum := sha256.Sum256([]byte("openadmin session " + u.PasswordHash))
	return hex.EncodeToString(sum[:12])
}

// SameLogin tells if the session was made for this account with its current password and hasn't run out
func SameLogin(sess *sessions.Session, u *admindb.User) bool {
	if until, short := sessionInt64(sess.Values["until"]); short && time.Now().Unix() >= until {
		return false
	}
	v, stamped := sess.Values["login"]
	if !stamped && oldLoginOK(u) {
		sess.Values["login"] = loginStamp(u)
		sess.Values["sid"] = newSessionID()
		sess.Values["old"], sess.Values["adopted"] = true, true
		return true
	}
	stamp, _ := v.(string)
	id, _ := sess.Values["sid"].(string)
	if id == "" || isLoggedOut(id) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(stamp), []byte(loginStamp(u))) == 1
}

// KeepLogin keeps the session of someone who just changed their own password, the next Save writes it
func KeepLogin(r *http.Request, mgr *Manager, u *admindb.User) {
	if sess, err := mgr.Get(r); err == nil {
		sess.Values["login"] = loginStamp(u)
	}
}

// LogoutUser clears the session and expires the cookie, EndLogin makes copies of it useless too.
func LogoutUser(w http.ResponseWriter, r *http.Request, mgr *Manager) error {
	sess, err := mgr.Get(r)
	if err != nil {
		return err
	}
	for k := range sess.Values {
		delete(sess.Values, k)
	}
	sess.Options.MaxAge = -1
	return sess.Save(r, w)
}

// SessionUserIP is the IP the session was created from, for ValidateSessionIP
func SessionUserIP(mgr *Manager, r *http.Request) (string, bool) {
	sess, err := mgr.Get(r)
	if err != nil {
		return "", false
	}
	ip, ok := sess.Values["user_ip"].(string)
	return ip, ok
}

// Flash is a single flash message: (category, message).
type Flash struct {
	Category string
	Message  string
}

// maxFlashLen keeps a flash well under the 4096 byte cookie, a whole stderr made Save fail and the flash got lost silently
const maxFlashLen = 1000

// WithFlashCapture makes AddFlash collect into dst instead of the session, API requests have no session to show them
func WithFlashCapture(r *http.Request, dst *[]Flash) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), flashCaptureKey{}, dst))
}

type flashCaptureKey struct{}

// AddFlash queues a flash message under category
func AddFlash(w http.ResponseWriter, r *http.Request, mgr *Manager, message, category string) error {
	if dst, ok := r.Context().Value(flashCaptureKey{}).(*[]Flash); ok {
		*dst = append(*dst, Flash{Category: category, Message: message})
		return nil
	}
	sess, err := mgr.Get(r)
	if err != nil {
		return err
	}
	if len(message) > maxFlashLen {
		cut := maxFlashLen
		for cut > 0 && !utf8.RuneStart(message[cut]) {
			cut--
		}
		message = message[:cut] + "…"
	}
	sess.AddFlash(Flash{Category: category, Message: message})
	return sess.Save(r, w)
}

// PopFlashes reads and clears pending flashes, call once per request that renders a template
func PopFlashes(w http.ResponseWriter, r *http.Request, mgr *Manager) []Flash {
	sess, err := mgr.Get(r)
	if err != nil {
		return nil
	}
	raw := sess.Flashes()
	if len(raw) > 0 {
		_ = sess.Save(r, w)
	}
	flashes := make([]Flash, 0, len(raw))
	for _, v := range raw {
		if f, ok := v.(Flash); ok {
			flashes = append(flashes, f)
		}
	}
	return flashes
}

// FlashesInCookie decodes the flashes stored in a session cookie, used to read what an in-process request flashed
func (m *Manager) FlashesInCookie(c *http.Cookie) []Flash {
	fake, _ := http.NewRequest(http.MethodGet, "/", nil)
	fake.AddCookie(c)
	sess, err := m.store.New(fake, SessionCookieName)
	if err != nil {
		return nil
	}
	var out []Flash
	for _, v := range sess.Flashes() {
		if f, ok := v.(Flash); ok {
			out = append(out, f)
		}
	}
	return out
}
