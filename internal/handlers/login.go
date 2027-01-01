// Package handlers holds the admin panel's HTTP handlers.
package handlers

import (
	"encoding/base64"
	"encoding/gob"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/gorilla/csrf"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"

	"openadmin/internal/admindb"
	"openadmin/internal/auth"
	"openadmin/internal/panelinfo"
	"openadmin/internal/server"
	"openadmin/internal/webtemplates"
)

func init() {
	gob.Register(webauthn.SessionData{})
}

// Login log paths.
var (
	LoginLogPath       = "/var/log/openpanel/admin/login.log"
	FailedLoginLogPath = "/var/log/openpanel/admin/failed_login.log"
	ErrorLogPath       = "/var/log/openpanel/admin/error.log"
)

// Login holds the login, logout, 2FA and passkey handlers
type Login struct {
	DB       *admindb.DB
	Sessions *auth.Manager
	Limiter  *auth.PerIPLimiter
	// the login page asks for a passkey challenge on every load, that must not eat the login attempts
	PasskeyBegin *auth.PerIPLimiter

	// set once at startup, every template needs these
	PublicIP         string
	ServerHostname   string
	ForceDomainValue string
	LicenseType      string

	// from admin.ini [PANEL] login_blocklimit, violations from one IP before CSF blocks it for a while
	BlockLimit int

	mu             sync.Mutex
	failedAttempts map[string]int // in-memory, cleared on restart
}

func NewLogin(db *admindb.DB, sessions *auth.Manager, limiter *auth.PerIPLimiter, blockLimit int) *Login {
	return &Login{
		DB:             db,
		Sessions:       sessions,
		Limiter:        limiter,
		PasskeyBegin:   auth.NewPerIPLimiter(60, 30),
		BlockLimit:     blockLimit,
		failedAttempts: map[string]int{},
	}
}

type loginPageData struct {
	ForceDomainValue string
	ServerHostname   string
	PublicIP         string
	LicenseType      string
	CSRFToken        string
	Next             string
	Flashes          []auth.Flash
	OpenpanelURL     string
	// filled in from the last login on this browser
	LastUser string
	Keep     bool
	OtherURL string
}

// lastLoginCookie has the name and the "Keep me signed in" choice of the last login on this browser
const lastLoginCookie = "OPENADMIN_LAST"

func saveLastLogin(w http.ResponseWriter, r *http.Request, username string, keep bool) {
	v := url.Values{"user": {username}}
	if keep {
		v.Set("keep", "1")
	}
	http.SetCookie(w, &http.Cookie{Name: lastLoginCookie, Value: v.Encode(), Path: "/login", MaxAge: 365 * 24 * 3600, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode})
}

func lastLogin(r *http.Request) (username string, keep bool) {
	c, err := r.Cookie(lastLoginCookie)
	if err != nil {
		return "", false
	}
	v, err := url.ParseQuery(c.Value)
	if err != nil {
		return "", false
	}
	return v.Get("user"), v.Get("keep") == "1"
}

func (l *Login) renderLoginPage(w http.ResponseWriter, r *http.Request, status int) {
	data := loginPageData{
		ForceDomainValue: l.ForceDomainValue,
		ServerHostname:   l.ServerHostname,
		PublicIP:         l.PublicIP,
		LicenseType:      licenseType(),
		CSRFToken:        csrf.Token(r),
		Next:             r.URL.Query().Get("next"),
		Flashes:          auth.PopFlashes(w, r, l.Sessions),
		OpenpanelURL:     panelinfo.URL(l.PublicIP),
	}
	data.LastUser, data.Keep = lastLogin(r)
	if r.Method == http.MethodPost {
		data.Keep = r.FormValue("keep") == "1"
	}
	other := url.Values{"other": {"1"}}
	if data.Next != "" {
		other.Set("next", data.Next)
	}
	data.OtherURL = "/login?" + other.Encode()
	// "Not you?" forgets the name
	if r.URL.Query().Has("other") {
		data.LastUser, data.Keep = "", false
		http.SetCookie(w, &http.Cookie{Name: lastLoginCookie, Path: "/login", MaxAge: -1, HttpOnly: true})
	}
	w.WriteHeader(status)
	webtemplates.Render(w, "login.html", data)
}

// ServeLoginPage handles GET /login (and GET /login/).
func (l *Login) ServeLoginPage(w http.ResponseWriter, r *http.Request) {
	l.renderLoginPage(w, r, http.StatusOK)
}

// HandleLoginSubmit handles POST /login (and POST /login/).
func (l *Login) HandleLoginSubmit(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)

	if !l.Limiter.Allow(ip) {
		l.handleRateLimitExceeded(w, r, ip)
		return
	}

	username := r.FormValue("username")
	password := r.FormValue("password")

	user, err := l.DB.UserByUsername(username)
	if err != nil || !auth.CheckPasswordHash(user.PasswordHash, password) {
		auth.AddFlash(w, r, l.Sessions, "Login failed. Please check your credentials.", "danger")
		l.renderLoginPage(w, r, http.StatusOK)
		return
	}

	if !user.IsActive {
		auth.AddFlash(w, r, l.Sessions, "Login failed. User is not active.", "danger")
		l.renderLoginPage(w, r, http.StatusOK)
		return
	}

	next := firstNonEmpty(r.FormValue("next"), r.URL.Query().Get("next"))

	if user.TOTPEnabled {
		sess, _ := l.Sessions.Get(r)
		sess.Values["2fa_user_id"] = user.ID
		sess.Values["2fa_next"] = next
		sess.Values["2fa_keep"] = r.FormValue("keep") == "1"
		_ = sess.Save(r, w)
		http.Redirect(w, r, "/login/2fa", http.StatusSeeOther)
		return
	}

	l.finalizeLogin(w, r, user, ip, next, r.FormValue("keep") == "1")
}

func (l *Login) finalizeLogin(w http.ResponseWriter, r *http.Request, user *admindb.User, ip, next string, keep bool) {
	appendLogLine(LoginLogPath, fmt.Sprintf("%s %s %s", time.Now().Format("2006-01-02 15:04:05"), user.Username, ip))

	if err := auth.LoginUserFor(w, r, l.Sessions, user, ip, keep); err != nil {
		logError("Login session save failed for user %s (%s): %v", user.Username, ip, err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	saveLastLogin(w, r, user.Username, keep)

	l.mu.Lock()
	delete(l.failedAttempts, ip)
	l.mu.Unlock()

	if user.Role == "reseller" {
		auth.AddFlash(w, r, l.Sessions, "Login successful", "success")
		http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
		return
	}

	// RequireLogin only ever sets a same-origin relative next, so redirect straight to it
	next = safeNextPath(next)

	// onboarding wins over next since nearly every login has one from RequireLogin, next is passed on to /onboarding so it's not lost
	if setupNeeded() {
		target := "/onboarding"
		if next != "" {
			target += "?next=" + url.QueryEscape(next)
		}
		http.Redirect(w, r, target, http.StatusSeeOther)
		return
	}
	if next != "" {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/dashboard", http.StatusSeeOther)
}

func (l *Login) handleRateLimitExceeded(w http.ResponseWriter, r *http.Request, ip string) {
	appendLogLine(FailedLoginLogPath, fmt.Sprintf("%s Rate limit for login exceeded from IP: %s", time.Now().Format("2006-01-02 15:04:05"), ip))

	l.mu.Lock()
	l.failedAttempts[ip]++
	count := l.failedAttempts[ip]
	l.mu.Unlock()

	if l.BlockLimit > 0 && count > l.BlockLimit {
		blockIPTemporarily(ip, l.BlockLimit)
	}

	auth.AddFlash(w, r, l.Sessions, "Too many failed login attempts. Please try again later.", "danger")
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// blockIPTemporarily asks CSF, errors are only logged
func blockIPTemporarily(ip string, blockLimit int) {
	if err := exec.Command("csf", "-v").Run(); err != nil {
		appendLogLine(ErrorLogPath, fmt.Sprintf("%s - Failed to block IP %s on Firewall: csf not available: %v", time.Now(), ip, err))
		return
	}
	msg := fmt.Sprintf("Too many failed login attempts on OpenAdmin")
	if err := exec.Command("csf", "-td", ip, msg).Run(); err != nil {
		appendLogLine(ErrorLogPath, fmt.Sprintf("%s - Failed to block IP %s on Firewall: %v", time.Now(), ip, err))
		return
	}
	appendLogLine(FailedLoginLogPath, fmt.Sprintf("%s IP: %s temporary blocked on CSF due to %d failed logins.", time.Now().Format("2006-01-02 15:04:05"), ip, blockLimit))
}

// --- 2FA ---

type twoFAPageData struct {
	LicenseType      string
	Username         string
	CSRFToken        string
	Flashes          []auth.Flash
	ForceDomainValue string
	ServerHostname   string
	PublicIP         string
}

// ServeTwoFAPage handles GET /login/2fa.
func (l *Login) ServeTwoFAPage(w http.ResponseWriter, r *http.Request) {
	user := l.pending2FAUser(r)
	if user == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	webtemplates.Render(w, "login_2fa.html", twoFAPageData{
		Username:         user.Username,
		CSRFToken:        csrf.Token(r),
		Flashes:          auth.PopFlashes(w, r, l.Sessions),
		ForceDomainValue: l.ForceDomainValue,
		ServerHostname:   l.ServerHostname,
		PublicIP:         l.PublicIP,
		LicenseType:      licenseType(),
	})
}

func validTOTP(user *admindb.User, code string) bool {
	valid, _ := totp.ValidateCustom(strings.TrimSpace(code), user.TOTPSecret.String, time.Now(), totp.ValidateOpts{
		Period:    30,
		Skew:      1,
		Digits:    otp.DigitsSix,
		Algorithm: otp.AlgorithmSHA1,
	})
	return valid
}

// loginTOTP is validTOTP for logging in, an account gets only so many tries. On the page a code works once, a script can log in twice with it
func loginTOTP(user *admindb.User, code string, once bool) bool {
	used := ""
	if once {
		used = strings.TrimSpace(code)
	}
	return auth.Codes.Check(user.ID, used, time.Now(), func() bool { return validTOTP(user, code) })
}

// apiTOTPOK asks an API login for the 2FA code when the account has it on, and writes the error itself
func apiTOTPOK(w http.ResponseWriter, user *admindb.User, code string) bool {
	if !user.TOTPEnabled || (code != "" && loginTOTP(user, code, false)) {
		return true
	}
	if code == "" {
		writeJSONError(w, http.StatusUnauthorized, "This account has two-factor authentication, send the 6 digit code in the code field")
	} else {
		writeJSONError(w, http.StatusUnauthorized, "Invalid authentication code")
	}
	return false
}

// HandleTwoFASubmit handles POST /login/2fa.
func (l *Login) HandleTwoFASubmit(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !l.Limiter.Allow(ip) {
		l.handleRateLimitExceeded(w, r, ip)
		return
	}

	user := l.pending2FAUser(r)
	if user == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}

	code := strings.TrimSpace(r.FormValue("code"))
	if !loginTOTP(user, code, true) {
		auth.AddFlash(w, r, l.Sessions, "Invalid authentication code. Please try again.", "danger")
		l.ServeTwoFAPage(w, r)
		return
	}

	sess, _ := l.Sessions.Get(r)
	next, _ := sess.Values["2fa_next"].(string)
	keep, _ := sess.Values["2fa_keep"].(bool)
	delete(sess.Values, "2fa_user_id")
	delete(sess.Values, "2fa_next")
	delete(sess.Values, "2fa_keep")
	_ = sess.Save(r, w)

	l.finalizeLogin(w, r, user, ip, next, keep)
}

func (l *Login) pending2FAUser(r *http.Request) *admindb.User {
	sess, err := l.Sessions.Get(r)
	if err != nil {
		return nil
	}
	uid, ok := sess.Values["2fa_user_id"]
	if !ok {
		return nil
	}
	id, ok := toInt64(uid)
	if !ok {
		return nil
	}
	user, err := l.DB.UserByID(id)
	if err != nil || !user.TOTPEnabled {
		return nil
	}
	return user
}

// passkeys use go-webauthn and were never tried with a real browser and authenticator here, password plus TOTP is the tested path

const webauthnSessionKey = "passkey_login_session"

var webauthnInvalidHostError = "Passkeys require OpenAdmin to be accessed over a domain name (not an IP address). Set up a custom domain to use this feature."

func webauthnRPID(r *http.Request) string {
	host := r.Header.Get("X-Forwarded-Host")
	if host == "" {
		host = r.Host
	}
	host, _, found := strings.Cut(host, ":")
	if !found {
		host = strings.TrimSuffix(host, ":")
	}
	return host
}

func webauthnOrigin(r *http.Request) string {
	scheme := r.Header.Get("X-Forwarded-Proto")
	if scheme == "" {
		if r.TLS != nil {
			scheme = "https"
		} else {
			scheme = "http"
		}
	}
	host := r.Header.Get("X-Forwarded-Host")
	if host == "" {
		host = r.Host
	}
	return scheme + "://" + host
}

func isWebauthnCapableHost(host string) bool {
	if host == "localhost" {
		return true
	}
	if isIPAddress(host) {
		return false
	}
	return strings.Contains(host, ".")
}

func isIPAddress(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) == 4 {
		allNumeric := true
		for _, p := range parts {
			for _, c := range p {
				if c < '0' || c > '9' {
					allNumeric = false
				}
			}
		}
		if allNumeric {
			return true
		}
	}
	return strings.Contains(host, ":") // crude IPv6 check
}

// HandlePasskeyBegin handles POST /login/passkey/begin.
func (l *Login) HandlePasskeyBegin(w http.ResponseWriter, r *http.Request) {
	if !l.PasskeyBegin.Allow(clientIP(r)) {
		http.Error(w, `{"error":"rate limited"}`, http.StatusTooManyRequests)
		return
	}

	rpID := webauthnRPID(r)
	if !isWebauthnCapableHost(rpID) {
		writeJSONError(w, http.StatusBadRequest, webauthnInvalidHostError)
		return
	}

	wa, err := webauthn.New(&webauthn.Config{
		RPID:          rpID,
		RPDisplayName: "OpenAdmin",
		RPOrigins:     []string{webauthnOrigin(r)},
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "could not initialize passkey login")
		return
	}

	assertion, sessionData, err := wa.BeginDiscoverableLogin()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "could not start passkey login")
		return
	}

	sess, _ := l.Sessions.Get(r)
	sess.Values[webauthnSessionKey] = *sessionData
	_ = sess.Save(r, w)

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(assertion.Response)
}

// HandlePasskeyComplete handles POST /login/passkey/complete.
func (l *Login) HandlePasskeyComplete(w http.ResponseWriter, r *http.Request) {
	if !l.Limiter.Allow(clientIP(r)) {
		writeJSONError(w, http.StatusTooManyRequests, "rate limited")
		return
	}

	sess, _ := l.Sessions.Get(r)
	sd, ok := sess.Values[webauthnSessionKey].(webauthn.SessionData)
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "Passkey login session expired, please try again.")
		return
	}
	delete(sess.Values, webauthnSessionKey)
	_ = sess.Save(r, w)

	parsed, err := protocol.ParseCredentialRequestResponseBody(r.Body)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "Invalid request.")
		return
	}

	credentialID := parsed.ID // base64url string
	stored, err := l.DB.CredentialByCredentialID(credentialID)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "This passkey is not registered.")
		return
	}

	user, err := l.DB.UserByID(stored.UserID)
	if err != nil {
		writeJSONError(w, http.StatusForbidden, "Login failed. User is not active.")
		return
	}

	rpID := webauthnRPID(r)
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          rpID,
		RPDisplayName: "OpenAdmin",
		RPOrigins:     []string{webauthnOrigin(r)},
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "could not verify passkey")
		return
	}

	assertedBE := parsed.Response.AuthenticatorData.Flags.HasBackupEligible()
	waUser := &webauthnUser{user: user, credential: stored, assertedBE: assertedBE}
	handler := func(rawID, userHandle []byte) (webauthn.User, error) {
		return waUser, nil
	}

	cred, err := wa.ValidateDiscoverableLogin(handler, sd, parsed)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "Could not verify passkey.")
		return
	}

	_ = l.DB.UpdateCredentialSignCount(stored.CredentialID, uint32(cred.Authenticator.SignCount))
	if !stored.BackupEligible.Valid {
		_ = l.DB.SetCredentialBackupEligible(stored.CredentialID, assertedBE)
	}

	if !user.IsActive {
		writeJSONError(w, http.StatusForbidden, "Login failed. User is not active.")
		return
	}

	ip := clientIP(r)
	next := r.URL.Query().Get("next")

	appendLogLine(LoginLogPath, fmt.Sprintf("%s %s %s", time.Now().Format("2006-01-02 15:04:05"), user.Username, ip))
	keep := r.URL.Query().Get("keep") == "1"
	if err := auth.LoginUserFor(w, r, l.Sessions, user, ip, keep); err != nil {
		logError("Passkey login session save failed for user %s (%s): %v", user.Username, ip, err)
		writeJSONError(w, http.StatusInternalServerError, "internal error")
		return
	}
	saveLastLogin(w, r, user.Username, keep)
	l.mu.Lock()
	delete(l.failedAttempts, ip)
	l.mu.Unlock()

	next = safeNextPath(next)

	redirect := "/dashboard"
	if user.Role != "reseller" {
		switch {
		case setupNeeded():
			redirect = "/onboarding"
			if next != "" {
				redirect += "?next=" + url.QueryEscape(next)
			}
		case next != "":
			redirect = next
		}
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]string{"redirect": redirect})
}

// webauthnUser wraps our user for go-webauthn, only the credential being asserted is exposed
type webauthnUser struct {
	user       *admindb.User
	credential *admindb.WebauthnCredential
	assertedBE bool
}

func (u *webauthnUser) WebAuthnID() []byte          { return []byte(fmt.Sprintf("%d", u.user.ID)) }
func (u *webauthnUser) WebAuthnName() string        { return u.user.Username }
func (u *webauthnUser) WebAuthnDisplayName() string { return u.user.Username }
func (u *webauthnUser) WebAuthnCredentials() []webauthn.Credential {
	pubKey, err := base64.RawURLEncoding.DecodeString(u.credential.PublicKey)
	if err != nil {
		return nil
	}
	credID, err := base64.RawURLEncoding.DecodeString(u.credential.CredentialID)
	if err != nil {
		return nil
	}
	c := webauthn.Credential{
		ID:        credID,
		PublicKey: pubKey,
	}
	c.Authenticator.SignCount = u.credential.SignCount
	// go-webauthn rejects a BE mismatch, older rows never stored it so trust this login's flag once
	c.Flags.BackupEligible = u.assertedBE
	if u.credential.BackupEligible.Valid {
		c.Flags.BackupEligible = u.credential.BackupEligible.Bool
	}
	return []webauthn.Credential{c}
}

// --- Logout ---

// HandleLogout handles GET /logout.
func (l *Login) HandleLogout(w http.ResponseWriter, r *http.Request) {
	// cut any live web terminal this admin left open, the session cookie is about to go away
	if u := auth.CurrentUser(r); u != nil {
		closeWebTerminalsForAdmin(u.Username)
		if sess, err := l.Sessions.Get(r); err == nil {
			auth.EndLogin(sess, u)
		}
	}
	_ = auth.LogoutUser(w, r, l.Sessions)
	auth.AddFlash(w, r, l.Sessions, "Logged out successfully", "success")
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

// --- shared helpers ---

func clientIP(r *http.Request) string { return server.GetClientIP(r) }

func firstNonEmpty(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

func toInt64(v interface{}) (int64, bool) {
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

func appendLogLine(path, line string) {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintln(f, line)
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]string{"error": message})
}

// creates ChromeTourSkipFilePath so the tour never shows again, it's one file for the server so a reseller who took the tour doesn't end it for the administrators
func (l *Login) HandleTourComplete(w http.ResponseWriter, r *http.Request) {
	if u := auth.CurrentUser(r); u != nil && u.Role == "reseller" {
		writeJSON(w, map[string]bool{"ok": true})
		return
	}
	if _, err := os.Stat(ChromeTourSkipFilePath); os.IsNotExist(err) {
		if err := os.MkdirAll(filepath.Dir(ChromeTourSkipFilePath), 0755); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "Could not save tour state.")
			return
		}
		if err := os.WriteFile(ChromeTourSkipFilePath, nil, 0644); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "Could not save tour state.")
			return
		}
	}
	writeJSON(w, map[string]bool{"ok": true})
}
