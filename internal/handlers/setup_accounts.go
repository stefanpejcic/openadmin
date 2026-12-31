package handlers

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"github.com/pquerna/otp"
	"github.com/pquerna/otp/totp"
	"golang.org/x/crypto/ssh"

	"openadmin/internal/activity"
	"openadmin/internal/auth"
	"openadmin/internal/cluster"
	"openadmin/internal/config"
)

// applyAccounts creates the first account or finishes the step for an import or a billing login that was started with its own button
func (s *Setup) applyAccounts(_ *http.Request, v map[string]string) (complete bool, err error) {
	ee := licenseType() == "Enterprise"
	st := loadSetupState()
	switch v["mode"] {
	case "":
		return false, nil
	case "create":
		name := strings.ToLower(strings.TrimSpace(v["username"]))
		if name == "" {
			return false, nil
		}
		if name == st.Account {
			return true, nil
		}
		email := strings.TrimSpace(v["email"])
		if !isValidEmail(email) {
			return false, setupBad("email", "Enter the email address of the account, like customer@example.com.")
		}
		if len(name) < 3 || len(name) > 20 {
			return false, setupBad("username", "Username has to have 3 to 20 characters.")
		}
		if v["password"] == "" {
			return false, setupBad("password", "Enter a password for the account.")
		}
		if v["plan"] == "" {
			return false, setupBad("plan", "Pick a plan for the account.")
		}
		if msg := newAccountError(name, v["password"], email, v["plan"]); msg != "" {
			return false, setupBad(setupAccountField(msg), msg)
		}
		args := []string{"opencli", "user-add", name, v["password"], email, v["plan"]}
		if _, err := updateSetupState(func(st *setupState) { st.Account = name }); err != nil {
			return false, err
		}
		startSetupJob("account", func() (string, error) {
			if err := setupCreateAccount(args); err != nil {
				_, _ = updateSetupState(func(st *setupState) { st.Account = ""; delete(st.Done, "accounts") })
				return "", err
			}
			return name, nil
		})
		return true, nil
	case "import":
		if !ee {
			return false, needEnterprise("Import")
		}
		return st.ImportLog != "", nil
	case "billing":
		if !ee {
			return false, needEnterprise("Billing")
		}
		return st.Billing != "", nil
	}
	return false, setupBad("", "Unknown choice.")
}

func setupAccountField(msg string) string {
	switch {
	case strings.HasPrefix(msg, "Username"):
		return "username"
	case strings.Contains(msg, "email"):
		return "email"
	case strings.Contains(msg, "password"):
		return "password"
	}
	return "plan"
}

// swapped in tests so opencli never runs
var setupCreateAccount = func(args []string) error { return setupCommand(args[0], args[1:]...) }

type setupBackupFile struct {
	Path string `json:"path"`
	Name string `json:"name"`
	Size int64  `json:"size"`
	Date string `json:"date"`
}

var setupImportNames = map[string]*regexp.Regexp{
	"cpanel":      regexp.MustCompile(`^(backup-.*|cpmove-.*)\.tar(\.gz|\.zst)?$`),
	"cyberpanel":  regexp.MustCompile(`^backup-.*\.tar(\.gz|\.zst)?$`),
	"openpanel":   regexp.MustCompile(`^.*_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}\.tar\.gz$`),
	"directadmin": regexp.MustCompile(`^(user|reseller|admin)\.[A-Za-z0-9_-]+\.[a-z0-9_-]+\.tar(\.gz|\.zst)?$`),
}

// setupBackupFiles lists what the setup offers for import, nothing else is accepted
func setupBackupFiles(panel, username string) []setupBackupFile {
	re := setupImportNames[panel]
	files := []setupBackupFile{}
	if re == nil {
		return files
	}
	add := func(p string) {
		if info, err := os.Lstat(p); err == nil && info.Mode().IsRegular() {
			files = append(files, setupBackupFile{p, filepath.Base(p), info.Size(), info.ModTime().Format("2006-01-02")})
		}
	}
	for _, dir := range importerBackupSearchDirs {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			if !e.IsDir() && re.MatchString(e.Name()) {
				add(filepath.Join(dir, e.Name()))
			}
		}
	}
	// an uploaded file can have any name, the admin picked the panel for it
	for _, p := range listUploadedBackups(username) {
		add(p)
	}
	slices.SortStableFunc(files, func(a, b setupBackupFile) int { return strings.Compare(b.Date, a.Date) })
	return files
}

// ServeBackupFiles handles GET /onboarding/backups?panel=: backups in /, /home and /root and what this admin uploaded, newest first
func (s *Setup) ServeBackupFiles(w http.ResponseWriter, r *http.Request) {
	panel := r.URL.Query().Get("panel")
	if setupImportNames[panel] == nil {
		writeJSONError(w, http.StatusBadRequest, "Unknown panel.")
		return
	}
	writeJSON(w, setupBackupFiles(panel, actingUsername(r)))
}

// ServeImport handles POST /onboarding/import, it goes on in the background like one from Import account
func (s *Setup) ServeImport(w http.ResponseWriter, r *http.Request) {
	activity.Describe(r.Context(), "Started an import in the server setup")
	if licenseType() != "Enterprise" {
		writeJSONError(w, http.StatusForbidden, "Import needs Enterprise.")
		return
	}
	panel, file, plan := r.PostFormValue("panel"), r.PostFormValue("file"), r.PostFormValue("plan")
	name, ok := importerBackupPanelDisplayNames[panel]
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "Unknown panel.")
		return
	}
	// the script puts the path in quotes itself, so a quote in it is refused
	if strings.ContainsAny(file, "'\"\r\n") || !slices.ContainsFunc(setupBackupFiles(panel, actingUsername(r)), func(f setupBackupFile) bool { return f.Path == file }) {
		writeJSONError(w, http.StatusBadRequest, "Pick a backup file.")
		return
	}
	if panel != "openpanel" && (plan == "" || strings.ContainsAny(plan, "'\"\r\n")) {
		writeJSONError(w, http.StatusBadRequest, "Pick a plan for the account.")
		return
	}
	var extra []string
	if panel == "directadmin" {
		var err error
		if extra, err = importerDirectAdminArgs(r.PostFormValue("new_username"), ""); err != nil {
			writeJSONError(w, http.StatusBadRequest, sentenceFromErr(err))
			return
		}
	}
	before := snapshotLogFilenames(ImporterOpenPanelImportLogDir)
	var err error
	if panel == "openpanel" {
		err = importerRestoreOpenPanelBackupRun(file, "")
	} else {
		_, err = importerCloneAndRunImportScriptRun(name, file, plan, extra)
	}
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "The import did not start: "+backupsLastLogLine(err.Error()))
		return
	}
	waitForNewImportLog(ImporterOpenPanelImportLogDir, before)
	log := ""
	for f := range snapshotLogFilenames(ImporterOpenPanelImportLogDir) {
		if !before[f] {
			log = filepath.Join(ImporterOpenPanelImportLogDir, f)
		}
	}
	if log == "" {
		// slower than usual, the list of imports will have it
		log = filepath.Join(ImporterOpenPanelImportLogDir, "started.log")
	}
	st, err := updateSetupState(func(st *setupState) { st.ImportLog, st.ImportFile = log, filepath.Base(file) })
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, s.status(st, auth.CurrentUser(r)))
}

// ServeBilling handles POST /onboarding/billing: a separate administrator for the billing system and the API turned on
func (s *Setup) ServeBilling(w http.ResponseWriter, r *http.Request) {
	activity.Describe(r.Context(), "Created the administrator for billing and turned on API access")
	if licenseType() != "Enterprise" {
		writeJSONError(w, http.StatusForbidden, "Billing needs Enterprise.")
		return
	}
	b := make([]byte, 12)
	if _, err := rand.Read(b); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "The login could not be created.")
		return
	}
	password := hex.EncodeToString(b)
	hash, err := auth.GeneratePasswordHash(password)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "The login could not be created.")
		return
	}
	username := "billing"
	for i := 2; i < 100; i++ {
		if u, err := s.DB.UserByUsername(username); err != nil || u == nil {
			break
		}
		username = "billing" + strconv.Itoa(i)
	}
	if err := s.DB.CreateUser(username, hash, "user"); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "The login could not be created.")
		return
	}
	notifySentinel("admin_create", "Administrator created", "Administrator account '"+username+"' has been created.")
	if _, err := setIniValues(config.OpenpanelConfigPath, map[string]map[string]string{"PANEL": {"api": "on"}}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "The login "+username+" is created, but the API could not be turned on.")
		return
	}
	_, _ = updateSetupState(func(st *setupState) { st.Billing = username })
	host := generalAdminDomain()
	if !isDomain(host) || host == "example.net" {
		host = s.PublicIP
	}
	writeJSON(w, map[string]string{"host": host, "port": generalOpenadminPort(), "username": username, "password": password})
}

// ServeJoin handles POST /onboarding/join: the code the main server needs to add this one
func (s *Setup) ServeJoin(w http.ResponseWriter, r *http.Request) {
	activity.Describe(r.Context(), "Made a code for connecting this server to a cluster")
	if ClusterManager == nil || ClusterManager.State().Role == cluster.RoleMaster {
		writeJSONError(w, http.StatusConflict, "This is a main server, it can't be connected to another one.")
		return
	}
	code, err := setupJoinCode()
	if err != nil {
		writeJSONError(w, http.StatusConflict, "The code needs OpenAdmin on HTTPS. Set the domain first, then connect the servers from Multi-server.")
		return
	}
	writeJSON(w, map[string]string{"code": code, "url": "https://" + net.JoinHostPort(s.PublicIP, generalOpenadminPort())})
}

var setupJoinCode = func() (string, error) { return cluster.GenerateJoinCode(ClusterManager.AdminPort) }

// ServeBrand handles POST /onboarding/brand, one uploaded image at a time, it's used after Continue
func (s *Setup) ServeBrand(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, brandUploadMax+64<<10)
	if err := r.ParseMultipartForm(brandUploadMax); err != nil {
		writeJSONError(w, http.StatusBadRequest, "The file is larger than 1 MB.")
		return
	}
	for _, key := range brandUploadKeys {
		u, err := saveBrandUpload(r, key)
		if err != nil {
			writeJSONError(w, http.StatusBadRequest, sentenceFromErr(err))
			return
		}
		if u != "" {
			writeJSON(w, map[string]string{"key": key, "url": u})
			return
		}
	}
	writeJSONError(w, http.StatusBadRequest, "Pick an image.")
}

// ServeTestEmail handles POST /onboarding/test-email with what's in the form, saved or not
func (s *Setup) ServeTestEmail(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	v := map[string]string{}
	for k := range r.PostForm {
		v[k] = r.PostForm.Get(k)
	}
	to, err := joinEmailList([]string{v["email"]})
	if err != nil || to == "" {
		writeJSONError(w, http.StatusBadRequest, "Enter where to send the alerts first.")
		return
	}
	var cfg mailerSMTPConfig
	if v["via"] == "local" {
		local, ok := localMailserverSMTP()
		if !ok {
			writeJSONError(w, http.StatusConflict, "The mail server is still being installed, try again in a minute.")
			return
		}
		cfg = local
		cfg.DefaultSender = "root@" + generalHostname()
	} else if cfg, err = setupSMTP(v); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := mailerSendRun(cfg, to, "OpenAdmin test email", "Alerts from this server will come to this address."); err != nil && !isPartialSend(err) {
		writeJSONError(w, http.StatusBadGateway, "Not sent: "+err.Error())
		return
	}
	writeJSON(w, map[string]string{"message": "Sent, check " + to + "."})
}

// ServeTwoFA handles POST /onboarding/2fa, without a code it gives the QR code and with one it turns 2FA on
func (s *Setup) ServeTwoFA(w http.ResponseWriter, r *http.Request) {
	user := auth.CurrentUser(r)
	if user.TOTPEnabled {
		writeJSON(w, map[string]bool{"on": true})
		return
	}
	sess, _ := s.Sessions.Get(r)
	secret, _ := sess.Values[pendingTOTPSecretKey].(string)
	code := strings.ReplaceAll(strings.TrimSpace(r.PostFormValue("code")), " ", "")
	activity.Describe(r.Context(), "Turned on two-factor authentication")
	if code == "" {
		activity.Describe(r.Context(), activityNothing)
		if secret == "" {
			key, err := totp.Generate(totp.GenerateOpts{Issuer: "OpenAdmin", AccountName: user.Username})
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, "The code could not be made.")
				return
			}
			secret = key.Secret()
			sess.Values[pendingTOTPSecretKey] = secret
			_ = sess.Save(r, w)
		}
		qr, err := qrDataURIForSecret(secret, user.Username)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "The code could not be made.")
			return
		}
		writeJSON(w, map[string]string{"qr": qr, "secret": secret})
		return
	}
	valid, _ := totp.ValidateCustom(code, secret, time.Now(), totp.ValidateOpts{Period: 30, Skew: 1, Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1})
	if secret == "" || !valid {
		writeJSONError(w, http.StatusBadRequest, "This code is not right, enter the one your app shows now.")
		return
	}
	if err := s.DB.SetTOTP(user.Username, secret, true); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "Two-factor authentication could not be turned on.")
		return
	}
	delete(sess.Values, pendingTOTPSecretKey)
	_ = sess.Save(r, w)
	writeJSON(w, map[string]bool{"on": true})
}

// ServeLicense handles POST /onboarding/license: saves the key and loads OpenAdmin again with Enterprise
func (s *Setup) ServeLicense(w http.ResponseWriter, r *http.Request) {
	activity.Describe(r.Context(), "Activated a license key in the server setup")
	key := strings.TrimSpace(r.PostFormValue("key"))
	if len(key) < 8 || badOpencliValue(key) || strings.HasPrefix(key, "-") || !strings.Contains(key, "-") {
		writeJSONError(w, http.StatusBadRequest, "This is not a license key.")
		return
	}
	stdout, _, err := licenseRunOpenCLI("opencli", "license", key, "--json", "--no-restart")
	if err != nil {
		msg := "This key was not accepted. Check it, or the license is used on another server."
		var out struct {
			Error string `json:"error"`
		}
		if json.Unmarshal([]byte(strings.TrimSpace(stdout)), &out) == nil && out.Error != "" {
			msg = out.Error
		}
		writeJSONError(w, http.StatusBadRequest, msg)
		return
	}
	if _, err := updateSetupState(func(st *setupState) { st.Done["license"] = "done" }); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if s.Restart != nil {
		s.Restart()
	} else {
		restartAdmin()
	}
	writeJSON(w, map[string]bool{"ok": true})
}

// --- backup connection test ---

// ServeTestBackup handles POST /onboarding/test-backup: signs in and, where it can, writes and removes a small file
func (s *Setup) ServeTestBackup(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	v := map[string]string{}
	for k := range r.PostForm {
		v[k] = r.PostForm.Get(k)
	}
	dest, env, err := setupBackupEnv(v)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	ctx, cancel := setupContext(r.Context())
	defer cancel()
	msg, err := setupTestBackup(ctx, dest, env)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, sentenceFromErr(err))
		return
	}
	writeJSON(w, map[string]string{"message": msg})
}

const (
	setupBackupWrote  = "Works, a test file was saved and deleted."
	setupBackupSigned = "Works, the login is right."
)

var setupTestBackup = func(ctx context.Context, dest string, env map[string]string) (string, error) {
	switch dest {
	case "ssh":
		return testBackupSSH(ctx, env)
	case "s3":
		return testBackupS3(ctx, env)
	case "webdav":
		return testBackupWebDAV(ctx, env)
	case "azure":
		return testBackupAzure(ctx, env)
	case "dropbox":
		return testBackupDropbox(ctx, env)
	}
	return "", errors.New("pick where the backups go")
}

func testBackupSSH(ctx context.Context, env map[string]string) (string, error) {
	addr := net.JoinHostPort(env["SSH_HOST_NAME"], env["SSH_PORT"])
	conn, err := (&net.Dialer{Timeout: 10 * time.Second}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", errors.New("no answer from " + addr)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	password := env["SSH_PASSWORD"]
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, &ssh.ClientConfig{
		User: env["SSH_USER"],
		Auth: []ssh.AuthMethod{ssh.Password(password), ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for i := range answers {
				answers[i] = password
			}
			return answers, nil
		})},
		// the key is saved with the settings, after that only this one is accepted
		HostKeyCallback: ssh.InsecureIgnoreHostKey(), //nolint:gosec // first contact, see pinBackupSSHHostKey
	})
	if err != nil {
		// 51 is the refused password from servers that end the login early
		if s := err.Error(); strings.Contains(s, "unable to authenticate") || strings.Contains(s, "unexpected message type 51") {
			return "", errors.New("the username or the password is not right")
		}
		return "", errors.New("the SSH login failed: " + err.Error())
	}
	client := ssh.NewClient(c, chans, reqs)
	defer func() { _ = client.Close() }()
	// the backups are sent over SFTP, so the test file goes the same way
	files, err := sftp.NewClient(client)
	if err != nil {
		return "", errors.New("the login is right, but SFTP is turned off on that server and backups need it")
	}
	defer func() { _ = files.Close() }()
	dir := cmp.Or(env["SSH_REMOTE_PATH"], ".")
	file := path.Join(dir, ".openpanel-test")
	_ = files.MkdirAll(dir)
	f, err := files.Create(file)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", errors.New("the login is right, but the folder " + dir + " doesn't exist there")
		}
		return "", errors.New("the login is right, but " + dir + " can't be written to")
	}
	_ = f.Close()
	_ = files.Remove(file)
	return setupBackupWrote, nil
}

var setupHTTP = &http.Client{Timeout: 20 * time.Second}

// backupHTTP sends one request and turns the usual answers into a sentence
func backupHTTP(req *http.Request, what string) error {
	resp, err := setupHTTP.Do(req)
	if err != nil {
		return errors.New("no answer from " + req.URL.Host)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	switch {
	case resp.StatusCode < 300:
		return nil
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		return errors.New("the login is not right, or it can't write here")
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusConflict:
		return errors.New(what + " was not found")
	}
	return fmt.Errorf("%s answered with %s", req.URL.Host, resp.Status)
}

func testBackupWebDAV(ctx context.Context, env map[string]string) (string, error) {
	u, err := url.Parse(env["WEBDAV_URL"])
	if err != nil || u.Host == "" {
		return "", errors.New("the address is not right")
	}
	u = u.JoinPath(env["WEBDAV_PATH"], "openpanel-test.txt")
	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		var body io.Reader
		if method == http.MethodPut {
			body = strings.NewReader("test")
		}
		req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
		if err != nil {
			return "", err
		}
		req.SetBasicAuth(env["WEBDAV_USERNAME"], env["WEBDAV_PASSWORD"])
		if err := backupHTTP(req, "the folder"); err != nil {
			return "", err
		}
	}
	return setupBackupWrote, nil
}

func hmacSHA256(key []byte, data string) []byte {
	h := hmac.New(sha256.New, key)
	h.Write([]byte(data))
	return h.Sum(nil)
}

var s3RegionRe = regexp.MustCompile(`^s3[.-]([a-z]{2}(?:-[a-z]+)+-\d)\.`)

// signS3 adds an AWS Signature V4, enough for an object without a query
func signS3(req *http.Request, body, key, secret, region string, now time.Time) {
	sum := sha256.Sum256([]byte(body))
	hash, stamp, day := hex.EncodeToString(sum[:]), now.UTC().Format("20060102T150405Z"), now.UTC().Format("20060102")
	req.Header.Set("X-Amz-Content-Sha256", hash)
	req.Header.Set("X-Amz-Date", stamp)
	const signed = "host;x-amz-content-sha256;x-amz-date"
	canonical := strings.Join([]string{req.Method, req.URL.EscapedPath(), "", "host:" + req.URL.Host, "x-amz-content-sha256:" + hash, "x-amz-date:" + stamp, "", signed, hash}, "\n")
	csum := sha256.Sum256([]byte(canonical))
	scope := day + "/" + region + "/s3/aws4_request"
	k := hmacSHA256(hmacSHA256(hmacSHA256(hmacSHA256([]byte("AWS4"+secret), day), region), "s3"), "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(k, "AWS4-HMAC-SHA256\n"+stamp+"\n"+scope+"\n"+hex.EncodeToString(csum[:])))
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential="+key+"/"+scope+", SignedHeaders="+signed+", Signature="+sig)
}

func testBackupS3(ctx context.Context, env map[string]string) (string, error) {
	region := "us-east-1"
	if m := s3RegionRe.FindStringSubmatch(env["AWS_ENDPOINT"]); m != nil {
		region = m[1]
	}
	target := env["AWS_ENDPOINT_PROTO"] + "://" + env["AWS_ENDPOINT"] + "/" + url.PathEscape(env["AWS_S3_BUCKET_NAME"]) + "/openpanel-test.txt"
	for _, method := range []string{http.MethodPut, http.MethodDelete} {
		body := ""
		if method == http.MethodPut {
			body = "test"
		}
		req, err := http.NewRequestWithContext(ctx, method, target, strings.NewReader(body))
		if err != nil {
			return "", errors.New("the endpoint is not right")
		}
		signS3(req, body, env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], region, time.Now())
		if err := backupHTTP(req, "the bucket"); err != nil {
			return "", err
		}
	}
	return setupBackupWrote, nil
}

var azureHost = func(account string) string { return "https://" + account + ".blob.core.windows.net" }

func testBackupAzure(ctx context.Context, env map[string]string) (string, error) {
	account, container := env["AZURE_STORAGE_ACCOUNT_NAME"], env["AZURE_STORAGE_CONTAINER_NAME"]
	key, err := base64.StdEncoding.DecodeString(env["AZURE_STORAGE_PRIMARY_ACCOUNT_KEY"])
	if err != nil {
		return "", errors.New("the account key is not right")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, azureHost(account)+"/"+url.PathEscape(container)+"?restype=container", nil)
	if err != nil {
		return "", errors.New("the account name is not right")
	}
	date := time.Now().UTC().Format(http.TimeFormat)
	req.Header.Set("x-ms-date", date)
	req.Header.Set("x-ms-version", "2021-08-06")
	toSign := "GET\n\n\n\n\n\n\n\n\n\n\n\nx-ms-date:" + date + "\nx-ms-version:2021-08-06\n/" + account + "/" + container + "\nrestype:container"
	req.Header.Set("Authorization", "SharedKey "+account+":"+base64.StdEncoding.EncodeToString(hmacSHA256(key, toSign)))
	if err := backupHTTP(req, "the container"); err != nil {
		return "", err
	}
	return setupBackupSigned, nil
}

var dropboxTokenURL = "https://api.dropboxapi.com/oauth2/token"

func testBackupDropbox(ctx context.Context, env map[string]string) (string, error) {
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {env["DROPBOX_REFRESH_TOKEN"]}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dropboxTokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.SetBasicAuth(env["DROPBOX_APP_KEY"], env["DROPBOX_APP_SECRET"])
	resp, err := setupHTTP.Do(req)
	if err != nil {
		return "", errors.New("no answer from Dropbox")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", errors.New("the app key, the secret or the refresh token is not right")
	}
	return setupBackupSigned, nil
}
