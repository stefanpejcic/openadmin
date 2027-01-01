// Settings of the incremental backups: the administrator's, or a reseller's own

package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"openadmin/internal/activity"
	"openadmin/internal/webtemplates"
)

// backupSettings is the JSON backups-config takes, opencli checks the values
type backupSettings struct {
	Enabled     bool `json:"enabled"`
	Destination struct {
		Type   string            `json:"type"`
		Values map[string]string `json:"values"`
	} `json:"destination"`
	Schedule  string `json:"schedule"`
	Retention struct {
		Mode    string `json:"mode"`
		Days    int    `json:"days"`
		Last    int    `json:"last"`
		Hourly  int    `json:"hourly"`
		Daily   int    `json:"daily"`
		Weekly  int    `json:"weekly"`
		Monthly int    `json:"monthly"`
		Yearly  int    `json:"yearly"`
	} `json:"retention"`
	Include struct {
		Files     bool `json:"files"`
		Databases bool `json:"databases"`
		Emails    bool `json:"emails"`
		DNS       bool `json:"dns"`
		Vhosts    bool `json:"vhosts"`
		Crons     bool `json:"crons"`
	} `json:"include"`
	Exclude         []string `json:"exclude"`
	IExclude        []string `json:"iexclude"`
	ExcludeRegexp   string   `json:"exclude_regexp"`
	SkipIfUnchanged bool     `json:"skip_if_unchanged"`
	Prune           struct {
		EveryDays        int `json:"every_days"`
		MaxUnusedPercent int `json:"max_unused_percent"`
	} `json:"prune"`
	Check struct {
		EveryDays   int `json:"every_days"`
		ReadPercent int `json:"read_percent"`
	} `json:"check"`
	Limits struct {
		UploadKiB   int  `json:"upload_kib"`
		DownloadKiB int  `json:"download_kib"`
		LowPriority bool `json:"low_priority"`
		// the administrator's only, left out for a reseller
		CPU      *string `json:"cpu,omitempty"`
		Memory   *string `json:"memory,omitempty"`
		Parallel *int    `json:"parallel,omitempty"`
	} `json:"limits"`
	Notify struct {
		URLs  []string `json:"urls"`
		Level string   `json:"level"`
	} `json:"notify"`
	// what has to be done before the settings can be used, opencli decides and it's never sent back
	Needs []string `json:"needs,omitempty"`
}

const (
	backupSecretMask  = "********"
	backupNeedsSSHKey = "ssh_key"
)

// backupField is one value of a destination as the form shows it
type backupField struct {
	Key, Label, Help, Placeholder string
	Kind                          string // text, password, textarea, check or select
	Options                       []webtemplates.BulkOption
	Required, More                bool // More sits under "More options"
}

type backupDestination struct {
	Type, Label, Note string
	AdminOnly         bool
	Fields            []backupField
}

// HasMore is true when some fields go under More options
func (d backupDestination) HasMore() bool {
	for _, f := range d.Fields {
		if f.More {
			return true
		}
	}
	return false
}

var backupDestinations = []backupDestination{
	{Type: "s3", Label: "S3 compatible storage", Note: "Amazon S3, Cloudflare R2, Wasabi, MinIO and others.", Fields: []backupField{
		{Key: "AWS_S3_BUCKET_NAME", Label: "Bucket", Required: true},
		{Key: "AWS_ENDPOINT", Label: "Server", Placeholder: "s3.amazonaws.com", Help: "Leave empty for Amazon S3."},
		{Key: "AWS_ACCESS_KEY_ID", Label: "Access key", Required: true},
		{Key: "AWS_SECRET_ACCESS_KEY", Label: "Secret key", Kind: "password", Required: true},
		{Key: "AWS_S3_PATH", Label: "Folder in the bucket", More: true},
		{Key: "AWS_STORAGE_CLASS", Label: "Storage class", Kind: "select", More: true, Help: "Archive classes can't be used, every backup reads some of the older data.", Options: []webtemplates.BulkOption{
			{Value: "", Label: "Default"}, {Value: "STANDARD", Label: "Standard"}, {Value: "STANDARD_IA", Label: "Standard, infrequent access"}, {Value: "ONEZONE_IA", Label: "One zone, infrequent access"}, {Value: "INTELLIGENT_TIERING", Label: "Intelligent tiering"}, {Value: "REDUCED_REDUNDANCY", Label: "Reduced redundancy"}}},
		{Key: "AWS_ENDPOINT_PROTO", Label: "Connection", Kind: "select", More: true, Options: []webtemplates.BulkOption{{Value: "", Label: "https"}, {Value: "http", Label: "http, not encrypted"}}},
		{Key: "AWS_ENDPOINT_INSECURE", Label: "Accept any certificate", Kind: "check", More: true, Help: "Only for a storage server with its own certificate."},
		{Key: "AWS_ENDPOINT_CA_CERT", Label: "CA certificate", Kind: "textarea", More: true, Placeholder: "-----BEGIN CERTIFICATE-----"},
	}},
	{Type: "ssh", Label: "SSH / SFTP", Note: "Another server you can log in to over SSH.", Fields: []backupField{
		{Key: "SSH_HOST_NAME", Label: "Server", Required: true, Placeholder: "backup.example.com"},
		{Key: "SSH_PORT", Label: "Port", Placeholder: "22"},
		{Key: "SSH_USER", Label: "User", Required: true},
		{Key: "SSH_REMOTE_PATH", Label: "Folder", Placeholder: "/backups"},
		{Key: "SSH_HOST_PUBLIC_KEY", Label: "Host key", Kind: "hostkey", Required: true, Help: "Proves that backups go to the right server. Read it here and compare it with the server's own."},
		{Key: "SSH_IDENTITY", Label: "Your own private key", Kind: "textarea", More: true, Placeholder: "-----BEGIN OPENSSH PRIVATE KEY-----", Help: "Used instead of this server's key. It can't have a passphrase."},
	}},
	{Type: "b2", Label: "Backblaze B2", Fields: []backupField{
		{Key: "B2_BUCKET", Label: "Bucket", Required: true},
		{Key: "B2_ACCOUNT_ID", Label: "Key ID", Required: true},
		{Key: "B2_ACCOUNT_KEY", Label: "Application key", Kind: "password", Required: true},
		{Key: "B2_PATH", Label: "Folder in the bucket", More: true},
	}},
	{Type: "webdav", Label: "WebDAV", Note: "Nextcloud, Hetzner Storage Box and others.", Fields: []backupField{
		{Key: "WEBDAV_URL", Label: "Address", Required: true, Placeholder: "https://dav.example.com"},
		{Key: "WEBDAV_PATH", Label: "Folder", Placeholder: "/backups"},
		{Key: "WEBDAV_USERNAME", Label: "User"},
		{Key: "WEBDAV_PASSWORD", Label: "Password", Kind: "password"},
		{Key: "WEBDAV_URL_INSECURE", Label: "Accept any certificate", Kind: "check", More: true, Help: "Only for a server with its own certificate."},
	}},
	{Type: "azure", Label: "Azure Blob Storage", Fields: []backupField{
		{Key: "AZURE_STORAGE_CONTAINER_NAME", Label: "Container", Required: true},
		{Key: "AZURE_STORAGE_ACCOUNT_NAME", Label: "Account name"},
		{Key: "AZURE_STORAGE_PRIMARY_ACCOUNT_KEY", Label: "Account key", Kind: "password"},
		{Key: "AZURE_STORAGE_CONNECTION_STRING", Label: "Connection string", Kind: "password", More: true, Help: "Used instead of the account name and key."},
		{Key: "AZURE_STORAGE_ENDPOINT", Label: "Endpoint", More: true},
		{Key: "AZURE_STORAGE_ACCESS_TIER", Label: "Access tier", Kind: "select", More: true, Options: []webtemplates.BulkOption{{Value: "", Label: "Default"}, {Value: "Hot", Label: "Hot"}, {Value: "Cool", Label: "Cool"}, {Value: "Cold", Label: "Cold"}}},
	}},
	{Type: "gcs", Label: "Google Cloud Storage", Fields: []backupField{
		{Key: "GCS_BUCKET", Label: "Bucket", Required: true},
		{Key: "GCS_PATH", Label: "Folder in the bucket"},
		{Key: "GCS_CREDENTIALS", Label: "Service account key", Kind: "textarea", Required: true, Help: "Paste the JSON file you downloaded from Google."},
	}},
	{Type: "dropbox", Label: "Dropbox", Fields: []backupField{
		{Key: "DROPBOX_APP_KEY", Label: "App key", Required: true},
		{Key: "DROPBOX_APP_SECRET", Label: "App secret", Kind: "password", Required: true},
		{Key: "DROPBOX_REFRESH_TOKEN", Label: "Refresh token", Kind: "password", Required: true},
		{Key: "DROPBOX_REMOTE_PATH", Label: "Folder", Placeholder: "/backups"},
	}},
	{Type: "local", Label: "A folder on this server", AdminOnly: true, Note: "These backups are lost together with the server. Use a second disk or a network share.", Fields: []backupField{
		{Key: "LOCAL_PATH", Label: "Folder", Required: true, Placeholder: "/mnt/backups"},
	}},
}

func backupDestinationsFor(reseller string) []backupDestination {
	var out []backupDestination
	for _, d := range backupDestinations {
		if reseller == "" || !d.AdminOnly {
			out = append(out, d)
		}
	}
	return out
}

// settingsArgs adds whose settings they are, the name always comes from the login and never from the request
func settingsArgs(r *http.Request, command ...string) []string {
	if reseller := actingReseller(r); reseller != "" {
		command = append(command, "--reseller="+reseller)
	}
	return append(command, "--json")
}

func (b *BackupsV2) loadSettings(r *http.Request) (backupSettings, error) {
	var s backupSettings
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	out, err := b.cli().Output(ctx, requestActor(r), nil, settingsArgs(r, "backups-config", "get")...)
	if err != nil {
		return s, err
	}
	if err := json.Unmarshal(out, &s); err != nil {
		return s, backupsError("The backup settings could not be read.")
	}
	if s.Destination.Values == nil {
		s.Destination.Values = map[string]string{}
	}
	if actingReseller(r) != "" {
		s.Limits.CPU, s.Limits.Memory, s.Limits.Parallel = nil, nil, nil
	}
	return s, nil
}

// readSettings puts the sent JSON over the saved settings, what a request leaves out stays as it is
func (b *BackupsV2) readSettings(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	s, err := b.loadSettings(r)
	if err != nil {
		return nil, err
	}
	savedType, savedValues, needs := s.Destination.Type, s.Destination.Values, s.Needs
	s.Destination.Values = map[string]string{}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20))
	d.DisallowUnknownFields()
	// no body at all tests what is saved
	if err := d.Decode(&s); err != nil && !(err == io.EOF && strings.HasSuffix(r.URL.Path, "/test")) {
		var typed *json.UnmarshalTypeError
		switch {
		case errors.As(err, &typed):
			return nil, backupsError("The value of " + typed.Field + " is not valid.")
		case strings.Contains(err.Error(), "unknown field"):
			return nil, backupsError("There is no setting" + strings.TrimPrefix(err.Error(), "json: unknown field") + ".")
		}
		return nil, backupsError("The settings are not valid JSON.")
	}
	if s.Destination.Values == nil {
		s.Destination.Values = map[string]string{}
	}
	// keys of another destination would be refused
	if s.Destination.Type == savedType {
		for k, v := range savedValues {
			if _, sent := s.Destination.Values[k]; !sent {
				s.Destination.Values[k] = v
			}
		}
	}
	for k, v := range s.Destination.Values {
		// opencli keeps a key that is left out, only an empty one removes it
		if v == "" && k != "SSH_IDENTITY" {
			delete(s.Destination.Values, k)
		}
	}
	s.Needs = nil
	if s.Destination.Type == "ssh" {
		v := s.Destination.Values
		if v["SSH_PASSWORD"] != "" || v["SSH_IDENTITY_PASSPHRASE"] != "" {
			return nil, backupsError("SSH works with a key only, without a password or a passphrase.")
		}
		own := v["SSH_IDENTITY"] != "" && v["SSH_IDENTITY"] != backupSecretMask
		if s.Enabled && !own && slices.Contains(needs, backupNeedsSSHKey) {
			return nil, backupsError("Set up the SSH key first, then turn backups on.")
		}
	}
	if actingReseller(r) != "" {
		switch {
		case s.Destination.Type == "local":
			return nil, backupsError("Only the administrator can keep backups on this server.")
		case s.Limits.CPU != nil || s.Limits.Memory != nil || s.Limits.Parallel != nil:
			return nil, backupsError("Only the administrator can change the CPU, memory and parallel limits.")
		}
	}
	return json.Marshal(s)
}

// ServeSettings handles GET /backups/settings, JSON with ?output=json
func (b *BackupsV2) ServeSettings(w http.ResponseWriter, r *http.Request) {
	longStream(w, 2*time.Minute)
	s, err := b.loadSettings(r)
	if r.URL.Query().Get("output") == "json" {
		if err != nil {
			backupsFail(w, err)
			return
		}
		writeJSON(w, s)
		return
	}
	problem := ""
	if err != nil {
		problem = backupsSentence(backupsError(err.Error()))
	}
	w.Header().Set("Cache-Control", "no-store")
	_ = webtemplates.Render(w, "backupsv2_settings.html", mergeChrome(map[string]interface{}{
		"Settings":     s,
		"Problem":      problem,
		"Destinations": backupDestinationsFor(actingReseller(r)),
	}, r, "Backup settings"))
}

// HandleSettings handles POST /backups/settings
func (b *BackupsV2) HandleSettings(w http.ResponseWriter, r *http.Request) {
	longStream(w, 2*time.Minute)
	b.sendSettings(w, r, "set", "Backup settings saved.")
}

// HandleSettingsTest handles POST /backups/settings/test, nothing is saved
func (b *BackupsV2) HandleSettingsTest(w http.ResponseWriter, r *http.Request) {
	longStream(w, 3*time.Minute)
	activity.Describe(r.Context(), "Tested a backup destination")
	b.sendSettings(w, r, "test", "The connection works.")
}

func (b *BackupsV2) sendSettings(w http.ResponseWriter, r *http.Request, command, done string) {
	body, err := b.readSettings(w, r)
	if err != nil {
		backupsFail(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	if _, err := b.cli().Output(ctx, requestActor(r), body, settingsArgs(r, "backups-config", command)...); err != nil {
		backupsFail(w, err)
		return
	}
	writeJSON(w, map[string]any{"success": true, "message": done})
}

// HandleSSHKey handles POST /backups/settings/ssh-key, opencli makes the key pair when there is none
func (b *BackupsV2) HandleSSHKey(w http.ResponseWriter, r *http.Request) {
	longStream(w, 2*time.Minute)
	ctx, cancel := context.WithTimeout(r.Context(), time.Minute)
	defer cancel()
	out, err := b.cli().Output(ctx, requestActor(r), nil, settingsArgs(r, "backups-config", "ssh-key")...)
	if err != nil {
		backupsFail(w, err)
		return
	}
	// only the public half leaves, whatever else is in the answer
	var key struct {
		Public string `json:"public_key"`
	}
	if json.Unmarshal(out, &key) != nil || key.Public == "" {
		backupsFail(w, backupsError("The public key could not be read."))
		return
	}
	writeJSON(w, map[string]string{"public_key": strings.TrimSpace(key.Public)})
}

// HandleSSHInstall handles POST /backups/settings/ssh-install, the password is used once and kept nowhere
func (b *BackupsV2) HandleSSHInstall(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Password string `json:"password"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1<<16)
	if !apiDecodeJSONBody(r, &body) || body.Password == "" || strings.ContainsAny(body.Password, "\x00\r\n") {
		writeJSONError(w, http.StatusBadRequest, "Enter the password of the backup server.")
		return
	}
	longStream(w, 3*time.Minute)
	stdin, err := json.Marshal(body)
	if err != nil {
		backupsFail(w, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	if _, err := b.cli().Output(ctx, requestActor(r), stdin, settingsArgs(r, "backups-config", "ssh-install")...); err != nil {
		backupsFail(w, err)
		return
	}
	writeJSON(w, map[string]any{"success": true, "message": "The key is installed and the login with it works."})
}

// backupsLookup is swapped in tests
var backupsLookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

var backupsReserved = func() []netip.Prefix {
	var out []netip.Prefix
	for _, p := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "198.18.0.0/15", "240.0.0.0/4", "64:ff9b::/96", "64:ff9b:1::/48", "2001::/32", "2002::/16"} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

// publicAddress is the address to connect to, so a reseller can't look around in the server's own network
func publicAddress(ctx context.Context, host string) (string, error) {
	ips, err := backupsLookup(ctx, host)
	if err != nil || len(ips) == 0 {
		return "", backupsError("The address of this server could not be found.")
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		bad := !ip.IsGlobalUnicast() || ip.IsPrivate()
		for _, p := range backupsReserved {
			bad = bad || p.Contains(ip)
		}
		if bad {
			return "", backupsError("Only the administrator can use a server in a private network.")
		}
	}
	return ips[0].Unmap().String(), nil
}

// HandleHostKey handles POST /backups/settings/host-key, it reads the SSH key of the backup server without logging in
func (b *BackupsV2) HandleHostKey(w http.ResponseWriter, r *http.Request) {
	activity.Describe(r.Context(), activityNothing)
	var body struct {
		Host string `json:"host"`
		Port string `json:"port"`
	}
	if !apiDecodeJSONBody(r, &body) {
		writeJSONError(w, http.StatusBadRequest, "Invalid JSON format")
		return
	}
	host, port := strings.Trim(strings.TrimSpace(body.Host), "[]"), strings.TrimSpace(body.Port)
	if port == "" {
		port = "22"
	}
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 || host == "" || strings.ContainsAny(host, " /@\r\n\t") {
		writeJSONError(w, http.StatusBadRequest, "Enter the server and a valid port.")
		return
	}
	longStream(w, time.Minute)
	if actingReseller(r) != "" {
		ip, err := publicAddress(r.Context(), host)
		if err != nil {
			backupsFail(w, err)
			return
		}
		host = ip
	}
	key, err := backupsFetchSSHHostKey(host, port, "backup")
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "The server did not answer over SSH.")
		return
	}
	writeJSON(w, map[string]string{"key": string(bytes.TrimSpace([]byte(key)))})
}
