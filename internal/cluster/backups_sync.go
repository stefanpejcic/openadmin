package cluster

// The admin's account backup settings as a sync group of their own. Accounts, keys and what resellers set never go along

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"time"
)

const (
	GroupBackups = "backups"

	backupsPrefix = "backups:"
	// pins all of them at once
	backupsPin        = "backups:settings"
	backupsBackupName = "backups-settings.json"
)

// BackupsSettingsPath is what opencli backups-config saves, it's read here because "get" hides the passwords
var BackupsSettingsPath = "/etc/openpanel/backups/v2/admin.json"

// backupsKeys go one by one, a destination only as a whole
var backupsKeys = []string{
	"enabled", "destination", "schedule", "retention", "include", "exclude", "iexclude", "exclude_regexp", "skip_if_unchanged", "prune", "check", "limits", "notify",
}

// these values of a destination may be shown, anything else is treated as a secret
var backupsShown = []string{
	"AWS_S3_BUCKET_NAME", "AWS_S3_PATH", "AWS_ENDPOINT", "AWS_ENDPOINT_PROTO", "AWS_ENDPOINT_INSECURE", "AWS_STORAGE_CLASS",
	"WEBDAV_URL", "WEBDAV_PATH", "WEBDAV_USERNAME", "WEBDAV_URL_INSECURE",
	"SSH_HOST_NAME", "SSH_PORT", "SSH_REMOTE_PATH", "SSH_USER",
	"AZURE_STORAGE_ACCOUNT_NAME", "AZURE_STORAGE_CONTAINER_NAME", "AZURE_STORAGE_ENDPOINT", "AZURE_STORAGE_ACCESS_TIER",
	"DROPBOX_REMOTE_PATH", "LOCAL_PATH", "B2_BUCKET", "B2_PATH", "GCS_BUCKET", "GCS_PATH",
}

func isBackupsSetting(key string) bool {
	name, ok := strings.CutPrefix(key, backupsPrefix)
	return ok && slices.Contains(backupsKeys, name)
}

// backupsValues are the saved settings, nothing before they are saved for the first time
func backupsValues() map[string]string {
	raw, err := os.ReadFile(BackupsSettingsPath)
	if err != nil {
		return nil
	}
	var all map[string]any
	if json.Unmarshal(raw, &all) != nil {
		return nil
	}
	values := map[string]string{}
	for _, k := range backupsKeys {
		v, ok := all[k]
		if !ok || v == nil {
			continue
		}
		if b, err := json.Marshal(v); err == nil {
			values[backupsPrefix+k] = string(b)
		}
	}
	return values
}

// changeBackups puts values over what is saved here and lets opencli check and save all of it
func (m *Manager) changeBackups(values map[string]string) error {
	all := map[string]json.RawMessage{}
	for k, v := range backupsValues() {
		all[strings.TrimPrefix(k, backupsPrefix)] = json.RawMessage(v)
	}
	for k, v := range values {
		if !isBackupsSetting(k) {
			return fmt.Errorf("refusing to set %q", k)
		}
		if !json.Valid([]byte(v)) {
			return errors.New("the master sent unreadable settings")
		}
		all[strings.TrimPrefix(k, backupsPrefix)] = json.RawMessage(v)
	}
	raw, err := json.Marshal(all)
	if err != nil {
		return errors.New("the settings could not be read")
	}
	_, err = m.backupsRun(time.Minute, raw, "backups-config", "set", "--json")
	return err
}

// maskBackups makes both sides of a change fit to show
func maskBackups(c *Change) {
	switch c.Key {
	case backupsPrefix + "destination":
		was, now := destinationValues(c.Old), destinationValues(c.New)
		c.Old, c.New = showDestination(was, nil), showDestination(now, was)
	case backupsPrefix + "notify":
		was, now := c.Old, c.New
		c.Old, c.New = showNotify(c.Old), showNotify(c.New)
		if c.Old == c.New && was != now {
			c.New += " (changed)"
		}
	}
}

type backupsDestination struct {
	Type   string            `json:"type"`
	Values map[string]string `json:"values"`
}

func destinationValues(v string) *backupsDestination {
	var d backupsDestination
	if v == "" || json.Unmarshal([]byte(v), &d) != nil {
		return nil
	}
	return &d
}

func showDestination(d, before *backupsDestination) string {
	if d == nil {
		return ""
	}
	if d.Type == "" {
		return "none"
	}
	parts := []string{}
	for k, v := range d.Values {
		switch {
		case v == "":
			continue
		case !slices.Contains(backupsShown, k):
			changed := before != nil && before.Type == d.Type && before.Values[k] != v
			if v = "********"; changed {
				v += " (changed)"
			}
		case strings.Contains(v, "://"):
			if u, err := url.Parse(v); err != nil {
				v = "********"
			} else {
				u.User, u.RawQuery = nil, ""
				v = u.String()
			}
		}
		parts = append(parts, k+"="+v)
	}
	slices.Sort(parts)
	return strings.Join(append([]string{d.Type}, parts...), ", ")
}

func showNotify(v string) string {
	var n struct {
		URLs  []string `json:"urls"`
		Level string   `json:"level"`
	}
	if v == "" || json.Unmarshal([]byte(v), &n) != nil {
		return ""
	}
	parts := []string{n.Level}
	for _, u := range n.URLs {
		scheme, _, _ := strings.Cut(u, "://")
		if len(scheme) > 20 {
			scheme = "address"
		}
		parts = append(parts, scheme+"://********")
	}
	return strings.Join(parts, ", ")
}

// undoBackups puts back the settings from before a sync, they were never saved when there are none
func (m *Manager) undoBackups(dir string) error {
	raw, err := os.ReadFile(dir + "/" + backupsBackupName)
	if err != nil {
		return nil //nolint:nilerr // this sync didn't change them
	}
	var was map[string]string
	if json.Unmarshal(raw, &was) != nil {
		return errors.New("other settings are restored, but the account backup settings could not be read")
	}
	all := map[string]json.RawMessage{}
	for k, v := range was {
		if isBackupsSetting(k) {
			all[strings.TrimPrefix(k, backupsPrefix)] = json.RawMessage(v)
		}
	}
	if raw, err = json.Marshal(all); err == nil {
		_, err = m.backupsRun(time.Minute, raw, "backups-config", "set", "--json")
	}
	if err != nil {
		return fmt.Errorf("other settings are restored, but the account backup settings failed: %w", err)
	}
	return nil
}
