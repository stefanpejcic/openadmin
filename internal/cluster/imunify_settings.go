package cluster

// ImunifyAV's own settings go key by key from this list, limits by CPU and RAM, contacts, license and paths stay on their server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const (
	imunifyPrefix = "imunify:"
	// pins every ImunifyAV setting at once
	imunifySettingsPin = "imunify:settings"
)

// imunifySetting is what a value may be, a bool when both are empty
type imunifySetting struct {
	oneOf    []string
	min, max int64
}

var (
	yesNo    = imunifySetting{}
	scanSize = imunifySetting{min: 1, max: 1 << 30}

	imunifySettings = map[string]imunifySetting{
		"MALWARE_SCANNING.default_action":                  {oneOf: []string{"notify", "cleanup", "cleanup_on_schedule"}},
		"MALWARE_SCANNING.try_restore_from_backup_first":   yesNo,
		"MALWARE_SCANNING.notify_on_detect":                yesNo,
		"MALWARE_SCANNING.enable_scan_inotify":             yesNo,
		"MALWARE_SCANNING.optimize_realtime_scan":          yesNo,
		"MALWARE_SCANNING.enable_scan_modsec":              yesNo,
		"MALWARE_SCANNING.enable_scan_pure_ftpd":           yesNo,
		"MALWARE_SCANNING.sends_file_for_analysis":         yesNo,
		"MALWARE_SCANNING.cloud_assisted_scan":             yesNo,
		"MALWARE_SCANNING.rapid_scan":                      yesNo,
		"MALWARE_SCANNING.detect_elf":                      yesNo,
		"MALWARE_SCANNING.crontabs":                        yesNo,
		"MALWARE_SCANNING.detect_admin_tools":              yesNo,
		"MALWARE_SCANNING.prioritize_user_on_demand_scans": yesNo,
		"MALWARE_SCANNING.max_signature_size_to_scan":      scanSize,
		"MALWARE_SCANNING.max_cloudscan_size_to_scan":      scanSize,
		"MALWARE_SCANNING.max_mrs_upload_file":             scanSize,

		"MALWARE_SCAN_SCHEDULE.interval":     {oneOf: []string{"none", "day", "week", "month"}},
		"MALWARE_SCAN_SCHEDULE.hour":         {max: 23},
		"MALWARE_SCAN_SCHEDULE.day_of_week":  {max: 7},
		"MALWARE_SCAN_SCHEDULE.day_of_month": {min: 1, max: 31},

		"MALWARE_CLEANUP.trim_file_instead_of_removal": yesNo,
		"MALWARE_CLEANUP.keep_original_files_days":     {min: 1, max: 3650},
		"MALWARE_DATABASE_SCAN.enable":                 yesNo,

		"PERMISSIONS.support_form":                               yesNo,
		"PERMISSIONS.advisor":                                    yesNo,
		"PERMISSIONS.upgrade_button":                             yesNo,
		"PERMISSIONS.user_ignore_list":                           yesNo,
		"PERMISSIONS.allow_malware_scan":                         yesNo,
		"PERMISSIONS.user_override_malware_actions":              yesNo,
		"PERMISSIONS.allow_local_malware_ignore_list_management": yesNo,

		"ERROR_REPORTING.enable":      yesNo,
		"SEND_ADDITIONAL_DATA.enable": yesNo,
	}
)

func isImunifySetting(key string) bool {
	name, ok := strings.CutPrefix(key, imunifyPrefix)
	if !ok {
		return false
	}
	_, ok = imunifySettings[name]
	return ok
}

func isPinned(pinned []string, key string) bool {
	return hasString(pinned, key) || (isImunifySetting(key) && hasString(pinned, imunifySettingsPin)) || (isBackupsSetting(key) && hasString(pinned, backupsPin))
}

// parse turns the text of a value into what the agent takes, an error for anything a master shouldn't send
func (s imunifySetting) parse(v string) (any, error) {
	switch {
	case len(s.oneOf) > 0:
		if slices.Contains(s.oneOf, v) {
			return v, nil
		}
	case s.max > 0:
		if n, err := strconv.ParseInt(v, 10, 64); err == nil && n >= s.min && n <= s.max {
			return n, nil
		}
	case v == "true" || v == "false":
		return v == "true", nil
	}
	return nil, fmt.Errorf("%q is not allowed", v)
}

var imunifyConfigCache agentCache[map[string]string]

// readImunifySettings is the shared part of the config the agent uses, with its defaults filled in
func readImunifySettings() (map[string]string, error) {
	out, err := imunifyAgent("config", "show", "--json")
	if err != nil {
		return nil, err
	}
	var reply struct {
		Items map[string]map[string]any `json:"items"`
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	dec.UseNumber()
	if err := dec.Decode(&reply); err != nil || len(reply.Items) == 0 {
		return nil, errors.New("ImunifyAV sent unreadable settings")
	}
	values := map[string]string{}
	for name, s := range imunifySettings {
		section, key, _ := strings.Cut(name, ".")
		v := fmt.Sprint(reply.Items[section][key])
		if _, err := s.parse(v); err == nil {
			values[imunifyPrefix+name] = v
		}
	}
	return values, nil
}

// imunifySettingValues is not ok without ImunifyAV or when it doesn't answer
func imunifySettingValues() (map[string]string, bool) {
	if !imunifyInstalled() {
		return nil, false
	}
	return imunifyConfigCache.get(readImunifySettings)
}

// dropUnusableSettings leaves out settings the ImunifyAV here doesn't have and values it shouldn't get
func dropUnusableSettings(local, remote map[string]string) {
	for k, v := range remote {
		if !isImunifySetting(k) {
			continue
		}
		_, here := local[k]
		if _, err := imunifySettings[strings.TrimPrefix(k, imunifyPrefix)].parse(v); err != nil || !here {
			delete(remote, k)
		}
	}
}

// changeImunifySettings sends all of them in one update, the agent merges it into its config
func changeImunifySettings(values map[string]string) error {
	defer DropImunifyCache()
	update := map[string]map[string]any{}
	for k, v := range values {
		if !isImunifySetting(k) {
			return fmt.Errorf("refusing to set %q", k)
		}
		name := strings.TrimPrefix(k, imunifyPrefix)
		parsed, err := imunifySettings[name].parse(v)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		section, key, _ := strings.Cut(name, ".")
		if update[section] == nil {
			update[section] = map[string]any{}
		}
		update[section][key] = parsed
	}
	raw, err := json.Marshal(update)
	if err != nil {
		return err
	}
	_, err = imunifyAgent("config", "update", string(raw))
	return err
}
