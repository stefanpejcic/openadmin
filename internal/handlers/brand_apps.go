package handlers

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"

	"openadmin/internal/config"
	"openadmin/internal/safefile"
)

// BrandAppsDir has the name and logos for Gavran and Golub, both containers mount it at /brand. brand.env says what is in it, opencli reads it for Golub
var BrandAppsDir = "/etc/openpanel/openpanel/brand-apps"

// both apps stop at the start when a logo is larger
const brandAppsMax = 512 << 10

var brandAppsClient = &http.Client{Timeout: 10 * time.Second}

var brandAppsFileRe = regexp.MustCompile(`^/brand/((?:logo|logo_dark|favicon)\.(?:png|jpg|webp|gif|svg))(?:\?.*)?$`)

// brandAppsKeys are the pictures, with their name in brand.env and in the settings of both apps
var brandAppsKeys = [][2]string{{"logo", "LOGO"}, {"logo_dark", "LOGO_DARK"}, {"favicon", "ICON"}}

// .ico comes only from a link, an upload in OpenAdmin takes the other ones
var brandAppsExts = append([]string{".ico"}, brandExts...)

// brandAppsLogo reads the picture behind one setting, an uploaded file or a link
func brandAppsLogo(key, value string) ([]byte, string, error) {
	var b []byte
	var err error
	if m := brandAppsFileRe.FindStringSubmatch(value); m != nil {
		b, err = os.ReadFile(filepath.Join(BrandDir, m[1]))
		if err != nil {
			return nil, "", errors.New("the uploaded file could not be read")
		}
	} else if strings.HasPrefix(value, "https://") || strings.HasPrefix(value, "http://") {
		res, gerr := brandAppsClient.Get(value)
		if gerr != nil {
			return nil, "", errors.New("the link could not be opened from this server")
		}
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode != http.StatusOK {
			return nil, "", fmt.Errorf("the link answered with status %d", res.StatusCode)
		}
		if b, err = io.ReadAll(io.LimitReader(res.Body, brandAppsMax+1)); err != nil {
			return nil, "", errors.New("the link could not be downloaded")
		}
	} else {
		return nil, "", errors.New("it is neither an uploaded file nor a full link")
	}
	if len(b) > brandAppsMax {
		return nil, "", errors.New("it is larger than 512 KB")
	}
	if key == "favicon" && bytes.HasPrefix(b, []byte("\x00\x00\x01\x00")) {
		return b, ".ico", nil
	}
	ext, err := brandImageExt(b)
	if err != nil || ext == ".gif" {
		return nil, "", errors.New("only PNG, JPEG, WebP and SVG work there")
	}
	return b, ext, nil
}

// brandKey is what Gavran and Golub depend on, an upload has the hash of the file in its address
func brandKey(cfg config.Data) string {
	return cfg.Get("DEFAULT", "brand_name", "") + "\n" + cfg.Get("DEFAULT", "logo", "") + "\n" + cfg.Get("DEFAULT", "logo_dark", "") + "\n" + cfg.Get("DEFAULT", "favicon", "")
}

func brandAppsName(name string) string {
	name = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, name)), " ")
	// 64 bytes is the limit of both apps, cut on a whole character
	for len(name) > 64 {
		r := []rune(name)
		name = strings.TrimSpace(string(r[:len(r)-1]))
	}
	return name
}

// prepareBrandApps copies the name and logos of the panel for Gavran and Golub, changed says if they have to be started again.
// A logo they can't use is left out and comes back as a warning
func prepareBrandApps(cfg config.Data) (changed bool, warnings []string, err error) {
	get := func(key string) string {
		return strings.TrimSpace(strings.Trim(strings.TrimSpace(cfg.Get("DEFAULT", key, "")), `"`))
	}
	env := "NAME=" + brandAppsName(get("brand_name")) + "\n"
	files := map[string][]byte{}
	for _, k := range brandAppsKeys {
		key, path := k[0], ""
		if v := get(key); v != "" {
			b, ext, lerr := brandAppsLogo(key, v)
			switch {
			case lerr != nil:
				warnings = append(warnings, fmt.Sprintf("%s is not used in Gavran and Golub, %s.", brandUploadLabels[key], lerr))
			case key == "logo_dark" && len(files) == 0:
				// they don't start with a dark logo alone
			default:
				files[key+ext], path = b, "/brand/"+key+ext
			}
		}
		env += k[1] + "=" + path + "\n"
	}
	old, rerr := os.ReadFile(filepath.Join(BrandAppsDir, "brand.env"))
	if rerr != nil && env == "NAME=\nLOGO=\nLOGO_DARK=\nICON=\n" {
		return false, warnings, nil
	}
	changed = string(old) != env
	if err := os.MkdirAll(BrandAppsDir, 0o755); err != nil {
		return false, warnings, err
	}
	for name, b := range files {
		path := filepath.Join(BrandAppsDir, name)
		if have, err := os.ReadFile(path); err == nil && string(have) == string(b) {
			continue
		}
		changed = true
		if err := safefile.Write(path, b, 0o644); err != nil {
			return false, warnings, err
		}
	}
	// an old logo is removed after brand.env stops pointing to it
	if err := safefile.Write(filepath.Join(BrandAppsDir, "brand.env"), []byte(env), 0o644); err != nil {
		return false, warnings, err
	}
	for _, k := range brandAppsKeys {
		for _, ext := range brandAppsExts {
			if _, ok := files[k[0]+ext]; !ok {
				_ = os.Remove(filepath.Join(BrandAppsDir, k[0]+ext))
			}
		}
	}
	return changed, warnings, nil
}

// serviceMounts is true when the service in a compose file mounts something at target
func serviceMounts(raw []byte, service, target string) bool {
	in, indent := false, 0
	for _, l := range strings.Split(string(raw), "\n") {
		text := strings.TrimSpace(l)
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		at := len(l) - len(strings.TrimLeft(l, " "))
		if in && at <= indent {
			return false
		}
		if !in && at > 0 && text == service+":" {
			in, indent = true, at
			continue
		}
		if in && strings.HasPrefix(text, "- ") && strings.Contains(text, ":"+target) {
			return true
		}
	}
	return false
}

// brandGavranEnv puts the name and logos in gavran.env, true when that changed something.
// Without the mount Gavran would not find the logo and not start, so then only the name goes in
func brandGavranEnv(compose []byte) (bool, error) {
	old, err := os.ReadFile(GavranEnvPath)
	if err != nil {
		return false, err
	}
	var keep []string
	for _, l := range strings.Split(strings.TrimRight(string(old), "\n"), "\n") {
		if !strings.HasPrefix(l, "GAVRAN_BRAND_NAME=") && !strings.HasPrefix(l, "GAVRAN_BRAND_LOGO") && !strings.HasPrefix(l, "GAVRAN_BRAND_ICON=") {
			keep = append(keep, l)
		}
	}
	brand, err := os.ReadFile(filepath.Join(BrandAppsDir, "brand.env"))
	if err != nil {
		// no branding from OpenAdmin, what an admin wrote by hand stays
		return false, nil
	}
	mounted := serviceMounts(compose, "gavran", "/brand")
	for _, l := range strings.Split(string(brand), "\n") {
		k, v, _ := strings.Cut(l, "=")
		if v != "" && (k == "NAME" || mounted) {
			keep = append(keep, "GAVRAN_BRAND_"+k+"="+v)
		}
	}
	env := strings.Join(keep, "\n") + "\n"
	if env == string(old) {
		return false, nil
	}
	return true, safefile.Write(GavranEnvPath, []byte(env), 0o600)
}

// brandWebmailClient is swapped in tests
var brandWebmailClient = runningWebmailClient

// syncBrandApps gives Gavran and Golub the name and logos of the panel, the ones that run start again only when something changed
func syncBrandApps(cfg config.Data) []string {
	changed, warnings, err := prepareBrandApps(cfg)
	if err != nil {
		log.Printf("BRAND - %v", err)
		return append(warnings, "The name and logo could not be saved for Gavran and Golub.")
	}
	if !changed {
		return warnings
	}
	gavranBackground(func() {
		gavranMu.Lock()
		defer gavranMu.Unlock()
		if hasModule(modulesEnabledList(ModulesConfigFilePath), "gavran") {
			if err := restartGavranBrand(); err != nil {
				log.Printf("BRAND - Gavran: %v", err)
			}
		}
		// opencli writes the name and logo in golub.env and puts the old container back when the new one doesn't start
		if brandWebmailClient() == "golub" {
			if out, err := gavranRun("opencli", "email-webmail", "client", "golub"); err != nil {
				log.Printf("BRAND - Golub: %s", strings.TrimSpace(out))
			}
		}
	})
	return warnings
}

// restartGavranBrand also covers a new picture under the same name, gavran.env is the same then
func restartGavranBrand() error {
	if out, err := gavranRun("podman", "rm", "-f", "--ignore", "gavran"); err != nil {
		return fmt.Errorf("stopping failed: %s", strings.TrimSpace(out))
	}
	return applyGavran(true)
}

// StartBrandApps covers servers that had a name or logo before the update
func StartBrandApps() {
	if _, err := os.Stat(filepath.Join(BrandAppsDir, "brand.env")); err == nil {
		return
	}
	go func(cfg config.Data) {
		for _, w := range syncBrandApps(cfg) {
			log.Printf("BRAND - %s", w)
		}
	}(config.Load(OpenpanelSettingsConfigPath))
}
