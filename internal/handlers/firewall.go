// This file implements the ConfigServer Firewall (CSF) iframe wrapper,
// which shells out to csf.pl's own CGI-style web UI script and reinjects a
// CSRF token into its raw HTML output.
package handlers

import (
	"log"
	"mime"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/webtemplates"
)

// Firewall holds the CSF iframe and /security/firewall handlers
type Firewall struct {
	Sessions *auth.Manager
}

// CSFScriptPath is the hardcoded path to the csf.pl script.
var CSFScriptPath = "/usr/local/admin/modules/security/csf.pl"

// csf.pl's icons, DisplayUI.pm hardcodes /static/configservercsf/... so we serve the dir there directly instead of symlinking into static/ like before
var csfImagesDir = "/etc/csf/ui/images"

// ServeCSFImages handles GET /static/configservercsf/{filename...}.
func (f *Firewall) ServeCSFImages(w http.ResponseWriter, r *http.Request) {
	filename := r.PathValue("filename")
	filePath, ok := safeJoinOr400(csfImagesDir, filename)
	if !ok {
		http.NotFound(w, r)
		return
	}
	info, err := os.Stat(filePath)
	if err != nil || info.IsDir() {
		http.NotFound(w, r)
		return
	}

	mimeType := mime.TypeByExtension(filepath.Ext(filePath))
	if mimeType == "" {
		mimeType = "application/octet-stream"
	}
	w.Header().Set("Content-Type", mimeType)
	http.ServeFile(w, r, filePath)
}

// a PATH lookup, csf --version starts perl and takes half a second, swapped in tests
var firewallCommandAvailableRun = func(command string) bool {
	_, err := exec.LookPath(command)
	return err == nil
}

// stdout is used whatever the exit code, only failing to start csf.pl is an error
var firewallCSFRun = func(tmpFile string) (string, error) {
	cmd := exec.Command(CSFScriptPath, tmpFile)
	out, err := cmd.Output()
	if _, ok := err.(*exec.ExitError); ok {
		return string(out), nil
	}
	return string(out), err
}

// ServeCSFIframe handles GET/POST /configservercsf/iframe/.
func (f *Firewall) ServeCSFIframe(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()

	src := r.PostForm
	if r.Method == http.MethodGet {
		src = r.URL.Query()
	}
	vals := url.Values{}
	for k, v := range src {
		if k == "csrf_token" || len(v) == 0 {
			continue
		}
		vals.Set(k, v[0])
	}
	// csf.pl reads the first line only, splits on & and = and URL-decodes, so encode or multi-line editor text gets cut on save
	qs := vals.Encode()

	var output string
	tmp, err := os.CreateTemp("", "csf-ui-")
	if err != nil {
		output = "Unable to create csf UI temp file: " + err.Error()
	} else {
		tmpName := tmp.Name()
		_, writeErr := tmp.WriteString(qs)
		tmp.Close()
		defer func() { _ = os.Remove(tmpName) }()

		if writeErr != nil {
			output = "Unable to create csf UI temp file: " + writeErr.Error()
		} else {
			out, runErr := firewallCSFRun(tmpName)
			if runErr != nil {
				// failing to run csf.pl shows the same "Unable to create csf UI temp file" text as a temp file error, old quirk kept
				output = "Unable to create csf UI temp file: " + runErr.Error()
			} else {
				output = out
			}
		}
	}

	// csf.pl renders lots of separate forms, one per button or row, so every one needs the token
	token := `<input type="hidden" name="csrf_token" value="` + csrf.Token(r) + `">`
	var b strings.Builder
	rest := output
	for {
		idx := strings.Index(rest, "<form")
		if idx == -1 {
			b.WriteString(rest)
			break
		}
		end := strings.Index(rest[idx:], ">")
		if end == -1 {
			b.WriteString(rest)
			break
		}
		insertAt := idx + end + 1
		b.WriteString(rest[:insertAt])
		b.WriteString(token)
		rest = rest[insertAt:]
	}
	output = b.String()

	w.Write([]byte(output))
}

// ServeFirewallSettings handles GET /security/firewall.
func (f *Firewall) ServeFirewallSettings(w http.ResponseWriter, r *http.Request) {
	if firewallCommandAvailableRun("csf") {
		data := map[string]interface{}{
			"CSRFToken": csrf.Token(r),
		}
		if f.Sessions != nil {
			data["Flashes"] = auth.PopFlashes(w, r, f.Sessions)
		}
		_ = webtemplates.Render(w, "security_csf.html", mergeChrome(data, r, "ConfigServer Firewall"))
		return
	}
	// not installed is a normal state here, so it gets its own page instead of the 404 error page
	if err := webtemplates.Render(w, "security_csf_not_installed.html", mergeChrome(map[string]interface{}{}, r, "Firewall (Not Installed)")); err != nil {
		log.Printf("render security_csf_not_installed.html: %v", err)
	}
}
