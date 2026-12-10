// This file implements the ConfigServer Firewall (CSF) iframe wrapper,
// which shells out to csf.pl's own CGI-style web UI script and reinjects a
// CSRF token into its raw HTML output.
package handlers

import (
	"context"
	"encoding/json"
	"log"
	"mime"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/webtemplates"
)

// Firewall bundles the /configservercsf/iframe/ and /security/firewall
// handlers.
type Firewall struct {
	Sessions *auth.Manager
}

// CSFScriptPath is the hardcoded path to the csf.pl script.
var CSFScriptPath = "/usr/local/admin/modules/security/csf.pl"

// csfImagesDir holds csf.pl's own UI icons. DisplayUI.pm hardcodes the
// image src it emits as "/static/configservercsf/...", so that URL is
// fixed regardless of how it's served on this end -- this serves the
// directory directly instead of the old approach of symlinking it into
// the static/ dir at startup (see internal/bootstrap/housekeeping.go),
// which required static/ to stay a real directory rather than an
// embedded FS.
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

// firewallCommandAvailableRun / firewallCSFRun are injectable so tests
// never shell out to a real binary.
var firewallCommandAvailableRun = func(command string) bool {
	return exec.Command(command, "--version").Run() == nil
}

// firewallCSFRun invokes csf.pl. A non-zero exit is NOT treated as an
// error -- stdout is used regardless of exit code. Only a failure to even
// start the process (e.g. csf.pl missing) is treated as an error here.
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
	// csf.pl reads only the first line of the temp file, splits it on & and =
	// and URL-decodes each value, so the values must be encoded: raw editor
	// text with newlines was cut to its first line on save.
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
				// Quirk preserved here: a genuine failure to run csf.pl
				// (e.g. the script missing entirely) falls through to the
				// SAME generic "Unable to create csf UI temp file" message
				// used for actual temp-file errors, mislabeling the real
				// cause.
				output = "Unable to create csf UI temp file: " + runErr.Error()
			} else {
				output = out
			}
		}
	}

	// csf.pl's own UI (Sentinel::DisplayUI) renders many independent
	// <form> elements on a single page -- one per action button/row, not
	// just one for the whole page -- so the token must be injected into
	// every one of them, not just the first.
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

// smtpBlockState is what opencli email-smtp-block status --json prints
type smtpBlockState struct {
	Enabled    bool     `json:"enabled"`
	Ports      string   `json:"ports"`
	AllowUsers []string `json:"allow_users"`
}

var smtpBlockStatusRun = func(ctx context.Context) (smtpBlockState, error) {
	var st smtpBlockState
	out, err := exec.CommandContext(ctx, "opencli", "email-smtp-block", "status", "--json").Output()
	if err != nil {
		return st, err
	}
	err = json.Unmarshal(out, &st)
	return st, err
}

var smtpBlockSetRun = func(ctx context.Context, on bool) (string, error) {
	action := "off"
	if on {
		action = "on"
	}
	out, err := exec.CommandContext(ctx, "opencli", "email-smtp-block", action).CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// ServeFirewallSettings handles GET /security/firewall.
func (f *Firewall) ServeFirewallSettings(w http.ResponseWriter, r *http.Request) {
	if firewallCommandAvailableRun("csf") {
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		// older opencli has no email-smtp-block, the bar is just left out then
		st, err := smtpBlockStatusRun(ctx)
		data := map[string]interface{}{
			"CSRFToken":      csrf.Token(r),
			"SMTPBlockKnown": err == nil,
			"SMTPBlock":      st,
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

// HandleSMTPBlock handles POST /security/firewall/smtp-block, enabled=1 turns the outgoing port 25 block on
func (f *Firewall) HandleSMTPBlock(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	on := r.PostFormValue("enabled") == "1"
	// csf -r can take a while on a busy server
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Minute)
	defer cancel()
	out, err := smtpBlockSetRun(ctx, on)
	if err != nil {
		log.Printf("opencli email-smtp-block: %v: %s", err, out)
		msg := "Could not change the outgoing port 25 block."
		if out != "" {
			msg += " " + out
		}
		_ = auth.AddFlash(w, r, f.Sessions, msg, "error")
	} else if on {
		_ = auth.AddFlash(w, r, f.Sessions, "Outgoing port 25 is now blocked for every account. Websites can still send through the mail server, and on ports 465 and 587.", "success")
	} else {
		_ = auth.AddFlash(w, r, f.Sessions, "Outgoing port 25 is no longer blocked.", "success")
	}
	http.Redirect(w, r, "/security/firewall", http.StatusSeeOther)
}
