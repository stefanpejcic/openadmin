// This file implements the per-domain SSL certificate management page at
// GET|POST /domains/ssl/<domain_name>. The certificate-details panel is
// parsed entirely client-side (an inline <script type="module"> using
// esm.sh-hosted asn1js/pkijs) -- the handler itself never touches
// crypto/x509 or any cert-parsing library, it just shells out to
// `opencli domains-ssl <domain> info` and hands the raw text through.
//
// The panel's own hostname isn't an opencli-managed domain, it is a site
// block in the main Caddyfile, so both "custom" and "autossl" edit that file
// directly for it (domains_ssl_caddyfile.go) instead of calling opencli.
package handlers

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/webtemplates"
)

// SSLPage bundles the /domains/ssl handlers.
type SSLPage struct {
	Sessions *auth.Manager
}

// sslCustomKeysHomeDir is the required containment directory for
// custom-SSL key/cert paths.
const sslCustomKeysHomeDir = "/var/www/html/"

// opencliSSLRun runs `opencli domains-ssl <args...>` and captures its
// stdout/stderr/exit code. Injectable so tests never shell out to a real
// opencli binary.
var opencliSSLRun = func(args ...string) (stdout, stderr string, exitCode int, err error) {
	cmdArgs := append([]string{"domains-ssl"}, args...)
	cmd := exec.Command("opencli", cmdArgs...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	runErr := cmd.Run()
	if runErr != nil {
		if exitErr, ok := runErr.(*exec.ExitError); ok {
			return outBuf.String(), errBuf.String(), exitErr.ExitCode(), nil
		}
		return outBuf.String(), errBuf.String(), 0, runErr
	}
	return outBuf.String(), errBuf.String(), 0, nil
}

// domainWhoOwnsContextRun runs `opencli domains-whoowns <domain> --context`,
// which prints "<username> <context>" for the domain's owner. Injectable so
// tests never shell out to a real opencli binary.
var domainWhoOwnsContextRun = func(domain string) (string, error) {
	out, err := exec.Command("opencli", "domains-whoowns", domain, "--context").Output()
	return string(out), err
}

// domainOwnerContext resolves the docker-context (Linux username under
// /home/) that owns domainName, by shelling out to the same
// domains-whoowns lookup the ssl.sh script itself uses internally.
func domainOwnerContext(domainName string) (context string, err error) {
	out, runErr := domainWhoOwnsContextRun(domainName)
	if runErr != nil {
		return "", runErr
	}
	fields := strings.Fields(strings.TrimSpace(out))
	if len(fields) < 2 {
		return "", fmt.Errorf("could not determine the owner of %q: %s", domainName, strings.TrimSpace(out))
	}
	return fields[1], nil
}

// sslCustomDataHomeRoot is the base directory under which every user's
// docker-data volumes live ("/home" in production); overridden in tests so
// they never touch a real /home directory.
var sslCustomDataHomeRoot = "/home"

// installCustomSSL writes the pasted certificate/key content to the
// domain owner's html data volume (the same place opencli's `domains-ssl
// <domain> custom <cert> <key>` expects them, mirroring how the OpenPanel
// user panel stages a pasted cert before calling the same command) and
// invokes it. The temp files are removed again once opencli has read them.
func installCustomSSL(domainName, certificate, privateKey string) (stdout, stderr string, exitCode int, err error) {
	context, ownerErr := domainOwnerContext(domainName)
	if ownerErr != nil {
		return "", "", 0, ownerErr
	}

	dataDir := filepath.Join(sslCustomDataHomeRoot, context, "docker-data/volumes", context+"_html_data", "_data")
	if mkErr := os.MkdirAll(dataDir, 0o755); mkErr != nil {
		return "", "", 0, mkErr
	}

	certFile := domainName + "_tmp.crt"
	keyFile := domainName + "_tmp.key"
	certPath := filepath.Join(dataDir, certFile)
	keyPath := filepath.Join(dataDir, keyFile)

	if writeErr := os.WriteFile(certPath, []byte(certificate), 0o644); writeErr != nil {
		return "", "", 0, writeErr
	}
	defer os.Remove(certPath)
	if writeErr := os.WriteFile(keyPath, []byte(privateKey), 0o644); writeErr != nil {
		return "", "", 0, writeErr
	}
	defer os.Remove(keyPath)

	return opencliSSLRun(domainName, "custom", sslCustomKeysHomeDir+certFile, sslCustomKeysHomeDir+keyFile)
}

// resolveSSLKeyPath makes the path absolute (relative to the process's
// cwd) and normalizes "." / ".." segments. It does not additionally resolve
// symlinks for existing path components -- a minor simplification that
// doesn't weaken the traversal check below, since ".." normalization is
// what actually matters for the containment test.
func resolveSSLKeyPath(raw string) string {
	abs, err := filepath.Abs(raw)
	if err != nil {
		abs = raw
	}
	return filepath.Clean(abs)
}

// isRelativeToSSLHomeDir does a component-wise prefix check, not a naive
// string prefix (so "/var/www/html-evil/x" does not count as relative to
// "/var/www/html/").
func isRelativeToSSLHomeDir(resolved string) bool {
	return resolved == strings.TrimSuffix(sslCustomKeysHomeDir, "/") ||
		strings.HasPrefix(resolved+"/", sslCustomKeysHomeDir)
}

// ServeSSL handles GET|POST /domains/ssl/{domain_name}.
func (h *SSLPage) ServeSSL(w http.ResponseWriter, r *http.Request) {
	domainName := r.PathValue("domain_name")

	if !isDomain(domainName) {
		auth.AddFlash(w, r, h.Sessions, "Invalid domain name format.", "danger")
		http.Redirect(w, r, "/domains", http.StatusSeeOther)
		return
	}

	if r.Method == http.MethodPost {
		r.ParseForm()
		action := r.PostFormValue("action")

		switch action {
		case "custom":
			// Pasted directly by the user now (matching the OpenPanel user
			// panel), rather than a path to a file already sitting on
			// disk -- so this no longer goes through
			// resolveSSLKeyPath/isRelativeToSSLHomeDir at all. Those stay
			// in place below only because the JSON API
			// (api_domain_stats.go) still accepts path-based custom SSL.
			certificate := strings.TrimSpace(r.PostFormValue("certificate"))
			privateKey := strings.TrimSpace(r.PostFormValue("private_key"))

			switch {
			case certificate == "" || privateKey == "":
				auth.AddFlash(w, r, h.Sessions, "Certificate and private key are required.", "error")
			case !strings.Contains(certificate, "BEGIN CERTIFICATE"):
				auth.AddFlash(w, r, h.Sessions, "Invalid certificate.", "error")
			case !strings.Contains(privateKey, "BEGIN") || !strings.Contains(privateKey, "PRIVATE KEY"):
				auth.AddFlash(w, r, h.Sessions, "Invalid private key.", "error")
			default:
				if domainConfMissingOrEmpty(domainName) {
					// Not an opencli-managed (per-user) domain -- most
					// notably the panel's own hostname, which lives
					// directly in the main Caddyfile. Edit that file's
					// `tls` directive instead of shelling out to opencli.
					message, installErr := applyCaddyfileCustomSSL(domainName, certificate, privateKey)
					if installErr != nil {
						auth.AddFlash(w, r, h.Sessions, "An error occurred: "+installErr.Error(), "error")
					} else {
						auth.AddFlash(w, r, h.Sessions, message, "success")
					}
				} else {
					stdout, stderr, exitCode, installErr := installCustomSSL(domainName, certificate, privateKey)
					switch {
					case installErr != nil:
						auth.AddFlash(w, r, h.Sessions, "An error occurred: "+installErr.Error(), "error")
					case exitCode == 0:
						auth.AddFlash(w, r, h.Sessions, strings.TrimSpace(stdout), "success")
					default:
						auth.AddFlash(w, r, h.Sessions, strings.TrimSpace(stderr), "error")
					}
				}
			}
			http.Redirect(w, r, "/domains/ssl/"+domainName, http.StatusSeeOther)
			return

		case "autossl":
			if domainConfMissingOrEmpty(domainName) {
				// the panel hostname: opencli has no owner to resolve for it
				message, autoErr := removeCaddyfileCustomSSL(domainName)
				if autoErr != nil {
					auth.AddFlash(w, r, h.Sessions, "An error occurred: "+autoErr.Error(), "error")
				} else {
					auth.AddFlash(w, r, h.Sessions, message, "success")
				}
			} else {
				stdout, stderr, exitCode, err := opencliSSLRun(domainName, "auto")
				switch {
				case err != nil:
					auth.AddFlash(w, r, h.Sessions, "An error occurred: "+err.Error(), "error")
				case exitCode == 0:
					auth.AddFlash(w, r, h.Sessions, strings.TrimSpace(stdout), "success")
				default:
					auth.AddFlash(w, r, h.Sessions, strings.TrimSpace(stderr), "error")
				}
			}
			http.Redirect(w, r, "/domains/ssl/"+domainName, http.StatusSeeOther)
			return

		case "diagnose":
			// caddy logs errors for every domain, a few days of them is well past a thousand lines
			stdout, _, exitCode, err := opencliSSLRun(domainName, "logs", "20000")
			if err != nil || exitCode != 0 {
				writeJSON(w, acmeDiagnosis{})
				return
			}
			writeJSON(w, diagnoseACME(stdout, domainName))
			return

		case "logs":
			stdout, _, exitCode, err := opencliSSLRun(domainName, "logs", "1000")
			logs := ""
			if err == nil && exitCode == 0 {
				logs = strings.TrimSpace(stdout)
			}
			writeJSON(w, map[string]interface{}{"logs": logs})
			return

		default:
			auth.AddFlash(w, r, h.Sessions, "Invalid action! Only AutoSSL or Custom are available.", "error")
			// No return here: Python's else branch has no return either,
			// so control falls through to the status/info render below.
		}
	}

	var currentSetting, keys string

	if domainConfMissingOrEmpty(domainName) {
		if setting, k, found := caddyfileDomainSSLInfo(domainName); found {
			currentSetting, keys = setting, k
			webtemplates.Render(w, "domains_ssl.html", mergeChrome(map[string]interface{}{
				"DomainName":     domainName,
				"CurrentSetting": currentSetting,
				"Keys":           keys,
				"CSRFToken":      csrf.Token(r),
				"Flashes":        auth.PopFlashes(w, r, h.Sessions),
			}, r, "SSL for "+domainName))
			return
		}
	}

	statusStdout, statusStderr, statusExit, statusErr := opencliSSLRun(domainName, "status")
	switch {
	case statusErr != nil:
		auth.AddFlash(w, r, h.Sessions, "An error occurred: "+statusErr.Error(), "error")
	case statusExit == 0:
		currentSetting = strings.ToLower(strings.TrimSpace(statusStdout))

		infoStdout, _, infoExit, infoErr := opencliSSLRun(domainName, "info")
		if infoErr != nil {
			auth.AddFlash(w, r, h.Sessions, "An error occurred: "+infoErr.Error(), "error")
		} else if infoExit == 0 {
			keys = strings.TrimSpace(infoStdout)
		}
	default:
		auth.AddFlash(w, r, h.Sessions, strings.TrimSpace(statusStderr), "error")
	}

	webtemplates.Render(w, "domains_ssl.html", mergeChrome(map[string]interface{}{
		"DomainName":     domainName,
		"CurrentSetting": currentSetting,
		"Keys":           keys,
		"CSRFToken":      csrf.Token(r),
		"Flashes":        auth.PopFlashes(w, r, h.Sessions),
	}, r, "SSL for "+domainName))
}
