// the panel's own hostname isn't an opencli domain, its certificate is edited in the main Caddyfile by domains_ssl_caddyfile.go

package handlers

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/webtemplates"
)

// SSLPage bundles the /domains/ssl handlers.
type SSLPage struct {
	Sessions *auth.Manager
}

// custom SSL key and cert paths must be inside this dir
const sslCustomKeysHomeDir = "/var/www/html/"

// runs opencli domains-ssl and captures output and exit code, swapped in tests
var opencliSSLRun = func(args ...string) (stdout, stderr string, exitCode int, err error) {
	cmd := openCLICommand(afterActor(args, "opencli", "domains-ssl")...)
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

// opencli domains-whoowns <domain> --context prints "<username> <context>", swapped in tests
var domainWhoOwnsContextRun = func(domain string) (string, error) {
	out, err := exec.Command("opencli", "domains-whoowns", domain, "--context").Output()
	return string(out), err
}

// domainOwnerContext is the context that owns domainName, same whoowns lookup ssl.sh uses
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

// "/home" in production, tests point it elsewhere
var sslCustomDataHomeRoot = "/home"

// installCustomSSL writes the pasted cert and key into the owner's html volume where opencli domains-ssl custom expects them, like the user panel does, and removes them after
func installCustomSSL(r *http.Request, domainName, certificate, privateKey string) (stdout, stderr string, exitCode int, err error) {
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
	root, rootErr := openHomeDir(dataDir)
	if rootErr != nil {
		return "", "", 0, rootErr
	}
	defer func() { _ = root.Close() }()

	if writeErr := writeRootFile(root, certFile, []byte(certificate)); writeErr != nil {
		return "", "", 0, writeErr
	}
	defer func() { _ = root.Remove(certFile) }()
	if writeErr := writeRootFile(root, keyFile, []byte(privateKey)); writeErr != nil {
		return "", "", 0, writeErr
	}
	defer func() { _ = root.Remove(keyFile) }()

	return opencliSSLRun(by(r, domainName, "custom", sslCustomKeysHomeDir+certFile, sslCustomKeysHomeDir+keyFile)...)
}

// resolveSSLKeyPath makes the path absolute and cleans . and .., no symlink resolving but .. is what matters for the check below
func resolveSSLKeyPath(raw string) string {
	abs, err := filepath.Abs(raw)
	if err != nil {
		abs = raw
	}
	return filepath.Clean(abs)
}

// component-wise prefix so /var/www/html-evil/x doesn't count as inside /var/www/html/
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
			// pasted now like the user panel does instead of a path on disk, the path helpers stay only for the JSON API's path-based custom SSL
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
					// not a per-user opencli domain, usually the panel hostname in the main Caddyfile, so edit its tls directive directly
					message, installErr := applyCaddyfileCustomSSL(domainName, certificate, privateKey)
					if installErr != nil {
						auth.AddFlash(w, r, h.Sessions, "An error occurred: "+installErr.Error(), "error")
					} else {
						auth.AddFlash(w, r, h.Sessions, message, "success")
					}
				} else {
					stdout, stderr, exitCode, installErr := installCustomSSL(r, domainName, certificate, privateKey)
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
				stdout, stderr, exitCode, err := opencliSSLRun(by(r, domainName, "auto")...)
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
			// no return, the page is shown again
		}
	}

	var currentSetting, keys string

	if domainConfMissingOrEmpty(domainName) {
		if setting, k, found := caddyfileDomainSSLInfo(domainName); found {
			currentSetting, keys = setting, k
			files, leaf := splitCertFiles(keys)
			webtemplates.Render(w, "domains_ssl.html", mergeChrome(map[string]interface{}{
				"DomainName":     domainName,
				"CurrentSetting": currentSetting,
				"Keys":           keys,
				"Files":          files,
				"Cert":           describeCert(leaf, time.Now()),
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

	files, leaf := splitCertFiles(keys)
	webtemplates.Render(w, "domains_ssl.html", mergeChrome(map[string]interface{}{
		"DomainName":     domainName,
		"CurrentSetting": currentSetting,
		"Keys":           keys,
		"Files":          files,
		"Cert":           describeCert(leaf, time.Now()),
		"CSRFToken":      csrf.Token(r),
		"Flashes":        auth.PopFlashes(w, r, h.Sessions),
	}, r, "SSL for "+domainName))
}
