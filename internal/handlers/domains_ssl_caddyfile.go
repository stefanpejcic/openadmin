// This file implements a fallback for the /domains/ssl/<domain_name> page
// (domains_ssl.go): domains that aren't an OpenPanel hosting user's domain
// -- most notably the panel's own hostname, configured directly as a site
// block in the main Caddyfile rather than a per-domain conf file under
// CaddyDomainsConfDir -- have no owner for `opencli domains-ssl` to resolve,
// so that command can't be used for them. When the per-domain conf file is
// missing or empty, ServeSSL looks for a matching site block in the main
// Caddyfile instead, and if found, reads/writes its `tls` directive
// directly rather than shelling out to opencli.
package handlers

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// vars so tests can use scratch files, separate from autologinCaddyfilePath on purpose since the callers cache differently
var (
	sslMainCaddyfilePath = "/etc/openpanel/caddy/Caddyfile"
	sslCustomCaddySSLDir = "/etc/openpanel/caddy/ssl/custom"
	// where caddy keeps the certs it issues itself
	sslCaddyStorageDir = "/etc/openpanel/caddy/ssl"
)

// domainConfMissingOrEmpty is true when the domain has no or an empty Caddy conf, so opencli doesn't manage it
func domainConfMissingOrEmpty(domainName string) bool {
	info, err := os.Stat(filepath.Join(CaddyDomainsConfDir, domainName+".conf"))
	if err != nil {
		return true
	}
	return info.Size() == 0
}

// caddyBlockMatch is a top-level site block whose addresses include the domain
type caddyBlockMatch struct {
	headerLine, closeLine int
	scheme                string // "", "http", or "https" ("" = bare, both schemes)
}

// caddyAddressHost splits a site address into host and scheme and drops :<port>
func caddyAddressHost(addr string) (host, scheme string) {
	addr = strings.TrimSpace(addr)
	switch {
	case strings.HasPrefix(addr, "https://"):
		scheme = "https"
		addr = addr[len("https://"):]
	case strings.HasPrefix(addr, "http://"):
		scheme = "http"
		addr = addr[len("http://"):]
	}
	if idx := strings.LastIndex(addr, ":"); idx != -1 {
		if _, err := strconv.Atoi(addr[idx+1:]); err == nil {
			addr = addr[:idx]
		}
	}
	return addr, scheme
}

// findCaddyfileDomainBlocks finds top-level site blocks listing domainName, tracks brace depth so route, tls, the global options and such never look like a new block
func findCaddyfileDomainBlocks(lines []string, domainName string) []caddyBlockMatch {
	depth := 0
	type pending struct {
		headerLine int
		addrPart   string
	}
	var cur *pending
	var matches []caddyBlockMatch

	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if depth == 0 && !strings.HasPrefix(line, "#") {
			if idx := strings.LastIndex(line, "{"); idx >= 0 {
				cur = &pending{headerLine: i, addrPart: strings.TrimSpace(line[:idx])}
			}
		}
		depth += strings.Count(line, "{") - strings.Count(line, "}")
		if depth == 0 && cur != nil {
			if cur.addrPart != "" {
				for _, tok := range strings.Split(cur.addrPart, ",") {
					host, scheme := caddyAddressHost(tok)
					if host == domainName {
						matches = append(matches, caddyBlockMatch{headerLine: cur.headerLine, closeLine: i, scheme: scheme})
						break
					}
				}
			}
			cur = nil
		}
	}
	return matches
}

// prefer a block that serves TLS, bare or https://, over an http:// only copy since that's where tls goes
func pickCaddyfileBlockForTLS(matches []caddyBlockMatch) (caddyBlockMatch, bool) {
	for _, m := range matches {
		if m.scheme != "http" {
			return m, true
		}
	}
	if len(matches) > 0 {
		return matches[0], true
	}
	return caddyBlockMatch{}, false
}

// tlsDirective is a tls line or tls { } block directly in a site block
type tlsDirective struct {
	startLine, endLine int
	indent             string
}

func findTLSDirective(lines []string, bodyStart, bodyEnd int) (tlsDirective, bool) {
	depth := 0
	for i := bodyStart; i <= bodyEnd && i < len(lines); i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		if depth == 0 && (trimmed == "tls" || strings.HasPrefix(trimmed, "tls ") || strings.HasPrefix(trimmed, "tls{")) {
			indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
			if strings.HasSuffix(trimmed, "{") {
				d := 1
				j := i
				for j < bodyEnd && d > 0 {
					j++
					d += strings.Count(lines[j], "{") - strings.Count(lines[j], "}")
				}
				return tlsDirective{startLine: i, endLine: j, indent: indent}, true
			}
			return tlsDirective{startLine: i, endLine: i, indent: indent}, true
		}
		depth += strings.Count(line, "{") - strings.Count(line, "}")
	}
	return tlsDirective{}, false
}

// inferCaddyBlockIndent takes the indent of the block's first non-blank line, or a default
func inferCaddyBlockIndent(lines []string, bodyStart, bodyEnd int) string {
	for i := bodyStart; i <= bodyEnd && i < len(lines); i++ {
		trimmed := strings.TrimLeft(lines[i], " \t")
		if trimmed == "" {
			continue
		}
		return lines[i][:len(lines[i])-len(trimmed)]
	}
	return "    "
}

// setCaddyfileCustomTLS replaces or adds the tls <cert> <key> line in block and returns the whole file
func setCaddyfileCustomTLS(lines []string, block caddyBlockMatch, certPath, keyPath string) []string {
	if dir, ok := findTLSDirective(lines, block.headerLine+1, block.closeLine-1); ok {
		newLine := dir.indent + "tls " + certPath + " " + keyPath
		result := make([]string, 0, len(lines))
		result = append(result, lines[:dir.startLine]...)
		result = append(result, newLine)
		result = append(result, lines[dir.endLine+1:]...)
		return result
	}

	indent := inferCaddyBlockIndent(lines, block.headerLine+1, block.closeLine-1)
	newLine := indent + "tls " + certPath + " " + keyPath
	result := make([]string, 0, len(lines)+1)
	result = append(result, lines[:block.closeLine]...)
	result = append(result, newLine)
	result = append(result, lines[block.closeLine:]...)
	return result
}

// caddyfileDomainSSLInfo is what opencli domains-ssl status/info would say, but for a domain in the main Caddyfile, found is false when there's no block for it at all
func caddyfileDomainSSLInfo(domainName string) (currentSetting, keys string, found bool) {
	content, err := os.ReadFile(sslMainCaddyfilePath)
	if err != nil {
		return "", "", false
	}
	lines := strings.Split(string(content), "\n")
	block, ok := pickCaddyfileBlockForTLS(findCaddyfileDomainBlocks(lines, domainName))
	if !ok {
		return "", "", false
	}

	dir, hasTLS := findTLSDirective(lines, block.headerLine+1, block.closeLine-1)
	if !hasTLS {
		return "autossl", caddyAutoCertKeys(domainName), true
	}

	if dir.startLine == dir.endLine {
		fields := strings.Fields(strings.TrimSpace(lines[dir.startLine]))
		if len(fields) == 3 {
			certBytes, certErr := os.ReadFile(fields[1])
			keyBytes, keyErr := os.ReadFile(fields[2])
			if certErr == nil && keyErr == nil {
				return "custom ssl", strings.TrimSpace(string(certBytes)) + "\n" + strings.TrimSpace(string(keyBytes)), true
			}
		}
	}
	return "autossl", caddyAutoCertKeys(domainName), true
}

// caddyAutoCertKeys reads the cert caddy issued for domainName, same lookup as opencli domains-ssl info
func caddyAutoCertKeys(domainName string) string {
	for _, issuer := range []string{"acme-v02.api.letsencrypt.org-directory", "local"} {
		dir := filepath.Join(sslCaddyStorageDir, issuer, domainName)
		certBytes, err := os.ReadFile(filepath.Join(dir, domainName+".crt"))
		if err != nil {
			continue
		}
		keys := strings.TrimSpace(string(certBytes))
		if keyBytes, err := os.ReadFile(filepath.Join(dir, domainName+".key")); err == nil {
			keys += "\n" + strings.TrimSpace(string(keyBytes))
		}
		return keys
	}
	return ""
}

// writes the pasted cert and key to sslCustomCaddySSLDir and points the domain's block at them, same paths inside the container since the dir is bind-mounted, reverts the Caddyfile if validate fails
func applyCaddyfileCustomSSL(domainName, certificate, privateKey string) (message string, err error) {
	original, readErr := os.ReadFile(sslMainCaddyfilePath)
	if readErr != nil {
		return "", readErr
	}
	lines := strings.Split(string(original), "\n")
	block, ok := pickCaddyfileBlockForTLS(findCaddyfileDomainBlocks(lines, domainName))
	if !ok {
		return "", fmt.Errorf("domain %q was not found in the main Caddyfile", domainName)
	}

	certDir := filepath.Join(sslCustomCaddySSLDir, domainName)
	if mkErr := os.MkdirAll(certDir, 0o755); mkErr != nil {
		return "", mkErr
	}
	certPath := filepath.Join(certDir, "fullchain.pem")
	keyPath := filepath.Join(certDir, "key.pem")
	// OpenPanel, OpenAdmin and the mailserver use whatever cert is here, so put the old one back if Caddy rejects the new pair
	restoreCert, restoreKey := snapshotFile(certPath), snapshotFile(keyPath)
	revert := func() {
		os.WriteFile(sslMainCaddyfilePath, original, 0o644)
		restoreCert()
		restoreKey()
		os.Remove(certDir) // only when it was created just now and is empty again
	}
	if writeErr := os.WriteFile(certPath, []byte(certificate), 0o644); writeErr != nil {
		restoreCert()
		return "", writeErr
	}
	if writeErr := os.WriteFile(keyPath, []byte(privateKey), 0o600); writeErr != nil {
		restoreCert()
		restoreKey()
		return "", writeErr
	}

	newContent := strings.Join(setCaddyfileCustomTLS(lines, block, certPath, keyPath), "\n")
	if writeErr := os.WriteFile(sslMainCaddyfilePath, []byte(newContent), 0o644); writeErr != nil {
		revert()
		return "", writeErr
	}

	_, stderr, exitCode, verr := caddyValidateRun()
	if verr != nil {
		revert()
		return "", verr
	}
	if exitCode != 0 {
		revert()
		return "", fmt.Errorf("Caddyfile validation failed, changes reverted: %s", caddyValidateReason(stderr))
	}
	if rerr := caddyReloadRun(); rerr != nil {
		return "", rerr
	}
	return "Updated " + domainName + " to use custom SSL.", nil
}

// caddyValidateReason picks the Error: line, caddy validate prints JSON logs first and the real error last
func caddyValidateReason(stderr string) string {
	lines := strings.Split(strings.TrimSpace(stderr), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); l != "" {
			// newer caddy versions log the error as a JSON line too
			var entry struct {
				Msg string `json:"msg"`
			}
			if json.Unmarshal([]byte(l), &entry) == nil && entry.Msg != "" {
				return entry.Msg
			}
			return l
		}
	}
	return "unknown error"
}

// snapshotFile remembers path's content (or that it didn't exist) and returns a func that puts it back
func snapshotFile(path string) func() {
	old, err := os.ReadFile(path)
	if err != nil {
		return func() { os.Remove(path) }
	}
	mode := os.FileMode(0o644)
	if st, statErr := os.Stat(path); statErr == nil {
		mode = st.Mode().Perm()
	}
	return func() { os.WriteFile(path, old, mode) }
}

// AutoSSL for the panel hostname in the main Caddyfile, drops the tls line so Caddy issues the cert itself and deletes the pasted cert, same write-validate-revert-reload as applyCaddyfileCustomSSL
func removeCaddyfileCustomSSL(domainName string) (message string, err error) {
	original, readErr := os.ReadFile(sslMainCaddyfilePath)
	if readErr != nil {
		return "", readErr
	}
	lines := strings.Split(string(original), "\n")
	block, ok := pickCaddyfileBlockForTLS(findCaddyfileDomainBlocks(lines, domainName))
	if !ok {
		return "", fmt.Errorf("domain %q was not found in the main Caddyfile", domainName)
	}

	if dir, hasTLS := findTLSDirective(lines, block.headerLine+1, block.closeLine-1); hasTLS {
		updated := append(append([]string{}, lines[:dir.startLine]...), lines[dir.endLine+1:]...)
		if writeErr := os.WriteFile(sslMainCaddyfilePath, []byte(strings.Join(updated, "\n")), 0o644); writeErr != nil {
			return "", writeErr
		}
		_, stderr, exitCode, verr := caddyValidateRun()
		if verr != nil {
			os.WriteFile(sslMainCaddyfilePath, original, 0o644)
			return "", verr
		}
		if exitCode != 0 {
			os.WriteFile(sslMainCaddyfilePath, original, 0o644)
			return "", fmt.Errorf("Caddyfile validation failed, changes reverted: %s", caddyValidateReason(stderr))
		}
	}

	certDir := filepath.Join(sslCustomCaddySSLDir, domainName)
	os.Remove(filepath.Join(certDir, "fullchain.pem"))
	os.Remove(filepath.Join(certDir, "key.pem"))
	// older guides named a custom cert <host>.crt/<host>.key, it would win the same way
	os.Remove(filepath.Join(certDir, domainName+".crt"))
	os.Remove(filepath.Join(certDir, domainName+".key"))
	os.Remove(certDir) // only succeeds when nothing else is left in it

	if rerr := caddyReloadRun(); rerr != nil {
		return "", rerr
	}
	return "Updated " + domainName + " to use AutoSSL.", nil
}
