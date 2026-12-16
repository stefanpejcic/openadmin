package handlers

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"openadmin/internal/auth"
)

// shipped by opencli update, see openpanel-configuration php/snuffleupagus/README.md
var (
	spDir         = "/etc/openpanel/php/snuffleupagus"
	spServerRules = "rules.d/50-server.rules"
)

// swapped in tests
var (
	spCheckRun = func(file string) (string, error) {
		out, err := exec.Command("opencli", "php-snuffleupagus", "--check", file).CombinedOutput()
		return string(out), err
	}
	spReloadStart = func() error {
		return exec.Command("opencli", "php-snuffleupagus", "--reload").Start()
	}
)

type snuffleupagusRules struct {
	Server  string // the admin's own rules
	Ours    string // enforce.rules, read only here
	Error   string // why the last save was refused
	Present bool
}

func loadSnuffleupagusRules() snuffleupagusRules {
	var s snuffleupagusRules
	if st, err := os.Stat(spDir); err != nil || !st.IsDir() {
		return s
	}
	s.Present = true
	s.Server, _ = readFileOrEmpty(filepath.Join(spDir, spServerRules))
	s.Ours, _ = readFileOrEmpty(filepath.Join(spDir, "enforce.rules"))
	return s
}

// saveSnuffleupagusRules checks a draft of the server rules before it replaces the live file, a mistake there would turn Snuffleupagus off for every account; slow is what opencli warns about, the rules are saved anyway
func saveSnuffleupagusRules(content string) (errMsg, slow string, err error) {
	content = strings.ReplaceAll(content, "\r\n", "\n")
	path := filepath.Join(spDir, spServerRules)
	if strings.TrimSpace(content) == "" {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return "", "", err
		}
		return "", "", spReloadStart()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return "", "", err
	}
	// next to rules.d, not in it, so PHP never loads the draft
	draft := filepath.Join(spDir, ".server.rules.draft")
	if err := os.WriteFile(draft, []byte(content), 0o644); err != nil {
		return "", "", err
	}
	defer os.Remove(draft)
	out, err := spCheckRun(draft)
	if err != nil {
		if strings.TrimSpace(out) == "" {
			out = err.Error()
		}
		return strings.TrimSpace(out), "", nil
	}
	slow = spSlowRules(out)
	if err := os.Rename(draft, path); err != nil {
		return "", "", err
	}
	return "", slow, spReloadStart()
}

// spSlowRules turns the indented lines under opencli's WARNING into one line, "name (why), name (why)"
func spSlowRules(out string) string {
	var rules []string
	in := false
	for _, l := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(l, "WARNING:"):
			in = true
		case in && strings.HasPrefix(l, "  "):
			name, why, _ := strings.Cut(strings.TrimSpace(l), ": ")
			if why != "" {
				name += " (" + why + ")"
			}
			rules = append(rules, name)
		default:
			in = false
		}
	}
	return strings.Join(rules, ", ")
}

// handleSnuffleupagusPost handles the rules form of /settings/php, the bool says the request was one
func (p *PHP) handleSnuffleupagusPost(w http.ResponseWriter, r *http.Request, rules *snuffleupagusRules) (bool, error) {
	content, ok := r.PostForm["sp_server_rules"]
	if !ok || !rules.Present {
		return false, nil
	}
	errMsg, slow, err := saveSnuffleupagusRules(content[0])
	if err != nil {
		return true, err
	}
	if errMsg != "" {
		rules.Server, rules.Error = content[0], errMsg
		auth.AddFlash(w, r, p.Sessions, "Snuffleupagus rules not saved, they have a mistake.", "error")
		return true, nil
	}
	rules.Server = content[0]
	auth.AddFlash(w, r, p.Sessions, "Snuffleupagus server rules saved, PHP is reloading for accounts in Block mode.", "success")
	if slow != "" {
		auth.AddFlash(w, r, p.Sessions, "Because of these rules Snuffleupagus checks every PHP function call for every account in Block mode, which made WordPress about 2x slower in our tests: "+slow, "warning")
	}
	return true, nil
}
