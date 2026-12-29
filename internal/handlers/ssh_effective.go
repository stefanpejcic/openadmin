package handlers

import (
	"bufio"
	"errors"
	"openadmin/internal/safefile"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// sshd keeps the first value it reads and Ubuntu includes sshd_config.d/*.conf at the top, a cloud-init drop-in used to beat ours so ours sorts first
var SSHDDropInPath = "/etc/ssh/sshd_config.d/00-openadmin.conf"

// sshEffectiveRun is what sshd actually uses, from sshd -T
var sshEffectiveRun = func() (sshSettings, bool) {
	out, err := exec.Command("sshd", "-T").Output()
	if err != nil {
		return sshSettings{}, false
	}
	s := sshSettings{}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "port":
			if s.Port == "" {
				s.Port = f[1]
			}
		case "passwordauthentication":
			s.PasswordAuth = f[1]
		case "pubkeyauthentication":
			s.PubkeyAuth = f[1]
		case "permitrootlogin":
			s.PermitRootLogin = f[1]
			// the old name of the same thing
			if f[1] == "without-password" {
				s.PermitRootLogin = "prohibit-password"
			}
		}
	}
	return s, s.Port != ""
}

// sshValidateRun checks the config before a restart, a broken sshd_config would lock the server out
var sshValidateRun = func() error {
	out, err := exec.Command("sshd", "-t").CombinedOutput()
	if msg := strings.TrimSpace(string(out)); err != nil && msg != "" {
		return errors.New(msg)
	}
	return err
}

// sshCurrentSettings prefers sshd's effective values, the file parse is only a fallback
func sshCurrentSettings(raw string) sshSettings {
	if s, ok := sshEffectiveRun(); ok {
		return s
	}
	return sshParseSettings(raw)
}

// sshUsesDropIns is whether sshd_config pulls in the sshd_config.d directory our drop-in lives in
func sshUsesDropIns(raw string) bool {
	dir := filepath.Dir(SSHDDropInPath)
	sc := bufio.NewScanner(strings.NewReader(raw))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 && strings.EqualFold(f[0], "Include") && strings.HasPrefix(f[1], dir) {
			return true
		}
	}
	return false
}

// the directives that have their own field on the page
var sshDirectives = []struct {
	name  string
	field func(*sshSettings) *string
}{
	{"Port", func(s *sshSettings) *string { return &s.Port }},
	{"PasswordAuthentication", func(s *sshSettings) *string { return &s.PasswordAuth }},
	{"PubkeyAuthentication", func(s *sshSettings) *string { return &s.PubkeyAuth }},
	{"PermitRootLogin", func(s *sshSettings) *string { return &s.PermitRootLogin }},
}

var sshLineRe = regexp.MustCompile(`^\s*(#?)([A-Za-z]+)(?:\s*=\s*|\s+)"?([^\s"#]+)"?\s*(?:#.*)?$`)

// sshFindDirective gives the first active line of name, or a commented one to reuse, and where the Match blocks start, they're only for some logins
func sshFindDirective(lines []string, name string) (active, commented, end int, value string) {
	active, commented, end = -1, -1, len(lines)
	for i, line := range lines {
		if f := strings.Fields(line); len(f) > 0 && strings.EqualFold(f[0], "Match") {
			end = i
			break
		}
		m := sshLineRe.FindStringSubmatch(line)
		if m == nil || !strings.EqualFold(m[2], name) {
			continue
		}
		if m[1] == "" {
			return i, commented, end, m[3]
		}
		if commented < 0 {
			commented = i
		}
	}
	return
}

func sshDirective(text, name string) string {
	_, _, _, value := sshFindDirective(strings.Split(text, "\n"), name)
	return value
}

// sshSetDirective does the same as setLine on the page
func sshSetDirective(text, name, value string) string {
	lines := strings.Split(text, "\n")
	active, commented, end, _ := sshFindDirective(lines, name)
	line := name + " " + value
	switch {
	case active >= 0:
		lines[active] = line
	case commented >= 0:
		lines[commented] = line
	default:
		// before the empty string that a final newline leaves
		if end == len(lines) && lines[end-1] == "" {
			end--
		}
		lines = append(lines[:end], append([]string{line}, lines[end:]...)...)
		if end == len(lines)-1 {
			lines = append(lines, "")
		}
	}
	return strings.Join(lines, "\n")
}

func sshDropInContent(values map[string]string) string {
	out := "# managed by OpenAdmin > Server > SSH\n"
	for _, d := range sshDirectives {
		if values[d.name] != "" {
			out += d.name + " " + values[d.name] + "\n"
		}
	}
	return out
}

// restoreFile puts back what was there before, or removes it if there was nothing
func restoreFile(path string, old []byte, existed bool) {
	if existed {
		_ = safefile.Write(path, old, 0644)
	} else {
		_ = os.Remove(path)
	}
}
