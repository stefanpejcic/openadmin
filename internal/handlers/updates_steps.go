package handlers

import (
	"regexp"
	"strings"
)

// updateStep is one part of an update log, Result is what the update said when it was done. State is ok, warning, error or empty
type updateStep struct {
	Title, Result, State, Output string
}

var (
	updateStepRe  = regexp.MustCompile(`^-{4} (.+?) -{4}$`)
	updateErrorRe = regexp.MustCompile(`(?i)^(error|fatal)\b`)
	updateANSIRe  = regexp.MustCompile("\x1b\\[[0-9;]*m")
)

// updateSteps splits the log of an update on its ---- lines, empty when it has none
func updateSteps(raw string) []updateStep {
	var out []updateStep
	var lines []string
	flush := func() {
		if len(out) > 0 {
			out[len(out)-1].Output = strings.TrimSpace(strings.Join(lines, "\n"))
		}
		lines = nil
	}
	for _, line := range strings.Split(updateANSIRe.ReplaceAllString(raw, ""), "\n") {
		line = strings.TrimRight(line, "\r ")
		m := updateStepRe.FindStringSubmatch(line)
		if m == nil {
			lines = append(lines, line)
			// podman says this for every container it was told to remove that isn't there, nothing went wrong
			if len(out) > 0 && out[len(out)-1].State == "" && updateErrorRe.MatchString(line) && !strings.Contains(line, "no such container") {
				out[len(out)-1].State = "warning"
			}
			continue
		}
		flush()
		state, text := "", m[1]
		for mark, s := range map[string]string{"[✔]": "ok", "[✘]": "error", "[!]": "note"} {
			if rest, ok := strings.CutPrefix(text, mark); ok {
				state, text = s, strings.TrimSpace(rest)
			}
		}
		switch {
		// how it all ended is already over the list
		case strings.HasPrefix(text, "Update completed"), strings.HasPrefix(text, "Update failed"):
			out = append(out, updateStep{})
		case state != "" && len(out) > 0 && out[len(out)-1].Result == "" && out[len(out)-1].Title != "":
			last := &out[len(out)-1]
			last.Result = text
			if state != "note" && last.State != "warning" {
				last.State = state
			}
			lines = append(lines, last.Output)
		default:
			if state == "note" {
				state = ""
			}
			out = append(out, updateStep{Title: text, State: state})
		}
	}
	flush()
	kept := out[:0]
	for _, s := range out {
		if s.Title != "" {
			s.Result = upperFirst(s.Result)
			s.Title = upperFirst(s.Title)
			kept = append(kept, s)
		}
	}
	return kept
}
