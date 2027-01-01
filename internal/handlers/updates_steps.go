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

// updateSteps splits the log of an update on its ---- lines, or per image for opencli docker-update, empty when it has neither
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
	if len(out) == 0 {
		return imageSteps(raw)
	}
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

var (
	imageStepRe    = regexp.MustCompile(`^Updating (\S+[:/]\S*?)\.{3}$`)
	imageStartRe   = regexp.MustCompile(`(?m)^(\d{4}-\d\d-\d\d \d\d:\d\d):\d\d : === Update run started ===$`)
	imageProblemRe = regexp.MustCompile(`(?m)^(?:\d{4}-\d\d-\d\d [\d:]{8} : )?\s*((?:ERROR|FAILED|WARNING)\b.*)$`)
	imageOutcomeRe = regexp.MustCompile(`(?m)(recreating|replacing) \S+ for |: pull \S+ into `)
)

// imageSteps has a step for every image opencli docker-update went through, an image is there again when the update ran again
func imageSteps(raw string) []updateStep {
	var out []updateStep
	var lines []string
	flush := func() {
		if len(out) == 0 {
			return
		}
		s := &out[len(out)-1]
		s.Output = strings.TrimSpace(strings.Join(lines, "\n"))
		s.Result, s.State = imageResult(s.Output)
		lines = nil
	}
	for _, line := range strings.Split(updateANSIRe.ReplaceAllString(raw, ""), "\n") {
		line = strings.TrimRight(line, "\r ")
		if m := imageStepRe.FindStringSubmatch(line); m != nil {
			flush()
			name := strings.TrimPrefix(strings.TrimPrefix(m[1], "docker.io/"), "library/")
			out, lines = append(out, updateStep{Title: name}), nil
		} else if line != "PHP update finished." {
			lines = append(lines, line)
		}
	}
	flush()
	return out
}

func imageResult(output string) (result, state string) {
	at := ""
	if m := imageStartRe.FindStringSubmatch(output); m != nil {
		at = ", " + m[1]
	}
	switch problem := imageProblemRe.FindStringSubmatch(output); {
	case problem != nil:
		return problem[1], "warning"
	case strings.Contains(output, "=== Update run finished ==="):
		if imageOutcomeRe.MatchString(output) {
			return "Updated" + at, "ok"
		}
		return "Nothing was changed" + at, "ok"
	case strings.Contains(output, "No stack uses "):
		return "Not used on this server", "ok"
	case strings.Contains(output, "Nothing to do,"):
		if strings.Contains(output, "not running, left alone:") && !strings.Contains(output, "already current:") {
			return "Not running, left alone", "ok"
		}
		return "Already up to date", "ok"
	case at != "":
		return "Started" + at, ""
	}
	return "", ""
}
