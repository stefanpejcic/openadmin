package webtemplates

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestHasRulesNameWhatTheyStyle: a rule that styles any element after a :has() makes the browser restyle the whole page with every
// change on it, two of them took 440 ms on a list of 100 domains
func TestHasRulesNameWhatTheyStyle(t *testing.T) {
	files, _ := filepath.Glob("../../static/dist/css/*.css")
	allowed := []string{"#dashboard-widgets", ":has(>#header)", ".fe-lock", ".driver-active-element"}
	block := regexp.MustCompile(`[^{}]+\{`)
	comment := regexp.MustCompile(`(?s)/\*.*?\*/`)
	for _, file := range files {
		if strings.HasPrefix(filepath.Base(file), "output") {
			continue
		}
		css, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		for _, head := range block.FindAllString(comment.ReplaceAllString(string(css), ""), -1) {
			if !strings.Contains(head, ":has(") || strings.HasPrefix(strings.TrimSpace(head), "@") {
				continue
			}
			for _, selector := range splitOutside(strings.TrimSuffix(head, "{"), ",") {
				if !strings.Contains(selector, ":has(") {
					continue
				}
				parts := splitOutside(strings.TrimSpace(selector), " >~+")
				last, known := parts[len(parts)-1], false
				for _, a := range allowed {
					known = known || strings.Contains(selector, a)
				}
				if !known && (strings.HasPrefix(last, "*") || strings.HasPrefix(last, ":")) && !strings.HasPrefix(last, ":is(") && !strings.HasPrefix(last, ":where(") {
					t.Errorf("%s: %s styles any element, name it or set a class in bold.js", filepath.Base(file), strings.TrimSpace(selector))
				}
			}
		}
	}
}

// splitOutside splits at any of the separators that aren't inside brackets
func splitOutside(s, separators string) []string {
	parts, depth, from := []string{}, 0, 0
	for i, c := range s {
		switch {
		case c == '(' || c == '[':
			depth++
		case c == ')' || c == ']':
			depth--
		case depth == 0 && strings.ContainsRune(separators, c):
			if i > from {
				parts = append(parts, s[from:i])
			}
			from = i + 1
		}
	}
	return append(parts, s[from:])
}
