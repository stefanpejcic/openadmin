package webtemplates

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var outsideAsset = regexp.MustCompile(`(?i)(<script[^>]+src|<link[^>]+href|<img[^>]+src|import[^"'\n]*from|import\()\s*=?\s*["'](https?:)?//([^/"']+)[^"']*["']`)

// a page may only load captcha scripts from outside, everything else ships with OpenAdmin
func TestTemplatesLoadNothingFromOutside(t *testing.T) {
	files, err := filepath.Glob("*.html")
	if err != nil || len(files) == 0 {
		t.Fatal("no templates found", err)
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range outsideAsset.FindAllStringSubmatch(string(raw), -1) {
			if strings.HasPrefix(strings.ToLower(m[0]), "<link") && !strings.Contains(m[0], "stylesheet") {
				continue
			}
			switch m[3] {
			case "www.google.com", "www.recaptcha.net", "challenges.cloudflare.com":
			default:
				t.Errorf("%s loads %s", f, m[0])
			}
		}
	}
}
