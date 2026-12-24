// Package static embeds the css, js and images, paths are like dist/output.css.
package static

import "embed"

//go:embed dist images pages src vendor robots.txt security.txt openapi.yaml
var Files embed.FS
