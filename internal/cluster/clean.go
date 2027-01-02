package cluster

import (
	"bytes"
	"io/fs"
	"regexp"
	"strings"
	"sync"

	xhtml "golang.org/x/net/html"
)

// Another server's markup ends up in pages of the master, where a script has the admin's session and with it every server.
// Whoever has root there writes that markup, so a script only stays when it's one from our own templates.

var (
	templateActionRe  = regexp.MustCompile(`(?s)\{\{.*?\}\}`)
	templateControlRe = regexp.MustCompile(`^\{\{-?\s*(if|else|end|range|with|template|block|define|break|continue)\b`)
	localPathRe       = regexp.MustCompile(`^(/([^/\\]|$)|[#?])`)
	unsafeStyleRe     = regexp.MustCompile(`(?i)url\s*\(|expression|position\s*:|@import|\\`)
)

const (
	templateHole    = "\ue000"
	templateControl = "\ue001"
	// what a template may have filled in: plain text, or a string html/template put quotes around
	holeValue = `(?:(?:[\p{L}\p{N}_ .@:/+,%#-]|\\u[0-9a-fA-F]{4})*|"(?:[^"'\x60\\<>${}]|\\u[0-9a-fA-F]{4})*")`
)

// scriptList is every script attribute our templates have, exact ones and ones with a value in them
type scriptList struct {
	exact    map[string]bool
	patterns map[string][]*regexp.Regexp
	mu       sync.Mutex
	seen     map[string]bool
}

var ownScripts = &scriptList{}

// UseTemplates reads the scripts that rows of other servers may have, main calls it once at the start
func UseTemplates(files fs.FS) error {
	names, err := fs.Glob(files, "*.html")
	if err != nil {
		return err
	}
	list := &scriptList{exact: map[string]bool{}, patterns: map[string][]*regexp.Regexp{}, seen: map[string]bool{}}
	for _, name := range names {
		raw, err := fs.ReadFile(files, name)
		if err != nil {
			return err
		}
		list.add(raw)
	}
	ownScripts = list
	return nil
}

func (l *scriptList) add(template []byte) {
	marked := templateActionRe.ReplaceAllFunc(template, func(a []byte) []byte {
		if templateControlRe.Match(a) {
			return []byte(templateControl)
		}
		return []byte(templateHole)
	})
	z := xhtml.NewTokenizer(bytes.NewReader(marked))
	for {
		tt := z.Next()
		if tt == xhtml.ErrorToken {
			return
		}
		if tt != xhtml.StartTagToken && tt != xhtml.SelfClosingTagToken {
			continue
		}
		for _, a := range z.Token().Attr {
			// {{if}} right in front of an attribute sticks to its name
			a.Key = strings.Trim(a.Key, templateHole+templateControl)
			if !scriptAttr(a.Key) {
				continue
			}
			key := a.Key + "=" + a.Val
			if !strings.ContainsAny(a.Val, templateHole+templateControl) {
				l.exact[key] = true
				continue
			}
			if l.exact[key] {
				continue
			}
			l.exact[key] = true
			var b strings.Builder
			b.WriteString(`^(?s)`)
			for _, part := range strings.Split(a.Val, templateControl) {
				b.WriteString(`(?:`)
				for i, text := range strings.Split(part, templateHole) {
					if i > 0 {
						b.WriteString(holeValue)
					}
					b.WriteString(regexp.QuoteMeta(text))
				}
				b.WriteString(`)`)
				if strings.Contains(a.Val, templateControl) {
					b.WriteString(`?`)
				}
			}
			b.WriteString(`$`)
			if re, err := regexp.Compile(b.String()); err == nil {
				l.patterns[a.Key] = append(l.patterns[a.Key], re)
			}
		}
	}
}

func (l *scriptList) has(key, val string) bool {
	full := key + "=" + val
	if l.exact[full] {
		return true
	}
	if len(l.patterns[key]) == 0 {
		return false
	}
	l.mu.Lock()
	ok, known := l.seen[full]
	l.mu.Unlock()
	if known {
		return ok
	}
	for _, re := range l.patterns[key] {
		if re.MatchString(val) {
			ok = true
			break
		}
	}
	l.mu.Lock()
	// rows have names in them, so this would grow with every account
	if len(l.seen) > 20000 {
		l.seen = map[string]bool{}
	}
	l.seen[full] = ok
	l.mu.Unlock()
	return ok
}

// scriptAttr is an attribute that the browser or alpine runs
func scriptAttr(key string) bool {
	return strings.HasPrefix(key, "on") || strings.HasPrefix(key, "x-") || strings.HasPrefix(key, "@") || strings.HasPrefix(key, ":")
}

// these go with everything in them
var droppedElements = map[string]bool{"script": true, "style": true, "iframe": true, "object": true, "noscript": true, "noembed": true, "noframes": true, "xmp": true, "math": true, "foreignobject": true}

var droppedTags = map[string]bool{"embed": true, "link": true, "base": true, "frame": true, "frameset": true, "plaintext": true, "portal": true, "animate": true, "set": true, "use": true}

func keepAttr(t xhtml.Token, a xhtml.Attribute) bool {
	switch {
	case scriptAttr(a.Key):
		return a.Val == "" || localToggle(a.Val) || ownScripts.has(a.Key, a.Val)
	case a.Key == "href" || a.Key == "action" || a.Key == "xlink:href":
		v := strings.TrimSpace(a.Val)
		return v == "" || localPathRe.MatchString(v) || (t.Data == "a" && (strings.HasPrefix(v, "https://") || strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "mailto:")))
	case a.Key == "src":
		return strings.HasPrefix(a.Val, "/static/") || strings.HasPrefix(a.Val, "data:image/")
	case a.Key == "srcdoc" || a.Key == "srcset" || a.Key == "formaction" || a.Key == "ping" || a.Key == "background" || a.Key == "http-equiv" || strings.HasPrefix(a.Key, "hx-"):
		return false
	case a.Key == "style":
		return !unsafeStyleRe.MatchString(a.Val)
	}
	return true
}

// cleanRemote takes out of another server's page everything that could run here
func cleanRemote(page []byte) []byte {
	// the mailboxes come as data in a script, without a < it can't be anything else
	data := emailDataRe.Find(page)
	var out bytes.Buffer
	out.Grow(len(page))
	z := xhtml.NewTokenizer(bytes.NewReader(page))
	skip, depth := "", 0
	rawText := false
	for {
		tt := z.Next()
		if tt == xhtml.ErrorToken {
			break
		}
		raw := bytes.Clone(z.Raw())
		t := z.Token()
		if skip != "" {
			if t.Data == skip && tt == xhtml.StartTagToken {
				depth++
			} else if t.Data == skip && tt == xhtml.EndTagToken {
				if depth--; depth == 0 {
					skip = ""
				}
			}
			continue
		}
		switch tt {
		case xhtml.TextToken:
			// a title inside an svg is plain text to us and markup to the browser
			if rawText {
				out.WriteString(t.String())
			} else {
				out.Write(raw)
			}
		case xhtml.DoctypeToken:
			out.Write(raw)
		case xhtml.EndTagToken:
			rawText = false
			if !droppedElements[t.Data] && !droppedTags[t.Data] {
				out.WriteString("</" + t.Data + ">")
			}
		case xhtml.StartTagToken, xhtml.SelfClosingTagToken:
			if droppedElements[t.Data] {
				if tt == xhtml.StartTagToken {
					skip, depth = t.Data, 1
				}
				continue
			}
			if droppedTags[t.Data] {
				continue
			}
			rawText = t.Data == "title" || t.Data == "textarea"
			kept := t.Attr[:0:0]
			for _, a := range t.Attr {
				if keepAttr(t, a) {
					kept = append(kept, a)
				}
			}
			if len(kept) == len(t.Attr) {
				out.Write(raw)
				continue
			}
			t.Attr = kept
			out.WriteString(t.String())
		}
	}
	if data != nil && !bytes.ContainsAny(data, "<>") {
		out.WriteString("<template>")
		out.Write(data)
		out.WriteString("</template>")
	}
	return out.Bytes()
}
