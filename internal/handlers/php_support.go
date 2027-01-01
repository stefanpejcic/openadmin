package handlers

import (
	"bufio"
	"database/sql"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"openadmin/internal/paneldb"
)

// phpBackported are the openpanel/php-fpm images built from source with security backports, see versions.txt in github.com/stefanpejcic/php-fpm
var phpBackported = map[string]bool{"5.6": true, "7.0": true, "7.1": true, "7.2": true, "7.3": true, "7.4": true, "8.0": true, "8.1": true, "8.2": true}

// phpSupport is what every page says about a PHP version
type phpSupport struct {
	Level string // good, secure, patched, unsupported or empty when it isn't known
	Label string
	Title string
}

// Bars are the colors of the three bars next to a version
func (s phpSupport) Bars() []string {
	on, n := "bg-gray-500 dark:bg-gray-500", 0
	switch s.Level {
	case "good":
		on, n = "bg-emerald-500 dark:bg-emerald-500", 3
	case "secure":
		on, n = "bg-yellow-500 dark:bg-yellow-500", 2
	case "patched":
		on, n = "bg-yellow-500 dark:bg-yellow-500", 1
	case "unsupported":
		on, n = "bg-red-500 dark:bg-red-500", 1
	}
	out := []string{"bg-gray-500 dark:bg-gray-500", "bg-gray-500 dark:bg-gray-500", "bg-gray-500 dark:bg-gray-500"}
	for i := range n {
		out[i] = on
	}
	return out
}

func phpDay(date string) (time.Time, bool) {
	t, err := time.Parse("2006-01-02", date[:min(len(date), 10)])
	return t, err == nil
}

// phpDayOver is true from the day after date, the list itself can be late with its labels
func phpDayOver(date string, now time.Time) bool {
	_, ok := phpDay(date)
	return ok && date[:10] < now.Format("2006-01-02")
}

// phpEnded is true once php.net stopped fixing v, versions older than the whole list ended long ago
func phpEnded(v string, all map[string]phpVersionStatus, now time.Time) bool {
	if st, ok := all[v]; ok {
		return st.IsEOLVersion || phpDayOver(st.EOLDate, now)
	}
	if len(all) == 0 || !phpFPMServiceRE.MatchString("php-fpm-"+v) {
		return false
	}
	for known := range all {
		if !phpVersionLess(v, known) {
			return false
		}
	}
	return true
}

// phpSupportOf is the one place that decides what a version's support is called, ours means it runs on the openpanel/php-fpm image
func phpSupportOf(v string, all map[string]phpVersionStatus, ours bool, now time.Time) phpSupport {
	st, known := all[v]
	day := func(date string) string {
		t, ok := phpDay(date)
		if !ok {
			return ""
		}
		return t.Format("2 Jan 2006")
	}
	if phpEnded(v, all, now) {
		since := ""
		if d := day(st.EOLDate); d != "" {
			since = " on " + d
		}
		if ours && phpBackported[v] {
			return phpSupport{"patched", "Security fixes by OpenPanel", "php.net ended support for PHP " + v + since + ". OpenPanel adds security fixes to its image. Plan to move to a newer version."}
		}
		return phpSupport{"unsupported", "No security fixes", "php.net ended support for PHP " + v + since + ", it gets no more security fixes"}
	}
	if !known {
		return phpSupport{}
	}
	if !st.IsFutureVersion && !st.IsNextVersion && (phpDayOver(st.ActiveSupportEndDate, now) || strings.Contains(strings.ToLower(st.StatusLabel), "security")) {
		title := "Gets only security fixes"
		if d := day(st.EOLDate); d != "" {
			title += ", until " + d
		}
		return phpSupport{"secure", "Security fixes only", title}
	}
	s := phpSupport{"good", st.StatusLabel, "Supported version"}
	if s.Label == "" {
		s.Label = "Supported"
	}
	if d := day(st.ActiveSupportEndDate); d != "" {
		s.Title = "Supported until " + d + ", then only security fixes"
	}
	return s
}

var phpImageLineRe = regexp.MustCompile(`^image:\s*["']?(?:docker\.io/)?openpanel/php-fpm:(\d+\.\d+)["']?\s*(?:#.*)?$`)

// ourPHPImages reads which php-fpm services of a compose file run on openpanel/php-fpm, a service that is built on the server doesn't count
func ourPHPImages(compose string) map[string]bool {
	out := map[string]bool{}
	version, indent, built := "", -1, map[string]bool{}
	sc := bufio.NewScanner(strings.NewReader(compose))
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		l := sc.Text()
		t := strings.TrimSpace(l)
		if m := secFPMServiceRe.FindStringSubmatch(l); m != nil {
			version, indent = m[2], len(m[1])
			continue
		}
		if version == "" || t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		if len(l)-len(strings.TrimLeft(l, " ")) <= indent {
			version = ""
			continue
		}
		if m := phpImageLineRe.FindStringSubmatch(t); m != nil && m[1] == version {
			out[version] = true
		}
		if strings.HasPrefix(t, "build:") {
			built[version] = true
		}
	}
	for v := range built {
		delete(out, v)
	}
	return out
}

// templatePHPImages is the same for new accounts, LiteSpeed runs its own PHP
func templatePHPImages(webserver string) map[string]bool {
	if strings.Contains(webserver, "litespeed") {
		return nil
	}
	raw, err := os.ReadFile(DefaultsComposeFilePath)
	if err != nil {
		return nil
	}
	return ourPHPImages(string(raw))
}

// patchedPHPVersions are the ones of images that still get fixes once php.net stops
func patchedPHPVersions(images map[string]bool) map[string]bool {
	out := map[string]bool{}
	for v := range images {
		if phpBackported[v] {
			out[v] = true
		}
	}
	return out
}

// defaultPHPImages reads the webserver of new accounts from the defaults
func defaultPHPImages() map[string]bool {
	web := ""
	if g := readDefaultsEnvGroups(); g != nil && g["DEFAULTS"] != nil {
		web, _ = g["DEFAULTS"]["WEB_SERVER"].(string)
	}
	return templatePHPImages(web)
}

type accountPHPImages struct {
	images map[string]bool
	at     time.Time
}

var accountPHPCache = struct {
	sync.Mutex
	m map[string]accountPHPImages
}{m: map[string]accountPHPImages{}}

// swapped in tests
var readAccountPHPImages = func(context string) map[string]bool {
	if strings.Contains(readEnvFile(context)["WEB_SERVER"], "litespeed") {
		return nil
	}
	raw, err := readHomeFile(filepath.Join("/home", context, "docker-compose.yml"))
	if err != nil {
		return nil
	}
	return ourPHPImages(string(raw))
}

// accountPHPImagesFor keeps an account's answer for ten minutes, the lists ask for many at once
func accountPHPImagesFor(context string) map[string]bool {
	if context == "" || strings.ContainsAny(context, "/") || strings.HasPrefix(context, ".") {
		return nil
	}
	accountPHPCache.Lock()
	e, ok := accountPHPCache.m[context]
	accountPHPCache.Unlock()
	if ok && time.Since(e.at) < 10*time.Minute {
		return e.images
	}
	images := readAccountPHPImages(context)
	accountPHPCache.Lock()
	accountPHPCache.m[context] = accountPHPImages{images, time.Now()}
	accountPHPCache.Unlock()
	return images
}

// annotateDomainsWithPHPSupport adds what to say about each row's PHP version, the image is only looked up when the answer depends on it
func annotateDomainsWithPHPSupport(db *sql.DB, domains []paneldb.RowMap) {
	all, _ := phpWatchStatuses()
	now := time.Now()
	var contexts map[string]string
	for _, dom := range domains {
		v, _ := dom["php_version"].(string)
		ours := false
		if phpEnded(v, all, now) {
			if contexts == nil {
				contexts = paneldb.UserContexts(db)
			}
			user, _ := dom["username"].(string)
			ours = accountPHPImagesFor(contexts[user])[v]
		}
		dom["php_support"] = phpSupportOf(v, all, ours, now)
	}
}

// patchedPHPDomains counts domains on versions php.net no longer fixes that run on our patched images, nil when it can't tell
func (s *SecurityCenter) patchedPHPDomains(all map[string]phpVersionStatus, now time.Time) (patched map[string]int) {
	if s.MySQL == nil {
		return
	}
	rows, err := s.MySQL.Query("SELECT d.php_version, u.username, u.server, COUNT(*) FROM domains d JOIN users u ON u.id = d.user_id GROUP BY d.php_version, u.username, u.server")
	if err != nil {
		return
	}
	defer func() { _ = rows.Close() }()
	patched = map[string]int{}
	for rows.Next() {
		var v, context sql.NullString
		var user string
		var n int
		if rows.Scan(&v, &user, &context, &n) != nil || !phpBackported[v.String] || !phpEnded(v.String, all, now) {
			continue
		}
		if context.String == "" || context.String == "default" {
			context.String = user
		}
		if accountPHPImagesFor(context.String)[v.String] {
			patched[v.String] += n
		}
	}
	return
}
